// Package triage implements docs/scoring.md: the triage gate (paper
// Algorithm 1, Equation 1) and evidence-based arbitration (Algorithm 2,
// Equations 3 and 4). Both are pure functions; package store applies them.
package triage

import (
	"cmp"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/BeyondBug/Concord/benchmark"
	"go.yaml.in/yaml/v3"
)

// Ordinal severity, lowest first.
var severityRank = map[string]int{"INFORMATIONAL": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}

// ValidSeverity reports whether s is one of Concord's severities.
func ValidSeverity(s string) bool { _, ok := severityRank[s]; return ok }

// Gate reasons.
const (
	Duplicate = "DUPLICATE"
	Rule      = "RULE"
	Escalate  = "ESCALATE"
)

// Candidate is what the gate needs to know about one finding.
type Candidate struct {
	Severity string
	Tool     string
	RuleID   string
	Message  string
	// Seen is h(f) ∈ H: an equivalent finding was already triaged.
	Seen bool
}

// GateDecision is g(f).
type GateDecision struct {
	Fast        bool
	Reason      string
	Remediation string
}

// Gate is Equation 1: FAST if h(f) ∈ H, or m(f) = 1 and s(f) < θ; otherwise ESCALATE.
func Gate(c Candidate, theta string) GateDecision {
	if c.Seen {
		return GateDecision{Fast: true, Reason: Duplicate}
	}
	if note, ok := MatchRule(c); ok && severityRank[c.Severity] < severityRank[theta] {
		return GateDecision{Fast: true, Reason: Rule, Remediation: note}
	}
	return GateDecision{Reason: Escalate}
}

var (
	cveID       = regexp.MustCompile(`^CVE-\d{4}-\d{4,}$`)
	installed   = regexp.MustCompile(`(?mi)^\s*Installed Version:\s*(\S+)`)
	fixed       = regexp.MustCompile(`(?mi)^\s*Fixed Version:\s*(\S+)`)
	packageName = regexp.MustCompile(`(?mi)^\s*Package:\s*(\S+)`)
)

// MatchRule is m(f): a deterministic rule with a fixed remediation note.
// Today the one rule is a known CVE with a confirmed affected (installed)
// version and a fixed version to move to, as in Trivy's vulnerability report.
func MatchRule(c Candidate) (string, bool) {
	if !cveID.MatchString(c.RuleID) {
		return "", false
	}
	have, want := installed.FindStringSubmatch(c.Message), fixed.FindStringSubmatch(c.Message)
	if have == nil || want == nil {
		return "", false
	}
	pkg := "the package"
	if m := packageName.FindStringSubmatch(c.Message); m != nil {
		pkg = m[1]
	}
	return fmt.Sprintf("Upgrade %s from %s to %s or later (%s).", pkg, have[1], want[1], c.RuleID), true
}

// Classes maps tool and rule to the benchmark issue class, for deduplication
// across tools. Unmapped rules fall back to tool:rule, so they only match themselves.
type Classes map[string]map[string]string

// LoadClasses reads the embedded benchmark rule map.
func LoadClasses() (Classes, error) {
	var raw map[string]map[string]string
	if err := yaml.Unmarshal(benchmark.RuleMap, &raw); err != nil {
		return nil, err
	}
	classes := Classes{}
	for tool, rules := range raw {
		classes[strings.ToLower(tool)] = rules
	}
	return classes, nil
}

// Class returns the issue class of a result.
func (c Classes) Class(tool, rule string) string {
	if class, ok := c[strings.ToLower(tool)][rule]; ok {
		return class
	}
	return strings.ToLower(tool) + ":" + rule
}

// Owner routes a tool's findings to the domain agent that owns them.
func Owner(tool string) string {
	switch strings.ToLower(tool) {
	case "checkov", "trivy", "tfsec", "terrascan", "kics":
		return "infra"
	case "kube-linter", "kubescape", "kubeaudit":
		return "kubernetes"
	default:
		return "security"
	}
}

// Evidence is one scanner result backing a verdict.
type Evidence struct {
	File string `json:"file"`
	Line int    `json:"line"`
	Rule string `json:"rule"`
	Tool string `json:"tool"`
}

// Verdict is one agent's structured verdict about one artifact.
type Verdict struct {
	Agent    string     `json:"agent"`
	Verdict  string     `json:"verdict"` // risky or acceptable
	Severity string     `json:"severity"`
	Evidence []Evidence `json:"evidence"`
	// Witnessed is e_k: Observability independently confirmed this verdict.
	Witnessed bool `json:"witnessed"`
}

// Eligible reports whether the verdict may enter arbitration: well formed,
// with at least one piece of located evidence.
func (v Verdict) Eligible() bool {
	if v.Verdict != "risky" && v.Verdict != "acceptable" || !ValidSeverity(v.Severity) || len(v.Evidence) == 0 {
		return false
	}
	for _, e := range v.Evidence {
		if e.File == "" || strings.HasPrefix(e.File, "/") || e.Line < 1 || e.Rule == "" {
			return false
		}
	}
	return true
}

// Params are the arbitration constants; Defaults are the paper's values.
type Params struct {
	WeightHigh float64 // w(s) for a risky verdict at HIGH or CRITICAL
	Beta       float64
	Delta      float64
}

// Defaults are Table 5 of the paper.
var Defaults = Params{WeightHigh: 1.10, Beta: 0.25, Delta: 0.10}

// Precision is benchmark precision TP/(TP+FP) per tool and rule, keyed
// "tool/rule". A missing key means the rule is uncalibrated.
type Precision map[string]float64

// Arbitration decisions.
const (
	NoDecision = "NO_DECISION" // no eligible verdict: ask a human
	Owned      = "OWNER"       // only the owning agent had evidence
	Agreed     = "AGREED"
	Resolved   = "AUTO_RESOLVED"
	Review     = "HUMAN_REVIEW"
)

// Score is one verdict's S_k(a) with its inputs.
type Score struct {
	Agent       string  `json:"agent"`
	Reliability float64 `json:"reliability"`
	Weight      float64 `json:"weight"`
	Witness     int     `json:"witness"`
	Score       float64 `json:"score"`
}

// Outcome is the arbitration result for one artifact.
type Outcome struct {
	Decision string  `json:"decision"`
	Winner   string  `json:"winner,omitempty"`
	Scores   []Score `json:"scores,omitempty"`
	Margin   float64 `json:"margin"`
	// Excluded lists agents whose verdicts could not enter, with why.
	Excluded map[string]string `json:"excluded,omitempty"`
	Note     string            `json:"note,omitempty"`
}

// Arbitrate is Algorithm 2. owner names the agent the finding was routed to.
func Arbitrate(owner string, verdicts []Verdict, precision Precision, p Params) Outcome {
	out := Outcome{Excluded: map[string]string{}}
	var eligible []Verdict
	for _, v := range verdicts {
		if v.Eligible() {
			eligible = append(eligible, v)
		} else {
			out.Excluded[v.Agent] = "no valid evidence"
		}
	}
	switch {
	case len(eligible) == 0:
		out.Decision = NoDecision
		return out
	case len(eligible) == 1:
		out.Decision, out.Winner = Owned, eligible[0].Agent
		if eligible[0].Agent != owner {
			out.Note = "only a non-owning agent had evidence"
		}
		return out
	case allAgree(eligible):
		out.Decision, out.Winner = Agreed, owner
		if !slices.ContainsFunc(eligible, func(v Verdict) bool { return v.Agent == owner }) {
			out.Winner = eligible[0].Agent
		}
		return out
	}

	for _, v := range eligible {
		r, ok := reliability(v, precision)
		if !ok {
			out.Decision, out.Note = Review, "evidence cites an uncalibrated rule"
			return out
		}
		w := 1.0
		if v.Verdict == "risky" && severityRank[v.Severity] >= severityRank["HIGH"] {
			w = p.WeightHigh
		}
		e := 0
		if v.Witnessed {
			e = 1
		}
		out.Scores = append(out.Scores, Score{Agent: v.Agent, Reliability: r, Weight: w, Witness: e,
			Score: r * w * (1 + p.Beta*float64(e))})
	}
	slices.SortStableFunc(out.Scores, func(a, b Score) int { return cmp.Compare(b.Score, a.Score) })
	s1, s2 := out.Scores[0].Score, out.Scores[1].Score
	if s1 > 0 {
		out.Margin = (s1 - s2) / s1
	}
	// The tolerance keeps Δ = δ accepted despite float rounding ((1.0 - 0.9) / 1.0 < 0.1).
	if s1 > 0 && out.Margin >= p.Delta-1e-9 {
		out.Decision, out.Winner = Resolved, out.Scores[0].Agent
	} else {
		out.Decision = Review
	}
	return out
}

func allAgree(verdicts []Verdict) bool {
	for _, v := range verdicts[1:] {
		if v.Verdict != verdicts[0].Verdict {
			return false
		}
	}
	return true
}

// reliability is r_k: the mean precision of the distinct rules the verdict cites.
func reliability(v Verdict, precision Precision) (float64, bool) {
	seen := map[string]bool{}
	sum := 0.0
	for _, e := range v.Evidence {
		key := strings.ToLower(e.Tool) + "/" + e.Rule
		if seen[key] {
			continue
		}
		value, ok := precision[key]
		if !ok {
			return 0, false
		}
		seen[key] = true
		sum += value
	}
	return sum / float64(len(seen)), true
}
