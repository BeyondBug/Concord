package triage

import (
	"math"
	"testing"
)

const trivyCVE = "Package: openssl\nInstalled Version: 3.0.1\nVulnerability CVE-2022-0778\nSeverity: HIGH\nFixed Version: 3.0.2"

func TestGateEquation1(t *testing.T) {
	cases := []struct {
		name   string
		c      Candidate
		theta  string
		fast   bool
		reason string
	}{
		{"duplicate at any severity", Candidate{Severity: "CRITICAL", Seen: true}, "HIGH", true, Duplicate},
		{"rule below theta", Candidate{Severity: "MEDIUM", RuleID: "CVE-2022-0778", Message: trivyCVE}, "HIGH", true, Rule},
		{"rule at theta escalates", Candidate{Severity: "HIGH", RuleID: "CVE-2022-0778", Message: trivyCVE}, "HIGH", false, Escalate},
		{"higher theta admits HIGH", Candidate{Severity: "HIGH", RuleID: "CVE-2022-0778", Message: trivyCVE}, "CRITICAL", true, Rule},
		{"CVE without a fixed version", Candidate{Severity: "LOW", RuleID: "CVE-2022-0778", Message: "Installed Version: 1"}, "HIGH", false, Escalate},
		{"low severity alone is not a rule", Candidate{Severity: "LOW", RuleID: "CKV_AWS_20"}, "HIGH", false, Escalate},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := Gate(tc.c, tc.theta)
			if got.Fast != tc.fast || got.Reason != tc.reason {
				t.Fatalf("got %+v", got)
			}
			if got.Reason == Rule && got.Remediation != "Upgrade openssl from 3.0.1 to 3.0.2 or later (CVE-2022-0778)." {
				t.Fatalf("remediation = %q", got.Remediation)
			}
		})
	}
}

func verdict(agent, v, severity string, rules ...string) Verdict {
	out := Verdict{Agent: agent, Verdict: v, Severity: severity}
	for i, r := range rules {
		out.Evidence = append(out.Evidence, Evidence{File: "main.tf", Line: i + 1, Rule: r, Tool: "checkov"})
	}
	return out
}

func TestZeroEvidenceAgentNeverWins(t *testing.T) {
	precision := Precision{"checkov/A": 0.5}
	// The empty verdict claims CRITICAL and would outscore the real one if it counted.
	empty := verdict("infra", "acceptable", "CRITICAL")
	real := verdict("security", "risky", "LOW", "A")
	out := Arbitrate("infra", []Verdict{empty, real}, precision, Defaults)
	if out.Decision != Owned || out.Winner != "security" || out.Excluded["infra"] == "" {
		t.Fatalf("outcome = %+v", out)
	}
	if out := Arbitrate("infra", []Verdict{empty}, precision, Defaults); out.Decision != NoDecision || out.Winner != "" {
		t.Fatalf("outcome = %+v", out)
	}
	bad := Verdict{Agent: "x", Verdict: "risky", Severity: "HIGH", Evidence: []Evidence{{File: "/etc/passwd", Line: 1, Rule: "A"}}}
	if bad.Eligible() {
		t.Fatal("absolute evidence path accepted")
	}
}

func TestAgreementStops(t *testing.T) {
	out := Arbitrate("infra", []Verdict{verdict("security", "risky", "LOW", "A"), verdict("infra", "risky", "HIGH", "B")}, nil, Defaults)
	if out.Decision != Agreed || out.Winner != "infra" || out.Scores != nil {
		t.Fatalf("outcome = %+v", out)
	}
}

func TestEquations3And4(t *testing.T) {
	precision := Precision{"checkov/A": 0.80, "checkov/B": 0.60, "checkov/C": 0.90}
	cases := []struct {
		name     string
		verdicts []Verdict
		decision string
		winner   string
		top      float64
		margin   float64
	}{
		{
			// S1 = 0.80 × 1.10 = 0.88, S2 = 0.60 × 1.00 = 0.60 → Δ = (0.88 - 0.60) / 0.88 ≈ 0.32 ≥ δ
			name:     "high weight resolves",
			verdicts: []Verdict{verdict("infra", "risky", "HIGH", "A"), verdict("security", "acceptable", "LOW", "B")},
			decision: Resolved, winner: "infra", top: 0.88, margin: (0.88 - 0.60) / 0.88,
		},
		{
			// r = mean(0.60, 0.90) = 0.75, w = 1.00 for acceptable; S = 0.75 vs 0.80 × 1.00 = 0.80 → Δ = 0.0625 < δ
			name:     "small margin goes to a human",
			verdicts: []Verdict{verdict("infra", "risky", "MEDIUM", "A"), verdict("security", "acceptable", "HIGH", "B", "C", "C")},
			decision: Review, top: 0.80, margin: (0.80 - 0.75) / 0.80,
		},
		{
			// witness e = 1: 0.75 × 1.00 × 1.25 = 0.9375 vs 0.80 → Δ ≈ 0.147 ≥ δ
			name: "witness evidence tips it",
			verdicts: []Verdict{verdict("infra", "risky", "MEDIUM", "A"),
				func() Verdict { v := verdict("security", "acceptable", "HIGH", "B", "C"); v.Witnessed = true; return v }()},
			decision: Resolved, winner: "security", top: 0.9375, margin: (0.9375 - 0.80) / 0.9375,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out := Arbitrate("infra", tc.verdicts, precision, Defaults)
			if out.Decision != tc.decision || out.Winner != tc.winner ||
				math.Abs(out.Scores[0].Score-tc.top) > 1e-9 || math.Abs(out.Margin-tc.margin) > 1e-9 {
				t.Fatalf("outcome = %+v", out)
			}
		})
	}
}

func TestMarginExactlyDeltaResolves(t *testing.T) {
	// S1 = 1.00, S2 = 0.90 → Δ = 0.10 = δ, accepted (Δ ≥ δ).
	precision := Precision{"checkov/A": 1.00, "checkov/B": 0.90}
	out := Arbitrate("infra", []Verdict{verdict("infra", "risky", "LOW", "A"), verdict("security", "acceptable", "LOW", "B")}, precision, Defaults)
	if out.Decision != Resolved || math.Abs(out.Margin-0.10) > 1e-9 {
		t.Fatalf("outcome = %+v", out)
	}
}

func TestUncalibratedEvidenceGoesToReview(t *testing.T) {
	out := Arbitrate("infra", []Verdict{verdict("infra", "risky", "HIGH", "A"), verdict("security", "acceptable", "LOW", "Z")},
		Precision{"checkov/A": 0.9}, Defaults)
	if out.Decision != Review || out.Winner != "" {
		t.Fatalf("outcome = %+v", out)
	}
}

func TestClassesAndOwner(t *testing.T) {
	classes, err := LoadClasses()
	if err != nil {
		t.Fatal(err)
	}
	if classes.Class("Checkov", "CKV2_AWS_6") != "public-bucket" || classes.Class("x", "y") != "x:y" {
		t.Fatal("class lookup")
	}
	if Owner("checkov") != "infra" || Owner("semgrep") != "security" {
		t.Fatal("owner routing")
	}
}
