package findings

import (
	"context"
	"encoding/json"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/BeyondBug/Concord/internal/holmes"
	"github.com/BeyondBug/Concord/internal/store/db"
	"github.com/BeyondBug/Concord/internal/triage"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
)

// TriageConfig holds θ, the arbitration constants, the rule precision and the optional witness.
type TriageConfig struct {
	Theta     string
	Params    triage.Params
	Precision triage.Precision
	Witness   Witness // nil: e = 0 for every verdict
}

// Witness corroborates a flagged artifact from live observability (HolmesGPT).
type Witness interface {
	Corroborate(ctx context.Context, s holmes.Subject) (holmes.Witness, error)
}

// witnessTimeout bounds one HolmesGPT question.
// shortcut: the call runs inside the triage transaction, holding this batch's row locks; move it before the transaction if that blocks scans.
const witnessTimeout = 60 * time.Second

// DefaultTriage is θ = HIGH with the paper's constants and no calibrated rules yet.
// shortcut: no rule precision until the benchmark publishes it (step 24, #75), so any disagreement goes to review.
var DefaultTriage = TriageConfig{Theta: "HIGH", Params: triage.Defaults, Precision: triage.Precision{}}

var classes = sync.OnceValues(triage.LoadClasses)

type stored struct {
	Tool    string `json:"tool"`
	Rule    string `json:"rule"`
	Level   string `json:"level"`
	Message string `json:"message"`
}

// Triage runs the gate on the pending findings among ids, then arbitrates the
// escalated ones per artifact, in one transaction. Every decision is audited.
// ran names the tools that scanned; their agents get a verdict on every
// escalated artifact, an empty one when they found nothing there.
func Triage(ctx context.Context, pool *pgxpool.Pool, ids []string, correlation string, config TriageConfig, ran ...string) error {
	if config.Theta == "" {
		config = DefaultTriage
	}
	classMap, err := classes()
	if err != nil {
		return err
	}
	return pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		q := db.New(tx)
		rows, err := q.PendingFindings(ctx, ids)
		if err != nil {
			return err
		}
		details := make(map[string]stored, len(rows))
		var escalated []db.ConcordFinding
		batch := map[string]bool{} // places already triaged in this batch, so two tools on one line dedupe
		for _, row := range rows {
			var d stored
			_ = json.Unmarshal(row.Result, &d)
			details[row.ID] = d
			earlier, err := q.TriagedAtLocation(ctx, db.TriagedAtLocationParams{
				Repo: row.Repo, Artifact: row.Artifact, StartLine: row.StartLine, ID: row.ID})
			if err != nil {
				return err
			}
			class := classMap.Class(row.Source, row.RuleID.String)
			place := row.Artifact + "\x00" + strconv.Itoa(int(row.StartLine.Int32)) + "\x00" + class
			seen := batch[place] || slices.ContainsFunc(earlier, func(e db.TriagedAtLocationRow) bool {
				return classMap.Class(e.Source, e.RuleID.String) == class
			})
			batch[place] = true
			gate := triage.Gate(triage.Candidate{Severity: row.Severity, Tool: row.Source, RuleID: row.RuleID.String,
				Message: d.Message, Seen: seen}, config.Theta)
			if !gate.Fast {
				escalated = append(escalated, row)
				continue
			}
			result := map[string]any{"path": "fast_path", "reason": gate.Reason, "tool": d.Tool, "rule": d.Rule,
				"level": d.Level, "message": d.Message}
			if gate.Remediation != "" {
				result["remediation"] = gate.Remediation
			}
			if err := decide(ctx, q, row, "fast_path", "", result, gate.Reason, correlation); err != nil {
				return err
			}
		}

		// Arbitration only compares verdicts about the same artifact (one file).
		byArtifact := map[string][]db.ConcordFinding{}
		for _, row := range escalated {
			byArtifact[row.Artifact] = append(byArtifact[row.Artifact], row)
		}
		for _, group := range byArtifact {
			verdicts := verdictsFor(group, details, ran)
			witness := corroborate(ctx, config.Witness, group[0], verdicts)
			for _, row := range group {
				owner := triage.Owner(row.Source)
				outcome := triage.Arbitrate(owner, verdicts, config.Precision, config.Params)
				result := aiResult(outcome, verdicts, details[row.ID], config)
				if witness != nil {
					result["witness"] = witness
				}
				if err := decide(ctx, q, row, "ai_path", outcome.Winner, result,
					triage.Escalate+" "+outcome.Decision, correlation); err != nil {
					return err
				}
			}
		}
		return nil
	})
}

// verdictsFor builds one structured verdict per agent from the scanner results
// on the artifact: each agent's evidence is the results it owns.
func verdictsFor(group []db.ConcordFinding, details map[string]stored, ran []string) []triage.Verdict {
	byAgent := map[string]*triage.Verdict{}
	var order []string
	for _, tool := range ran {
		if agent := triage.Owner(tool); byAgent[agent] == nil {
			// No evidence yet: stays ineligible unless one of its results is on this artifact.
			byAgent[agent] = &triage.Verdict{Agent: agent, Verdict: "acceptable", Severity: "INFORMATIONAL"}
			order = append(order, agent)
		}
	}
	for _, row := range group {
		agent := triage.Owner(row.Source)
		v, ok := byAgent[agent]
		if !ok {
			v = &triage.Verdict{Agent: agent, Verdict: "risky", Severity: "INFORMATIONAL"}
			byAgent[agent] = v
			order = append(order, agent)
		}
		v.Verdict = "risky"
		if rank(row.Severity) > rank(v.Severity) {
			v.Severity = row.Severity
		}
		if row.StartLine.Valid {
			v.Evidence = append(v.Evidence, triage.Evidence{File: row.Artifact, Line: int(row.StartLine.Int32),
				Rule: row.RuleID.String, Tool: details[row.ID].Tool})
		}
	}
	out := make([]triage.Verdict, 0, len(order))
	for _, agent := range order {
		out = append(out, *byAgent[agent])
	}
	return out
}

// corroborate asks the witness about an artifact where eligible verdicts
// disagree (when all agree the outcome is AGREED whatever e is) and sets e_k
// on the risky verdicts whose claims it confirms. It returns what to record,
// or nil. A failing witness leaves every e_k = 0; it never fails triage.
func corroborate(ctx context.Context, w Witness, row db.ConcordFinding, verdicts []triage.Verdict) map[string]any {
	if w == nil {
		return nil
	}
	subject := holmes.Subject{Repo: row.Repo, Artifact: row.Artifact}
	acceptable := false
	for _, v := range verdicts {
		if !v.Eligible() {
			continue
		}
		if v.Verdict == "risky" {
			subject.Claims = append(subject.Claims, holmes.Claim{Agent: v.Agent, Severity: v.Severity, Evidence: v.Evidence})
		} else {
			acceptable = true
		}
	}
	if !acceptable || len(subject.Claims) == 0 {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, witnessTimeout)
	defer cancel()
	answer, err := w.Corroborate(ctx, subject)
	if err != nil {
		return map[string]any{"corroborated": []string{}, "error": err.Error()}
	}
	for i, v := range verdicts {
		verdicts[i].Witnessed = v.Eligible() && v.Verdict == "risky" && slices.Contains(answer.Corroborated, v.Agent)
	}
	return map[string]any{"corroborated": answer.Corroborated, "claimed": answer.Claimed,
		"observations": answer.Observations, "tools": answer.Tools}
}

func rank(severity string) int {
	return slices.Index([]string{"INFORMATIONAL", "LOW", "MEDIUM", "HIGH", "CRITICAL"}, severity)
}

func aiResult(outcome triage.Outcome, verdicts []triage.Verdict, d stored, config TriageConfig) map[string]any {
	scores := map[string]float64{}
	for _, s := range outcome.Scores {
		scores[s.Agent] = s.Score
	}
	agents, candidates, analyses := map[string]float64{}, map[string]any{}, map[string]any{}
	for _, v := range verdicts {
		if !v.Eligible() {
			analyses[v.Agent] = map[string]any{"score": 0, "root_cause": "No violations on this artifact.",
				"suggested_fix": "", "violations": 0}
			continue
		}
		agents[v.Agent] = scores[v.Agent] // 0 when no scores were needed or the rule is uncalibrated
		candidates[v.Agent] = map[string]any{"score": scores[v.Agent], "violations": len(v.Evidence), "verdict": v}
		analyses[v.Agent] = map[string]any{"score": scores[v.Agent], "root_cause": d.Message, "suggested_fix": "",
			"scanner": d.Tool, "violations": len(v.Evidence)}
	}
	auto := slices.Contains([]string{triage.Owned, triage.Agreed, triage.Resolved}, outcome.Decision)
	var winner any
	if outcome.Winner != "" {
		winner = outcome.Winner
	}
	return map[string]any{
		"path": "ai_path", "reason": triage.Escalate, "decision": outcome.Decision, "agent": winner,
		"agents": agents, "candidates": candidates, "analyses": analyses, "margin": outcome.Margin,
		"auto_resolved": auto, "needs_approval": !auto, "skipped_agents": outcome.Excluded,
		"tool": d.Tool, "rule": d.Rule, "level": d.Level, "message": d.Message,
		"params": map[string]any{"theta": config.Theta, "w": config.Params.WeightHigh,
			"beta": config.Params.Beta, "delta": config.Params.Delta},
	}
}

func decide(ctx context.Context, q *db.Queries, row db.ConcordFinding, path, agent string, result map[string]any, reason, correlation string) error {
	body, err := json.Marshal(result)
	if err != nil {
		return err
	}
	agentText := pgtype.Text{String: agent, Valid: agent != ""}
	if err := q.SetFindingDecision(ctx, db.SetFindingDecisionParams{ID: row.ID, Path: path, Agent: agentText, Result: body}); err != nil {
		return err
	}
	_, err = q.AppendAudit(ctx, db.AppendAuditParams{FindingID: row.ID, Path: path, Reason: reason, Agent: agentText,
		CorrelationID: correlation, Actor: []byte(`{"subject":"concord-triage","kind":"system"}`)})
	return err
}
