package findings_test

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/BeyondBug/Concord/internal/findings"
	"github.com/BeyondBug/Concord/internal/holmes"
	"github.com/BeyondBug/Concord/internal/sarif"
	"github.com/BeyondBug/Concord/internal/store/db"
	"github.com/BeyondBug/Concord/internal/testdb"
	"github.com/BeyondBug/Concord/internal/triage"
	"github.com/jackc/pgx/v5/pgtype"
)

const cveMessage = "Package: openssl\nInstalled Version: 3.0.1\nFixed Version: 3.0.2"

// TestTriageGateAndArbitration is the step 17 contract: every finding gets a
// recorded gate reason, cross-tool duplicates take the fast path, and an agent
// can only appear as a candidate, let alone win, with evidence.
func TestTriageGateAndArbitration(t *testing.T) {
	pool := testdb.Pool(t)
	ctx := t.Context()
	q := db.New(pool)
	results := []sarif.Result{
		{Tool: "checkov", RuleID: "CKV2_AWS_6", Level: "error", File: "s3.tf", StartLine: 4}, // escalates: HIGH
		{Tool: "trivy", RuleID: "AWS-0086", Level: "error", File: "s3.tf", StartLine: 4},     // same place, same class
		{Tool: "trivy", RuleID: "CVE-2022-0778", Level: "warning", File: "go.mod", StartLine: 7, Message: cveMessage},
		{Tool: "semgrep", RuleID: "python.sqli", Level: "error", File: "app.py", StartLine: 10},
	}
	ids, err := findings.Record(ctx, pool, pgtype.UUID{}, "o/r", strings.Repeat("a", 40), "", results)
	if err != nil {
		t.Fatal(err)
	}
	if err := findings.Triage(ctx, pool, ids, "test", findings.DefaultTriage, "checkov", "trivy", "semgrep"); err != nil {
		t.Fatal(err)
	}

	want := []struct{ path, audit, agent string }{
		{"ai_path", "ESCALATE OWNER", "infra"},
		{"fast_path", "DUPLICATE", ""},
		{"fast_path", "RULE", ""},
		{"ai_path", "ESCALATE OWNER", "security"},
	}
	for i, id := range ids {
		row, err := q.GetFinding(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		timeline, _ := q.FindingTimeline(ctx, id)
		last := timeline[len(timeline)-1]
		if row.Path != want[i].path || last.Reason != want[i].audit || row.Agent.String != want[i].agent {
			t.Fatalf("%s: path %s, audit %q, agent %q", results[i].RuleID, row.Path, last.Reason, row.Agent.String)
		}
		var result struct {
			Remediation string                     `json:"remediation"`
			Candidates  map[string]json.RawMessage `json:"candidates"`
			Analyses    map[string]struct {
				Violations int `json:"violations"`
			} `json:"analyses"`
			Agents map[string]float64 `json:"agents"`
			Auto   *bool              `json:"auto_resolved"`
		}
		_ = json.Unmarshal(row.Result, &result)
		if results[i].RuleID == "CVE-2022-0778" && !strings.HasPrefix(result.Remediation, "Upgrade openssl") {
			t.Fatalf("remediation = %q", result.Remediation)
		}
		if row.Path == "ai_path" {
			if len(result.Candidates) != 1 || result.Candidates[want[i].agent] == nil || result.Auto == nil || !*result.Auto {
				t.Fatalf("%s candidates = %v", id, result.Candidates)
			}
			// The other agent ran and found nothing here: listed with zero violations, never a candidate.
			other := map[string]string{"infra": "security", "security": "infra"}[want[i].agent]
			if a, ok := result.Analyses[other]; !ok || a.Violations != 0 || len(result.Agents) != 1 {
				t.Fatalf("%s analyses = %+v agents = %v", id, result.Analyses, result.Agents)
			}
		}
	}
}

type stubWitness struct {
	agents []string
	err    error
	asked  []holmes.Subject
}

func (w *stubWitness) Corroborate(_ context.Context, s holmes.Subject) (holmes.Witness, error) {
	w.asked = append(w.asked, s)
	return holmes.Witness{Corroborated: w.agents}, w.err
}

// TestWitnessOnlyWhenAgentsDisagree is step 20: HolmesGPT's corroboration is
// e_k and only enters through β. Scanner agents that all say risky agree, so
// the witness is not asked; when a verdict disagrees, the confirmed agent's
// claim gets e_k = 1 and wins a tie it would otherwise send to a human.
func TestWitnessOnlyWhenAgentsDisagree(t *testing.T) {
	pool := testdb.Pool(t)
	ctx := t.Context()
	ids, err := findings.Record(ctx, pool, pgtype.UUID{}, "o/r", "", "", []sarif.Result{
		{Tool: "checkov", RuleID: "CKV_K8S_6", Level: "error", File: "deploy.yaml", StartLine: 3},
		{Tool: "semgrep", RuleID: "yaml.secret", Level: "error", File: "deploy.yaml", StartLine: 9},
	})
	if err != nil {
		t.Fatal(err)
	}
	config := findings.DefaultTriage
	unused := &stubWitness{agents: []string{"infra"}}
	config.Witness = unused
	if err := findings.Triage(ctx, pool, ids, "test", config, "checkov", "semgrep"); err != nil {
		t.Fatal(err)
	}
	if len(unused.asked) != 0 {
		t.Fatalf("agreeing agents must not wait for the witness: %+v", unused.asked)
	}

	precision := triage.Precision{"checkov/CKV_K8S_6": 0.8, "semgrep/yaml.secret": 0.8}
	disagree := func() []triage.Verdict {
		return []triage.Verdict{
			{Agent: "infra", Verdict: "risky", Severity: "HIGH", Evidence: []triage.Evidence{{File: "deploy.yaml", Line: 3, Rule: "CKV_K8S_6", Tool: "checkov"}}},
			{Agent: "security", Verdict: "acceptable", Severity: "HIGH", Evidence: []triage.Evidence{{File: "deploy.yaml", Line: 9, Rule: "yaml.secret", Tool: "semgrep"}}},
		}
	}
	row := db.ConcordFinding{Repo: "o/r", Artifact: "deploy.yaml"}
	for name, tc := range map[string]struct {
		witness  *stubWitness
		decision string
		record   string
	}{
		"confirmed":   {&stubWitness{agents: []string{"infra"}}, triage.Resolved, "corroborated"},
		"unconfirmed": {&stubWitness{agents: []string{}}, triage.Review, "corroborated"},
		"failing":     {&stubWitness{err: errors.New("holmes down")}, triage.Review, "error"},
	} {
		verdicts := disagree()
		record := findings.Corroborate(ctx, tc.witness, row, verdicts)
		outcome := triage.Arbitrate("infra", verdicts, precision, triage.Defaults)
		if outcome.Decision != tc.decision || record == nil || record[tc.record] == nil {
			t.Errorf("%s: %s, recorded %v", name, outcome.Decision, record)
		}
		if len(tc.witness.asked) != 1 || len(tc.witness.asked[0].Claims) != 1 || tc.witness.asked[0].Claims[0].Agent != "infra" {
			t.Errorf("%s: only the risky claim is put to the witness: %+v", name, tc.witness.asked)
		}
	}
}
