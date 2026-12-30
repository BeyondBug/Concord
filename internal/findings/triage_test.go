package findings_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/BeyondBug/Concord/internal/findings"
	"github.com/BeyondBug/Concord/internal/sarif"
	"github.com/BeyondBug/Concord/internal/store/db"
	"github.com/BeyondBug/Concord/internal/testdb"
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
