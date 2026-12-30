package report_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/BeyondBug/Concord/internal/findings"
	"github.com/BeyondBug/Concord/internal/llm"
	"github.com/BeyondBug/Concord/internal/report"
	"github.com/BeyondBug/Concord/internal/sarif"
	"github.com/BeyondBug/Concord/internal/store/db"
	"github.com/BeyondBug/Concord/internal/testdb"
	"github.com/jackc/pgx/v5/pgtype"
)

// fakeModel answers every finding and records the evidence it was shown.
type fakeModel struct{ prompts []string }

func (m *fakeModel) Complete(_ context.Context, r llm.Request) (llm.Response, error) {
	m.prompts = append(m.prompts, r.User)
	return llm.Response{Provider: "fake", Model: "fake-1", Text: `{"root_cause":"Runs as root.",` +
		"\"suggested_fix\":\"set runAsNonRoot ``` true\",\"rollback_steps\":[\"git revert the fix\",\"redeploy\"]}"}, nil
}

type comment struct {
	ID         int64  `json:"id"`
	Body       string `json:"body"`
	foreign    bool   // someone else's comment: PATCH is refused
	pullNumber int
}

// fakeGitHub serves the commit's PRs and keeps their comments.
type fakeGitHub struct {
	mu       sync.Mutex
	comments []*comment
}

func (g *fakeGitHub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	g.mu.Lock()
	defer g.mu.Unlock()
	var number int
	var id int64
	match := func(format string, v any) bool { _, err := fmt.Sscanf(r.URL.Path, format, v); return err == nil }
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/repos/o/r/commits/abc123/pulls":
		_ = json.NewEncoder(w).Encode([]map[string]any{{"number": 7, "state": "open"}, {"number": 8, "state": "closed"}})
	case r.Method == http.MethodGet && match("/repos/o/r/issues/%d/comments", &number):
		list := []*comment{}
		for _, c := range g.comments {
			if c.pullNumber == number {
				list = append(list, c)
			}
		}
		_ = json.NewEncoder(w).Encode(list)
	case r.Method == http.MethodPost && match("/repos/o/r/issues/%d/comments", &number):
		var body comment
		_ = json.NewDecoder(r.Body).Decode(&body)
		body.ID, body.pullNumber = int64(len(g.comments)+100), number
		g.comments = append(g.comments, &body)
		w.WriteHeader(http.StatusCreated)
	case r.Method == http.MethodPatch && match("/repos/o/r/issues/comments/%d", &id):
		for _, c := range g.comments {
			if c.ID == id && !c.foreign {
				var body comment
				_ = json.NewDecoder(r.Body).Decode(&body)
				c.Body = body.Body
				return
			}
		}
		http.Error(w, "forbidden", http.StatusForbidden)
	default:
		http.NotFound(w, r)
	}
}

func TestOneCommentPerPullRequest(t *testing.T) {
	pool := testdb.Pool(t)
	ctx := t.Context()
	ids, err := findings.Record(ctx, pool, pgtype.UUID{}, "o/r", "abc123", "", []sarif.Result{
		{Tool: "checkov", RuleID: "CKV_K8S_6", Level: "error", File: "deploy.yaml", StartLine: 3, Message: "Containers should not run as root"},
		{Tool: "semgrep", RuleID: "yaml.secret", Level: "error", File: "deploy.yaml", StartLine: 9},
		{Tool: "checkov", RuleID: "CKV_K8S_6", Level: "error", File: "deploy.yaml", StartLine: 3}, // duplicate
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := findings.Triage(ctx, pool, ids, "test", findings.DefaultTriage, "checkov", "semgrep"); err != nil {
		t.Fatal(err)
	}

	// Someone pasted the marker into their own comment: Concord must not count it as its own.
	github := &fakeGitHub{comments: []*comment{{ID: 1, Body: report.Marker + " pasted", foreign: true, pullNumber: 7}}}
	server := httptest.NewServer(github)
	defer server.Close()
	model := &fakeModel{}
	gh := report.GitHub{Token: "t", API: server.URL}

	report.Run(ctx, pool, gh, model, "o/r", "abc123", ids)
	report.Run(ctx, pool, gh, model, "o/r", "abc123", ids) // a retried job edits, never adds

	ours := 0
	var body string
	for _, c := range github.comments {
		if c.pullNumber == 8 {
			t.Error("commented on a closed PR")
		}
		if !c.foreign {
			ours++
			body = c.Body
		}
	}
	if ours != 1 {
		t.Fatalf("want exactly one Concord comment on PR 7, got %d", ours)
	}
	for _, want := range []string{report.Marker, "3 findings", "AI suggestion", "fake-1", "Root cause.", "Rollback.",
		"1. git revert the fix", "Concord never runs these"} {
		if !strings.Contains(body, want) {
			t.Errorf("comment lacks %q:\n%s", want, body)
		}
	}
	if strings.Contains(body, "``` true") {
		t.Errorf("model text closed the code fence early:\n%s", body)
	}
	if len(model.prompts) == 0 || !strings.Contains(strings.Join(model.prompts, "\n"), `"line":9`) {
		t.Fatalf("the prompt must carry the scan evidence: %v", model.prompts)
	}

	// The suggestion is stored on the finding, labeled.
	row, err := db.New(pool).GetFinding(ctx, ids[0])
	if err != nil {
		t.Fatal(err)
	}
	var result struct {
		Suggestion llm.Suggestion `json:"suggestion"`
	}
	_ = json.Unmarshal(row.Result, &result)
	if row.Path == "ai_path" && result.Suggestion.Label != llm.Label {
		t.Errorf("stored suggestion is not labeled: %s", row.Result)
	}
}

func TestRenderWithoutModel(t *testing.T) {
	body := report.Render("abc", nil, nil)
	if !strings.HasPrefix(body, report.Marker) || strings.Contains(body, "AI suggestion") {
		t.Fatalf("%s", body)
	}
}
