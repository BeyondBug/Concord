// Package report posts one combined Concord comment on each pull request that
// contains a scanned commit: what was found, what triage decided, and for
// escalated findings an AI-suggested root cause, fix and rollback steps.
package report

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/BeyondBug/Concord/internal/llm"
	"github.com/BeyondBug/Concord/internal/store/db"
	"github.com/BeyondBug/Concord/internal/triage"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Marker identifies Concord's comment so later runs update it instead of adding another.
const Marker = "<!-- concord:scan-report -->"

const (
	maxSuggestions = 10 // model calls per run
	maxListed      = 25 // findings shown in the comment
	maxBody        = 60000
)

// GitHub is the API the comment goes to.
type GitHub struct {
	Token string
	API   string // https://api.github.com unless overridden
	HTTP  *http.Client
}

// Run asks for suggestions on the run's escalated findings, stores them on the
// findings, and upserts the comment on every open PR containing sha. Failures
// are logged, never returned: a report must not fail a scan.
func Run(ctx context.Context, pool *pgxpool.Pool, gh GitHub, model llm.Provider, repo, sha string, ids []string) {
	q := db.New(pool)
	var rows []db.ConcordFinding
	for _, id := range ids {
		row, err := q.GetFinding(ctx, id)
		if err != nil {
			log.Printf("report %s@%s: read %s: %v", repo, sha, id, err)
			return
		}
		rows = append(rows, row)
	}
	suggestions := map[string]llm.Suggestion{}
	asked := 0
	for _, row := range rows {
		if model == nil || row.Path != "ai_path" || asked == maxSuggestions {
			continue
		}
		asked++
		s, err := suggest(ctx, model, row)
		if err != nil {
			log.Printf("report %s: AI suggestion for %s: %v", repo, row.ID, err)
			continue
		}
		suggestions[row.ID] = s
		patch, _ := json.Marshal(map[string]any{"suggestion": s})
		if err := q.SetFindingResultField(ctx, db.SetFindingResultFieldParams{ID: row.ID, Patch: patch}); err != nil {
			log.Printf("report %s: store suggestion for %s: %v", repo, row.ID, err)
		}
	}
	if gh.Token == "" {
		return
	}
	body := Render(sha, rows, suggestions)
	if err := gh.Upsert(ctx, repo, sha, body); err != nil {
		log.Printf("report %s@%s: %v", repo, sha, err)
	}
}

func suggest(ctx context.Context, model llm.Provider, row db.ConcordFinding) (llm.Suggestion, error) {
	var result struct {
		Message    string `json:"message"`
		Candidates map[string]struct {
			Verdict triage.Verdict `json:"verdict"`
		} `json:"candidates"`
	}
	_ = json.Unmarshal(row.Result, &result)
	f := llm.Finding{ID: row.ID, Repo: row.Repo, Severity: row.Severity, Artifact: row.Artifact, Tool: row.Source,
		Rule: row.RuleID.String, Message: result.Message}
	for _, c := range result.Candidates {
		f.Evidence = append(f.Evidence, c.Verdict.Evidence...)
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	return llm.Suggest(ctx, model, f)
}

// Render writes the comment. Model-written text only appears inside blocks
// labeled llm.Label; everything else comes from Concord's own records.
func Render(sha string, rows []db.ConcordFinding, suggestions map[string]llm.Suggestion) string {
	var b strings.Builder
	fast, escalated, pending := 0, 0, 0
	for _, row := range rows {
		var r struct {
			NeedsApproval bool `json:"needs_approval"`
		}
		_ = json.Unmarshal(row.Result, &r)
		switch {
		case row.Path == "fast_path":
			fast++
		case row.Path == "ai_path":
			escalated++
			if r.NeedsApproval {
				pending++
			}
		}
	}
	fmt.Fprintf(&b, "%s\n## Concord scan of `%s`\n\n", Marker, short(sha))
	fmt.Fprintf(&b, "%d findings: %d handled on the fast path (duplicates and known fixes), %d escalated, %d waiting for a person.\n",
		len(rows), fast, escalated, pending)
	listed := 0
	for _, row := range rows {
		if row.Path != "ai_path" {
			continue
		}
		if listed == maxListed {
			fmt.Fprintf(&b, "\n_%d more escalated findings are in the Concord dashboard._\n", escalated-listed)
			break
		}
		listed++
		var r struct {
			Decision      string             `json:"decision"`
			NeedsApproval bool               `json:"needs_approval"`
			Agents        map[string]float64 `json:"agents"`
		}
		_ = json.Unmarshal(row.Result, &r)
		place := row.Artifact
		if row.StartLine.Valid {
			place = fmt.Sprintf("%s:%d", place, row.StartLine.Int32)
		}
		fmt.Fprintf(&b, "\n### %s `%s` in `%s`\n\n", row.Severity, cell(row.RuleID.String), cell(place))
		fmt.Fprintf(&b, "Finding `%s` from %s. Triage: **%s**", row.ID, row.Source, r.Decision)
		if row.Agent.Valid {
			fmt.Fprintf(&b, ", owner `%s`", row.Agent.String)
		}
		b.WriteString(".\n")
		if r.NeedsApproval {
			b.WriteString("\nThe agents disagree. Someone with write access can decide by commenting one of:\n\n```text\n")
			for agent := range r.Agents {
				fmt.Fprintf(&b, "/approve %s %s\n", agent, row.ID)
			}
			fmt.Fprintf(&b, "/reject %s <reason>\n```\n", row.ID)
		}
		if s, ok := suggestions[row.ID]; ok {
			fmt.Fprintf(&b, "\n<details><summary><b>%s</b> (%s, %s): root cause, fix and rollback</summary>\n\n", s.Label, s.Provider, cell(s.Model))
			fmt.Fprintf(&b, "**Root cause.** %s\n\n**Suggested fix.**\n\n```text\n%s\n```\n", s.RootCause, fence(s.Fix))
			if len(s.Rollback) > 0 {
				b.WriteString("\n**Rollback.** Concord never runs these. A person applies them after approving the change:\n\n")
				for i, step := range s.Rollback {
					fmt.Fprintf(&b, "%d. %s\n", i+1, strings.ReplaceAll(step, "\n", " "))
				}
			}
			b.WriteString("\n</details>\n")
		}
	}
	out := b.String()
	if len(out) > maxBody {
		out = strings.ToValidUTF8(out[:maxBody], "") + "\n\n_Truncated. See the Concord dashboard._\n"
	}
	return out
}

func short(sha string) string { return sha[:min(len(sha), 12)] }

// cell keeps scanner-controlled text from breaking out of inline code.
func cell(s string) string { return strings.NewReplacer("`", "'", "\n", " ").Replace(s) }

// fence keeps model text from closing the code block early.
func fence(s string) string { return strings.ReplaceAll(s, "```", "'''") }

func (g GitHub) call(ctx context.Context, method, path string, body, out any) (int, error) {
	api := strings.TrimRight(g.API, "/")
	if api == "" {
		api = "https://api.github.com"
	}
	var reader io.Reader
	if body != nil {
		payload, _ := json.Marshal(body)
		reader = bytes.NewReader(payload)
	}
	request, err := http.NewRequestWithContext(ctx, method, api+path, reader)
	if err != nil {
		return 0, err
	}
	request.Header.Set("Authorization", "Bearer "+g.Token)
	request.Header.Set("Accept", "application/vnd.github+json")
	client := g.HTTP
	if client == nil {
		client = http.DefaultClient
	}
	response, err := client.Do(request)
	if err != nil {
		return 0, err
	}
	defer response.Body.Close()
	if response.StatusCode/100 != 2 {
		return response.StatusCode, fmt.Errorf("GitHub %s %s: HTTP %d", method, path, response.StatusCode)
	}
	if out != nil {
		return response.StatusCode, json.NewDecoder(io.LimitReader(response.Body, 32<<20)).Decode(out)
	}
	return response.StatusCode, nil
}

// Upsert puts body on every open PR containing sha: it edits Concord's existing
// comment there, or adds one, so each PR carries exactly one Concord comment.
func (g GitHub) Upsert(ctx context.Context, repo, sha string, body string) error {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	var pulls []struct {
		Number int    `json:"number"`
		State  string `json:"state"`
	}
	if _, err := g.call(ctx, http.MethodGet, "/repos/"+repo+"/commits/"+sha+"/pulls", nil, &pulls); err != nil {
		return err
	}
	for _, pr := range pulls {
		if pr.State != "open" {
			continue
		}
		if err := g.upsertOn(ctx, repo, pr.Number, body); err != nil {
			return err
		}
	}
	return nil
}

func (g GitHub) upsertOn(ctx context.Context, repo string, number int, body string) error {
	for page := 1; ; page++ {
		var comments []struct {
			ID   int64  `json:"id"`
			Body string `json:"body"`
		}
		path := fmt.Sprintf("/repos/%s/issues/%d/comments?per_page=100&page=%d", repo, number, page)
		if _, err := g.call(ctx, http.MethodGet, path, nil, &comments); err != nil {
			return err
		}
		for _, c := range comments {
			if !strings.HasPrefix(c.Body, Marker) {
				continue
			}
			// Someone else can paste the marker; only a comment we may edit is ours.
			status, err := g.call(ctx, http.MethodPatch, fmt.Sprintf("/repos/%s/issues/comments/%d", repo, c.ID),
				map[string]string{"body": body}, nil)
			if err == nil {
				return nil
			}
			if status != http.StatusForbidden && status != http.StatusNotFound {
				return err
			}
		}
		if len(comments) < 100 {
			break
		}
	}
	_, err := g.call(ctx, http.MethodPost, fmt.Sprintf("/repos/%s/issues/%d/comments", repo, number),
		map[string]string{"body": body}, nil)
	return err
}
