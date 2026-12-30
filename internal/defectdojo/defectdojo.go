// Package defectdojo imports findings from DefectDojo, triages them with
// Concord, and writes each decision back as a tag and a note.
package defectdojo

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/BeyondBug/Concord/internal/findings"
	"github.com/BeyondBug/Concord/internal/sarif"
	"github.com/BeyondBug/Concord/internal/store/db"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
)

// TagPrefix marks findings Concord has already decided; they are skipped on later runs.
const TagPrefix = "concord:"

// Client talks to the DefectDojo API v2 with an API token.
type Client struct {
	URL   string // base URL, e.g. https://defectdojo.example.com
	Token string
	HTTP  *http.Client
}

// Finding is the part of a DefectDojo finding Concord reads.
type Finding struct {
	ID               int      `json:"id"`
	Title            string   `json:"title"`
	Severity         string   `json:"severity"`
	Description      string   `json:"description"`
	FilePath         string   `json:"file_path"`
	Line             int      `json:"line"`
	VulnIDFromTool   string   `json:"vuln_id_from_tool"`
	Tags             []string `json:"tags"`
	VulnerabilityIDs []struct {
		ID string `json:"vulnerability_id"`
	} `json:"vulnerability_ids"`
	Related struct {
		Test struct {
			CommitHash string `json:"commit_hash"`
			TestType   struct {
				Name string `json:"name"`
			} `json:"test_type"`
		} `json:"test"`
	} `json:"related_fields"`
}

func (c Client) do(ctx context.Context, method, path string, query url.Values, body any, out any) error {
	base, err := url.Parse(strings.TrimRight(c.URL, "/"))
	if err != nil || (base.Scheme != "https" && base.Scheme != "http") || base.Host == "" {
		return fmt.Errorf("DefectDojo URL must be http(s)://host, got %q", c.URL)
	}
	target := base.JoinPath(path)
	target.RawQuery = query.Encode()
	var reader io.Reader
	if body != nil {
		payload, err := json.Marshal(body)
		if err != nil {
			return err
		}
		reader = strings.NewReader(string(payload))
	}
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, method, target.String(), reader)
	if err != nil {
		return err
	}
	request.Header.Set("Authorization", "Token "+c.Token)
	request.Header.Set("Accept", "application/json")
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	client := c.HTTP
	if client == nil {
		client = http.DefaultClient
	}
	response, err := client.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode/100 != 2 {
		detail, _ := io.ReadAll(io.LimitReader(response.Body, 512))
		return fmt.Errorf("DefectDojo %s %s: HTTP %d: %s", method, path, response.StatusCode, strings.TrimSpace(string(detail)))
	}
	if out == nil {
		return nil
	}
	return json.NewDecoder(io.LimitReader(response.Body, 64<<20)).Decode(out)
}

// ActiveFindings lists every active finding of one product, oldest first.
func (c Client) ActiveFindings(ctx context.Context, product int) ([]Finding, error) {
	const page = 100
	var all []Finding
	for offset := 0; ; offset += page {
		var body struct {
			Count   int       `json:"count"`
			Results []Finding `json:"results"`
		}
		query := url.Values{"test__engagement__product": {strconv.Itoa(product)}, "active": {"true"},
			"related_fields": {"true"}, "o": {"id"}, "limit": {strconv.Itoa(page)}, "offset": {strconv.Itoa(offset)}}
		if err := c.do(ctx, http.MethodGet, "/api/v2/findings/", query, nil, &body); err != nil {
			return nil, err
		}
		all = append(all, body.Results...)
		if len(body.Results) < page || len(all) >= body.Count {
			return all, nil
		}
	}
}

// Result converts a DefectDojo finding into the form Concord records.
func Result(f Finding) sarif.Result {
	tool := strings.ToLower(strings.Fields(f.Related.Test.TestType.Name + " defectdojo")[0])
	rule := f.VulnIDFromTool
	if rule == "" && len(f.VulnerabilityIDs) > 0 {
		rule = f.VulnerabilityIDs[0].ID
	}
	if rule == "" {
		rule = f.Title
	}
	level := map[string]string{"Critical": "critical", "High": "error", "Medium": "warning", "Low": "note", "Info": "none"}[f.Severity]
	if level == "" {
		level = "warning"
	}
	message := f.Title
	if f.Description != "" {
		message += "\n\n" + truncate(f.Description, 4096)
	}
	// Parsers such as Checkov's report "/main.tf"; Concord's own scans use repository-relative paths.
	return sarif.Result{Tool: tool, RuleID: truncate(rule, 200), Level: level, Message: message,
		File: strings.TrimPrefix(f.FilePath, "/"), StartLine: max(f.Line, 0), EndLine: max(f.Line, 0)}
}

// truncate cuts s to at most n bytes without splitting a UTF-8 character.
func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return strings.ToValidUTF8(s[:n], "")
}

// Report counts what one Sync did.
type Report struct{ Read, Skipped, Triaged, WrittenBack int }

// Sync imports the product's active findings, triages the new ones and writes
// the decision back. Findings already tagged concord:* are left alone.
func Sync(ctx context.Context, client Client, pool *pgxpool.Pool, product int, repo string, config findings.TriageConfig) (Report, error) {
	all, err := client.ActiveFindings(ctx, product)
	if err != nil {
		return Report{}, err
	}
	report := Report{Read: len(all)}
	var todo []Finding
	var results []sarif.Result
	ran := map[string]bool{}
	for _, f := range all {
		if decided(f) {
			report.Skipped++
			continue
		}
		todo = append(todo, f)
		r := Result(f)
		results = append(results, r)
		ran[r.Tool] = true
	}
	if len(todo) == 0 {
		return report, nil
	}
	ids, err := findings.Record(ctx, pool, pgtype.UUID{}, repo, "", "", results)
	if err != nil {
		return report, err
	}
	tools := make([]string, 0, len(ran))
	for tool := range ran {
		tools = append(tools, tool)
	}
	correlation := "defectdojo:product:" + strconv.Itoa(product)
	if err := findings.Triage(ctx, pool, ids, correlation, config, tools...); err != nil {
		return report, err
	}
	report.Triaged = len(ids)
	q := db.New(pool)
	for i, f := range todo {
		row, err := q.GetFinding(ctx, ids[i])
		if err != nil {
			return report, err
		}
		tag, note := Decision(row)
		if err := client.do(ctx, http.MethodPost, fmt.Sprintf("/api/v2/findings/%d/notes/", f.ID), nil,
			map[string]any{"entry": note}, nil); err != nil {
			return report, err
		}
		// The tag goes last: it is what marks the finding as done.
		if err := client.do(ctx, http.MethodPost, fmt.Sprintf("/api/v2/findings/%d/tags/", f.ID), nil,
			map[string][]string{"tags": {tag}}, nil); err != nil {
			return report, err
		}
		report.WrittenBack++
	}
	return report, nil
}

func decided(f Finding) bool {
	for _, tag := range f.Tags {
		if strings.HasPrefix(tag, TagPrefix) {
			return true
		}
	}
	return false
}

// Decision renders a triaged Concord finding as a DefectDojo tag and note.
func Decision(row db.ConcordFinding) (tag, note string) {
	var result struct {
		Reason      string `json:"reason"`
		Decision    string `json:"decision"`
		Agent       string `json:"agent"`
		Remediation string `json:"remediation"`
	}
	_ = json.Unmarshal(row.Result, &result)
	outcome := result.Reason
	if row.Path == "ai_path" && result.Decision != "" {
		outcome = result.Decision
	}
	if outcome == "" {
		outcome = "PENDING"
	}
	tag = TagPrefix + strings.ReplaceAll(strings.ToLower(outcome), "_", "-")
	note = fmt.Sprintf("Concord triage of finding %s: %s.", row.ID, outcome)
	if result.Agent != "" {
		note += " Winning agent: " + result.Agent + "."
	}
	if outcome == "HUMAN_REVIEW" {
		note += " Agents disagree; a person must approve one in Concord."
	}
	if result.Remediation != "" {
		note += " Remediation: " + result.Remediation
	}
	return tag, note
}
