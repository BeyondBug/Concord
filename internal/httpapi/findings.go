package httpapi

import (
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/BeyondBug/Concord/internal/store/db"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

var (
	findingID  = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,200}$`)
	severities = []string{"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL"}
	states     = []string{"open", "assigned", "suppressed", "false_positive", "resolved"}
)

type finding struct {
	ID          string          `json:"id"`
	Severity    string          `json:"severity"`
	Artifact    string          `json:"artifact"`
	Repo        string          `json:"repo"`
	Source      string          `json:"source"`
	Path        string          `json:"path"`
	Agent       *string         `json:"agent"`
	Result      json.RawMessage `json:"result"`
	Timestamp   time.Time       `json:"timestamp"`
	Fingerprint *string         `json:"fingerprint,omitempty"`
	State       string          `json:"state"`
	Assignee    *string         `json:"assignee"`
}

func findingResponse(row db.ConcordFinding) finding {
	return finding{
		ID: row.ID, Severity: row.Severity, Artifact: row.Artifact, Repo: row.Repo,
		Source: row.Source, Path: row.Path, Agent: nullable(row.Agent),
		Result: row.Result, Timestamp: row.CreatedAt.Time.UTC(),
		Fingerprint: nullable(row.Fingerprint), State: row.State, Assignee: nullable(row.Assignee),
	}
}

func nullable(value pgtype.Text) *string {
	if value.Valid {
		return &value.String
	}
	return nil
}

type findingStats struct {
	Total     int64 `json:"total"`
	Fast      int64 `json:"fast"`
	AI        int64 `json:"ai"`
	Tiebreaks int64 `json:"tiebreaks"`
}

func (s server) listFindings(w http.ResponseWriter, r *http.Request) {
	params, limit, ok := queryLimit(w, r, 50, 500)
	if !ok {
		return
	}
	severity, path, state := params.Get("severity"), params.Get("path"), params.Get("state")
	if params.Has("severity") && !slices.Contains(severities, strings.ToUpper(severity)) {
		problem(w, http.StatusUnprocessableEntity, "Invalid severity")
		return
	}
	if params.Has("path") && path != "fast_path" && path != "ai_path" && path != "pending" {
		problem(w, http.StatusUnprocessableEntity, "Invalid path")
		return
	}
	if params.Has("state") && !slices.Contains(states, state) {
		problem(w, http.StatusUnprocessableEntity, "Invalid state")
		return
	}
	severityFilter := pgtype.Text{String: strings.ToUpper(severity), Valid: params.Has("severity")}
	pathFilter := pgtype.Text{String: path, Valid: params.Has("path")}
	rows, err := s.queries.ListFindings(r.Context(), db.ListFindingsParams{
		Severity: severityFilter, Path: pathFilter, RowLimit: limit,
		State: pgtype.Text{String: state, Valid: params.Has("state")},
	})
	if err != nil {
		dbProblem(w, err)
		return
	}
	counts, err := s.queries.FindingCounts(r.Context())
	if err != nil {
		dbProblem(w, err)
		return
	}
	stats := findingStats{}
	for _, row := range counts {
		stats.Total += row.Total
		stats.Fast += row.Fast
		stats.AI += row.Ai
		stats.Tiebreaks += row.Tiebreaks
	}

	findings := make([]finding, 0, len(rows))
	for _, row := range rows {
		findings = append(findings, findingResponse(row))
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"findings": findings, "stats": stats, "llm_provider": s.provider,
		"filters": map[string]*string{
			"severity": nullable(pgtype.Text{String: severity, Valid: params.Has("severity")}),
			"path":     nullable(pathFilter),
			"state":    nullable(pgtype.Text{String: state, Valid: params.Has("state")}),
		},
	})
}

func (s server) severityBreakdown(w http.ResponseWriter, r *http.Request) {
	counts, err := s.queries.FindingCounts(r.Context())
	if err != nil {
		dbProblem(w, err)
		return
	}
	bySeverity := make(map[string]int64, len(counts))
	for _, row := range counts {
		bySeverity[row.Severity] = row.Total
	}
	writeJSON(w, http.StatusOK, map[string]any{"by_severity": bySeverity})
}

func (s server) listIncidents(w http.ResponseWriter, r *http.Request) {
	_, limit, ok := queryLimit(w, r, 50, 200)
	if !ok {
		return
	}
	rows, err := s.queries.ListIncidents(r.Context(), limit)
	if err != nil {
		dbProblem(w, err)
		return
	}
	type incident struct {
		Artifact    string    `json:"artifact"`
		Count       int64     `json:"count"`
		MaxSeverity string    `json:"max_severity"`
		Unresolved  int64     `json:"unresolved"`
		LastSeen    time.Time `json:"last_seen"`
	}
	incidents := make([]incident, 0, len(rows))
	for _, row := range rows {
		incidents = append(incidents, incident{
			Artifact: row.Artifact, Count: row.FindingCount, MaxSeverity: row.MaxSeverity,
			Unresolved: row.Unresolved, LastSeen: row.LastSeen.Time.UTC(),
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"incidents": incidents, "total": len(incidents)})
}

func (s server) lookupFinding(w http.ResponseWriter, r *http.Request) (db.ConcordFinding, bool) {
	id := r.PathValue("finding_id")
	if !findingID.MatchString(id) {
		problem(w, http.StatusUnprocessableEntity, "Invalid finding ID")
		return db.ConcordFinding{}, false
	}
	row, err := s.queries.GetFinding(r.Context(), id)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		problem(w, http.StatusNotFound, "Finding not found")
	case err != nil:
		dbProblem(w, err)
	default:
		return row, true
	}
	return db.ConcordFinding{}, false
}

func (s server) getFinding(w http.ResponseWriter, r *http.Request) {
	if row, ok := s.lookupFinding(w, r); ok {
		writeJSON(w, http.StatusOK, findingResponse(row))
	}
}

func (s server) getFindingDetail(w http.ResponseWriter, r *http.Request) {
	row, ok := s.lookupFinding(w, r)
	if !ok {
		return
	}
	entries, err := s.queries.FindingTimeline(r.Context(), row.ID)
	if err != nil {
		dbProblem(w, err)
		return
	}
	type decision struct {
		Agents       map[string]float64 `json:"agents"`
		AutoResolved *bool              `json:"auto_resolved"`
		ApprovedBy   *string            `json:"approved_by"`
		Approver     json.RawMessage    `json:"approver,omitempty"`
		Rejected     bool               `json:"rejected"`
		Expired      bool               `json:"expired"`
		Skipped      map[string]string  `json:"skipped_agents"`
	}
	var detail decision
	if err := json.Unmarshal(row.Result, &detail); err != nil {
		dbProblem(w, err)
		return
	}
	if detail.Agents == nil {
		detail.Agents = map[string]float64{}
	}
	if detail.Skipped == nil {
		detail.Skipped = map[string]string{}
	}
	writeJSON(w, http.StatusOK, struct {
		Finding  finding      `json:"finding"`
		Timeline []auditEntry `json:"timeline"`
		decision
	}{Finding: findingResponse(row), Timeline: auditResponses(entries), decision: detail})
}
