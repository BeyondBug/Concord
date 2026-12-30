package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/BeyondBug/Concord/internal/auth"
	"github.com/BeyondBug/Concord/internal/store/db"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

var agentName = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,63}$`)

func (s server) listPendingApprovals(w http.ResponseWriter, r *http.Request) {
	_, limit, ok := queryLimit(w, r, 100, 500)
	if !ok {
		return
	}
	rows, err := s.queries.PendingApprovals(r.Context(), limit)
	if err != nil {
		dbProblem(w, err)
		return
	}
	pending := make([]finding, 0, len(rows))
	for _, row := range rows {
		pending = append(pending, findingResponse(row))
	}
	writeJSON(w, http.StatusOK, map[string]any{"pending": pending, "total": len(pending)})
}

// finalize runs the one conditional write and its audit entry in a transaction.
// It returns pgx.ErrNoRows when another request already decided the finding.
func (s server) finalize(ctx context.Context, id, agent string, patch map[string]any, reason string, actor []byte) (db.ConcordFinding, error) {
	body, err := json.Marshal(patch)
	if err != nil {
		return db.ConcordFinding{}, err
	}
	var row db.ConcordFinding
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		q := db.New(tx)
		row, err = q.FinalizeFinding(ctx, db.FinalizeFindingParams{
			ID: id, Patch: body, Agent: pgtype.Text{String: agent, Valid: agent != ""}})
		if err != nil {
			return err
		}
		_, err = q.AppendAudit(ctx, db.AppendAuditParams{FindingID: id, Path: row.Path, Reason: reason,
			Agent: pgtype.Text{String: agent, Valid: agent != ""}, CorrelationID: "approval", Actor: actor})
		return err
	})
	return row, err
}

// lost explains why a finalize matched no row: missing, not a candidate, or decided.
func (s server) lost(w http.ResponseWriter, r *http.Request, id, agent string) {
	row, err := s.queries.GetFinding(r.Context(), id)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		problem(w, http.StatusNotFound, "Finding not found")
	case err != nil:
		dbProblem(w, err)
	default:
		var result struct {
			Pending bool               `json:"needs_approval"`
			Agents  map[string]float64 `json:"agents"`
		}
		_ = json.Unmarshal(row.Result, &result)
		if _, candidate := result.Agents[agent]; agent != "" && result.Pending && !candidate {
			problem(w, http.StatusBadRequest, "Agent "+agent+" was not a candidate for this finding")
			return
		}
		problem(w, http.StatusConflict, "Finding is not pending: it was already decided")
	}
}

func principalJSON(r *http.Request) (auth.Principal, []byte) {
	principal, _ := auth.PrincipalFromContext(r.Context())
	actor, _ := json.Marshal(principal)
	return principal, actor
}

func (s server) approveFinding(w http.ResponseWriter, r *http.Request) {
	id, agent := r.PathValue("finding_id"), r.PathValue("agent")
	if !findingID.MatchString(id) || !agentName.MatchString(agent) {
		problem(w, http.StatusUnprocessableEntity, "Invalid finding ID or agent")
		return
	}
	// The approver is the credential's principal; any body is ignored.
	principal, actor := principalJSON(r)
	response, err := s.approve(r.Context(), id, agent, principal, actor)
	if errors.Is(err, pgx.ErrNoRows) {
		s.lost(w, r, id, agent)
		return
	}
	if err != nil {
		dbProblem(w, err)
		return
	}
	writeJSON(w, http.StatusOK, response)
}

// approve finalizes the finding for agent and, for the one winner, opens the GitHub issue.
func (s server) approve(ctx context.Context, id, agent string, principal auth.Principal, actor []byte) (map[string]any, error) {
	patch := map[string]any{"approved_by": agent, "approver": principal, "approved_at": time.Now().UTC()}
	row, err := s.finalize(ctx, id, agent, patch, "human_approved: agent="+agent, actor)
	if err != nil {
		return nil, err
	}
	response := map[string]any{"status": "approved", "finding_id": id, "agent": agent, "approver": principal,
		"persisted": true, "github_url": nil, "github_error": nil}
	// Only the request that won the write gets here, so at most one issue is opened.
	if s.github.Token == "" {
		response["message"] = "Approved. Set GITHUB_TOKEN to also open a GitHub issue."
	} else if url, err := s.github.createIssue(ctx, row, agent, principal); err != nil {
		log.Printf("create GitHub issue for %s: %v", id, err)
		response["github_error"] = "could not create the GitHub issue"
	} else {
		response["github_url"] = url
		patch, _ := json.Marshal(map[string]string{"github_url": url})
		if err := s.queries.SetFindingResultField(ctx, db.SetFindingResultFieldParams{ID: id, Patch: patch}); err != nil {
			log.Printf("store GitHub issue URL for %s: %v", id, err)
		}
	}
	return response, nil
}

func (s server) reject(ctx context.Context, id, reason string, principal auth.Principal, actor []byte) error {
	patch := map[string]any{"rejected": true, "reject_reason": reason, "approver": principal, "rejected_at": time.Now().UTC()}
	_, err := s.finalize(ctx, id, "", patch, "human_rejected: "+reason, actor)
	return err
}

func (s server) rejectFinding(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("finding_id")
	reason := "rejected by reviewer"
	if r.URL.Query().Has("reason") {
		reason = r.URL.Query().Get("reason")
	}
	if !findingID.MatchString(id) || len(reason) > 500 {
		problem(w, http.StatusUnprocessableEntity, "Invalid finding ID or reason")
		return
	}
	principal, actor := principalJSON(r)
	if err := s.reject(r.Context(), id, reason, principal, actor); errors.Is(err, pgx.ErrNoRows) {
		s.lost(w, r, id, "")
		return
	} else if err != nil {
		dbProblem(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "rejected", "finding_id": id, "approver": principal,
		"persisted": true, "reason": reason})
}

func (s server) expireApprovals(w http.ResponseWriter, r *http.Request) {
	hours := 24.0
	if r.URL.Query().Has("max_age_hours") {
		value, err := strconv.ParseFloat(r.URL.Query().Get("max_age_hours"), 64)
		if err != nil || !(value > 0) || value > 24*3650 {
			problem(w, http.StatusUnprocessableEntity, "Invalid max_age_hours")
			return
		}
		hours = value
	}
	_, actor := principalJSON(r)
	expired := []string{}
	err := pgx.BeginFunc(r.Context(), s.pool, func(tx pgx.Tx) error {
		q := db.New(tx)
		rows, err := q.ExpireFindings(r.Context(), hours*3600)
		if err != nil {
			return err
		}
		for _, row := range rows {
			expired = append(expired, row.ID)
			if _, err := q.AppendAudit(r.Context(), db.AppendAuditParams{FindingID: row.ID, Path: row.Path,
				Reason:        fmt.Sprintf("approval_expired: pending longer than %g hours", hours),
				CorrelationID: "approval", Actor: actor}); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		dbProblem(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok", "expired": expired, "count": len(expired)})
}

// GitHub opens an issue for an approved finding.
type GitHub struct {
	Token string
	API   string // https://api.github.com unless overridden
}

func (g GitHub) createIssue(ctx context.Context, row db.ConcordFinding, agent string, approver auth.Principal) (string, error) {
	if !repoName.MatchString(row.Repo) {
		return "", fmt.Errorf("repository %q is not owner/name", row.Repo)
	}
	api := strings.TrimRight(g.API, "/")
	if api == "" {
		api = "https://api.github.com"
	}
	payload, _ := json.Marshal(map[string]string{
		"title": fmt.Sprintf("[Concord] %s %s in %s", row.Severity, row.RuleID.String, row.Artifact),
		"body": fmt.Sprintf("Finding `%s` was approved by %s with agent `%s`.\n\nRule: `%s`\nFile: `%s`\nCommit: `%s`\n",
			row.ID, approver.Subject, agent, row.RuleID.String, row.Artifact, row.CommitSha.String),
	})
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, api+"/repos/"+row.Repo+"/issues", bytes.NewReader(payload))
	if err != nil {
		return "", err
	}
	request.Header.Set("Authorization", "Bearer "+g.Token)
	request.Header.Set("Accept", "application/vnd.github+json")
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		return "", err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusCreated {
		return "", fmt.Errorf("GitHub returned HTTP %d", response.StatusCode)
	}
	var issue struct {
		URL string `json:"html_url"`
	}
	if err := json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(&issue); err != nil {
		return "", err
	}
	return issue.URL, nil
}
