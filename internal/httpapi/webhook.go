package httpapi

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/BeyondBug/Concord/internal/store/db"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

// Enqueue queues a scan of one commit and returns the job record.
type Enqueue func(ctx context.Context, repository, cloneURL, commitSHA string) (db.ConcordJob, error)

const maxWebhookBody = 5 << 20

var (
	commitSHA = regexp.MustCompile(`^([0-9a-f]{40}|[0-9a-f]{64})$`)
	repoName  = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}$`)
)

func (s server) githubWebhook(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxWebhookBody))
	if err != nil {
		problem(w, http.StatusRequestEntityTooLarge, "Body too large")
		return
	}
	if !validSignature(s.webhookSecret, body, r.Header.Get("X-Hub-Signature-256")) {
		problem(w, http.StatusUnauthorized, "Invalid webhook signature")
		return
	}
	var push struct {
		Repository struct {
			FullName string `json:"full_name"`
			CloneURL string `json:"clone_url"`
		} `json:"repository"`
		HeadCommit *struct {
			ID string `json:"id"`
		} `json:"head_commit"`
	}
	if err := json.Unmarshal(body, &push); err != nil {
		problem(w, http.StatusBadRequest, "Body must be a JSON object")
		return
	}
	switch event := r.Header.Get("X-GitHub-Event"); event {
	case "ping":
		writeJSON(w, http.StatusAccepted, map[string]string{"status": "pong"})
		return
	case "issue_comment":
		s.githubComment(w, r, body)
		return
	case "push", "":
	default:
		writeJSON(w, http.StatusAccepted, map[string]string{"status": "ignored", "reason": "not a push event"})
		return
	}
	repo := push.Repository.FullName
	if push.HeadCommit == nil {
		// Branch deletions carry no head commit: nothing to scan.
		writeJSON(w, http.StatusAccepted, map[string]string{"status": "ignored", "reason": "no head_commit in payload", "repo": repo})
		return
	}
	sha := push.HeadCommit.ID
	if !commitSHA.MatchString(sha) {
		problem(w, http.StatusBadRequest, "head_commit.id is not a commit SHA")
		return
	}
	if !repoName.MatchString(repo) || !s.allowedCloneURL(push.Repository.CloneURL) {
		problem(w, http.StatusBadRequest, "repository is not an allowed HTTPS clone URL")
		return
	}
	job, err := s.enqueue(r.Context(), repo, push.Repository.CloneURL, sha)
	if err != nil {
		log.Printf("queue scan: %v", err)
		problem(w, http.StatusServiceUnavailable, "Could not queue the scan")
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]string{
		"status": "queued", "job_id": job.ID.String(), "repo": repo, "commit": sha,
	})
}

func validSignature(secret, body []byte, header string) bool {
	given, ok := strings.CutPrefix(header, "sha256=")
	if !ok || len(secret) == 0 {
		return false
	}
	want, err := hex.DecodeString(given)
	if err != nil {
		return false
	}
	mac := hmac.New(sha256.New, secret)
	mac.Write(body)
	return hmac.Equal(mac.Sum(nil), want)
}

// allowedCloneURL keeps the worker from fetching arbitrary hosts or local paths.
func (s server) allowedCloneURL(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && u.Scheme == "https" && u.User == nil && u.RawQuery == "" && u.Fragment == "" &&
		slices.Contains(s.gitHosts, strings.ToLower(u.Hostname()))
}

func (s server) getJob(w http.ResponseWriter, r *http.Request) {
	var id pgtype.UUID
	if err := id.Scan(r.PathValue("job_id")); err != nil {
		problem(w, http.StatusUnprocessableEntity, "Invalid job ID")
		return
	}
	job, err := s.queries.GetJob(r.Context(), id)
	if errors.Is(err, pgx.ErrNoRows) {
		problem(w, http.StatusNotFound, "Job not found")
		return
	}
	if err != nil {
		dbProblem(w, err)
		return
	}
	out := map[string]any{
		"id": job.ID.String(), "kind": job.Kind, "state": job.State, "attempts": job.Attempts,
		"error": nullable(job.Error), "finding_ids": job.FindingIds, "created_at": job.CreatedAt.Time.UTC(),
		"finished_at": nil,
	}
	if job.Repository.Valid {
		out["repository"] = job.Repository.String
	}
	if job.CommitSha.Valid {
		out["commit"] = job.CommitSha.String
	}
	if job.FinishedAt.Valid {
		out["finished_at"] = job.FinishedAt.Time.UTC()
	}
	writeJSON(w, http.StatusOK, out)
}
