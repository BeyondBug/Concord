package httpapi

import (
	"errors"
	"io"
	"log"
	"maps"
	"net/http"
	"regexp"
	"slices"

	"github.com/BeyondBug/Concord/internal/findings"
	"github.com/BeyondBug/Concord/internal/sarif"
	"github.com/BeyondBug/Concord/internal/store/db"
	"github.com/jackc/pgx/v5/pgtype"
)

const maxSarifBody = 20 << 20

var ingestCommit = regexp.MustCompile(`^[0-9a-fA-F]{7,64}$`)

// ingestSarif stores a SARIF log pushed by any tool as findings. The log is
// small enough to record in the request, so the job is finished on return.
func (s server) ingestSarif(w http.ResponseWriter, r *http.Request) {
	repo, commit := r.URL.Query().Get("repository"), r.URL.Query().Get("commit")
	if !repoName.MatchString(repo) || !ingestCommit.MatchString(commit) {
		problem(w, http.StatusUnprocessableEntity, "repository and commit query parameters are required")
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxSarifBody))
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		problem(w, http.StatusRequestEntityTooLarge, "SARIF log is larger than 20 MiB")
		return
	}
	if err != nil {
		problem(w, http.StatusBadRequest, "Could not read the body")
		return
	}
	results, err := sarif.Parse(body, "")
	if err != nil {
		problem(w, http.StatusBadRequest, "Not a valid SARIF 2.1.0 log")
		return
	}

	job, err := s.queries.CreateJob(r.Context(), db.CreateJobParams{
		Kind:       "sarif_ingest",
		Repository: pgtype.Text{String: repo, Valid: true},
		CommitSha:  pgtype.Text{String: commit, Valid: true},
	})
	if err != nil {
		dbProblem(w, err)
		return
	}
	// No checkout here, so fingerprints use line numbers.
	ids, recordErr := findings.Record(r.Context(), s.pool, job.ID, repo, commit, "", results)
	if recordErr == nil {
		tools := map[string]bool{}
		for _, result := range results {
			tools[result.Tool] = true
		}
		recordErr = findings.Triage(r.Context(), s.pool, ids, job.ID.String(), s.triage, slices.Collect(maps.Keys(tools))...)
	}
	finish := db.FinishJobAttemptParams{ID: job.ID, State: "done"}
	if recordErr != nil {
		log.Printf("ingest SARIF: %v", recordErr)
		finish.State, finish.Error = "failed", pgtype.Text{String: "could not store findings", Valid: true}
	}
	if err := s.queries.StartJobAttempt(r.Context(), db.StartJobAttemptParams{ID: job.ID, Attempts: 1}); err != nil {
		dbProblem(w, err)
		return
	}
	if err := s.queries.FinishJobAttempt(r.Context(), finish); err != nil {
		dbProblem(w, err)
		return
	}
	if recordErr != nil {
		problem(w, http.StatusServiceUnavailable, "Could not store the findings")
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]string{"job_id": job.ID.String()})
}
