package httpapi

import (
	"encoding/json"
	"net/http"
	"time"

	"github.com/BeyondBug/Concord/internal/store/db"
	"github.com/jackc/pgx/v5/pgtype"
)

type auditEntry struct {
	FindingID     string          `json:"finding_id"`
	Path          string          `json:"path"`
	Reason        string          `json:"reason"`
	Agent         *string         `json:"agent"`
	CorrelationID string          `json:"correlation_id"`
	Timestamp     time.Time       `json:"timestamp"`
	Actor         json.RawMessage `json:"actor,omitempty"`
	PrevHash      string          `json:"prev_hash"`
	Hash          string          `json:"hash"`
}

func auditResponses(rows []db.ConcordAudit) []auditEntry {
	entries := make([]auditEntry, 0, len(rows))
	for _, row := range rows {
		entries = append(entries, auditEntry{
			FindingID: row.FindingID, Path: row.Path, Reason: row.Reason,
			Agent: nullable(row.Agent), CorrelationID: row.CorrelationID, Timestamp: row.CreatedAt.Time.UTC(),
			Actor: row.Actor, PrevHash: row.PrevHash, Hash: row.Hash,
		})
	}
	return entries
}

func (s server) verifyAudit(w http.ResponseWriter, r *http.Request) {
	result, err := s.queries.VerifyAudit(r.Context())
	if err != nil {
		dbProblem(w, err)
		return
	}
	valid := result.FirstBadEntry < 0
	response := map[string]any{"valid": valid, "checked": result.EntryCount}
	if !valid {
		response["first_bad_entry"] = result.FirstBadEntry
	}
	writeJSON(w, http.StatusOK, response)
}

func (s server) listAudit(w http.ResponseWriter, r *http.Request) {
	params, limit, ok := queryLimit(w, r, 100, 1000)
	if !ok {
		return
	}
	id := params.Get("finding_id")
	if params.Has("finding_id") && !findingID.MatchString(id) {
		problem(w, http.StatusUnprocessableEntity, "Invalid finding ID")
		return
	}
	rows, err := s.queries.ListAudit(r.Context(), db.ListAuditParams{
		FindingID: pgtype.Text{String: id, Valid: params.Has("finding_id")}, RowLimit: limit,
	})
	if err != nil {
		dbProblem(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"entries": auditResponses(rows), "total": len(rows)})
}
