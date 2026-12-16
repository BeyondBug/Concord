package httpapi

import (
	"net/http"
	"time"

	"github.com/BeyondBug/Concord/internal/store/db"
	"github.com/jackc/pgx/v5/pgtype"
)

type auditEntry struct {
	FindingID     string    `json:"finding_id"`
	Path          string    `json:"path"`
	Reason        string    `json:"reason"`
	Agent         *string   `json:"agent"`
	CorrelationID string    `json:"correlation_id"`
	Timestamp     time.Time `json:"timestamp"`
}

func auditResponses(rows []db.ConcordAudit) []auditEntry {
	entries := make([]auditEntry, 0, len(rows))
	for _, row := range rows {
		entries = append(entries, auditEntry{
			FindingID: row.FindingID, Path: row.Path, Reason: row.Reason,
			Agent: nullable(row.Agent), CorrelationID: row.CorrelationID, Timestamp: row.CreatedAt.Time.UTC(),
		})
	}
	return entries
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
