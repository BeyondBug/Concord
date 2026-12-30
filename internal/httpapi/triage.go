package httpapi

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"

	"github.com/BeyondBug/Concord/internal/auth"
	"github.com/BeyondBug/Concord/internal/store/db"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

var errNotFound = errors.New("not found")

// updateFinding changes a finding's state or assignee and audits who did it,
// under a row lock so concurrent updates cannot lose each other's change.
func (s server) updateFinding(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("finding_id")
	if !findingID.MatchString(id) {
		problem(w, http.StatusUnprocessableEntity, "Invalid finding ID")
		return
	}
	var body map[string]json.RawMessage
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 4096))
	if err == nil {
		err = json.Unmarshal(raw, &body)
	}
	if err != nil || body == nil {
		problem(w, http.StatusUnprocessableEntity, "Body must be a JSON object")
		return
	}
	var state, reason *string
	assignee, assigneeGiven := (*string)(nil), false
	for key, value := range body {
		switch key {
		case "state":
			err = json.Unmarshal(value, &state)
		case "reason":
			err = json.Unmarshal(value, &reason)
		case "assignee":
			assigneeGiven = true
			if !bytes.Equal(value, []byte("null")) {
				err = json.Unmarshal(value, &assignee)
			}
		default:
			err = fmt.Errorf("unknown field %q", key)
		}
		if err != nil {
			problem(w, http.StatusUnprocessableEntity, "Invalid field "+key)
			return
		}
	}
	switch {
	case state == nil && !assigneeGiven:
		problem(w, http.StatusUnprocessableEntity, "Change state or assignee")
		return
	case state != nil && !slices.Contains(states, *state):
		problem(w, http.StatusUnprocessableEntity, "Invalid state")
		return
	case assignee != nil && (strings.TrimSpace(*assignee) == "" || len(*assignee) > 200):
		problem(w, http.StatusUnprocessableEntity, "Invalid assignee")
		return
	case reason != nil && len(*reason) > 500:
		problem(w, http.StatusUnprocessableEntity, "Reason is too long")
		return
	}

	principal, _ := auth.PrincipalFromContext(r.Context())
	actor, err := json.Marshal(principal)
	if err != nil {
		dbProblem(w, err)
		return
	}
	var updated db.ConcordFinding
	err = pgx.BeginFunc(r.Context(), s.pool, func(tx pgx.Tx) error {
		q := db.New(tx)
		current, err := q.LockFinding(r.Context(), id)
		if errors.Is(err, pgx.ErrNoRows) {
			return errNotFound
		}
		if err != nil {
			return err
		}
		next, nextAssignee := current.State, current.Assignee
		if assigneeGiven {
			nextAssignee = pgtype.Text{}
			if assignee != nil {
				nextAssignee = pgtype.Text{String: *assignee, Valid: true}
			}
		}
		switch {
		case state != nil:
			next = *state
		case assignee != nil && current.State == "open":
			next = "assigned"
		case assigneeGiven && assignee == nil && current.State == "assigned":
			next = "open"
		}
		updated, err = q.UpdateFindingTriage(r.Context(), db.UpdateFindingTriageParams{ID: id, State: next, Assignee: nextAssignee})
		if err != nil || (next == current.State && nextAssignee == current.Assignee) {
			return err
		}
		note := fmt.Sprintf("TRIAGE state %s->%s assignee %s->%s", current.State, next,
			orNone(current.Assignee), orNone(nextAssignee))
		if reason != nil && *reason != "" {
			note += ": " + *reason
		}
		_, err = q.AppendAudit(r.Context(), db.AppendAuditParams{
			FindingID: id, Path: current.Path, Reason: note, CorrelationID: "triage", Actor: actor,
		})
		return err
	})
	switch {
	case errors.Is(err, errNotFound):
		problem(w, http.StatusNotFound, "Finding not found")
	case err != nil:
		dbProblem(w, err)
	default:
		writeJSON(w, http.StatusOK, findingResponse(updated))
	}
}

func orNone(value pgtype.Text) string {
	if value.Valid {
		return value.String
	}
	return "none"
}
