// Package findings turns scanner results into one stored finding per violation.
package findings

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/BeyondBug/Concord/internal/sarif"
	"github.com/BeyondBug/Concord/internal/store/db"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Severity maps a SARIF level to Concord's scale until triage rules refine it (step 17).
func Severity(level string) string {
	switch level {
	case "critical": // not a SARIF level: importers that know the severity (DefectDojo) set it
		return "CRITICAL"
	case "error":
		return "HIGH"
	case "note":
		return "LOW"
	case "none":
		return "INFORMATIONAL"
	default:
		return "MEDIUM"
	}
}

// Fingerprints returns one stable fingerprint per result. It hashes the
// repository, tool, rule, file and the text of the flagged line (whitespace
// trimmed), not the line number, so a violation keeps its fingerprint when
// code above it moves. Identical lines get an occurrence number. With no
// source directory (pushed SARIF) the line number stands in for the text.
func Fingerprints(repo, dir string, results []sarif.Result) []string {
	lines := map[string][]string{}
	seen := map[string]int{}
	out := make([]string, len(results))
	for i, r := range results {
		context := ""
		if r.File != "" {
			if dir == "" {
				context = "line:" + strconv.Itoa(r.StartLine)
			} else {
				if _, ok := lines[r.File]; !ok {
					lines[r.File] = readLines(filepath.Join(dir, r.File))
				}
				if n := r.StartLine; n >= 1 && n <= len(lines[r.File]) {
					context = strings.Join(strings.Fields(lines[r.File][n-1]), " ")
				}
			}
		}
		key := strings.Join([]string{repo, r.Tool, r.RuleID, r.File, context}, "\x00")
		seen[key]++
		sum := sha256.Sum256([]byte(key + "\x00" + strconv.Itoa(seen[key])))
		out[i] = hex.EncodeToString(sum[:])
	}
	return out
}

func readLines(path string) []string {
	file, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer file.Close()
	var lines []string
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 64<<10), 1<<20)
	for scanner.Scan() {
		lines = append(lines, scanner.Text())
	}
	return lines
}

// Record stores the results of one scan in a single transaction: new
// violations become findings with an audit entry, known ones are updated.
// It returns the finding IDs and links them to the job.
func Record(ctx context.Context, pool *pgxpool.Pool, job pgtype.UUID, repo, sha, dir string, results []sarif.Result) ([]string, error) {
	prints := Fingerprints(repo, dir, results)
	ids := make([]string, 0, len(results))
	err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		q := db.New(tx)
		for i, r := range results {
			artifact := r.File
			if artifact == "" {
				artifact = repo
			}
			detail, err := json.Marshal(map[string]any{
				"path": "pending", "tool": r.Tool, "rule": r.RuleID, "level": r.Level, "message": r.Message,
			})
			if err != nil {
				return err
			}
			params := db.UpsertScanFindingParams{
				ID: "F-" + prints[i][:24], Severity: Severity(r.Level), Artifact: artifact, Repo: repo,
				Source: r.Tool, Result: detail,
				Fingerprint: pgtype.Text{String: prints[i], Valid: true},
				RuleID:      pgtype.Text{String: r.RuleID, Valid: r.RuleID != ""},
				CommitSha:   pgtype.Text{String: sha, Valid: sha != ""},
			}
			if r.StartLine > 0 {
				params.StartLine = pgtype.Int4{Int32: int32(r.StartLine), Valid: true}
				params.EndLine = pgtype.Int4{Int32: int32(max(r.EndLine, r.StartLine)), Valid: true}
			}
			row, err := q.UpsertScanFinding(ctx, params)
			if err != nil {
				return err
			}
			ids = append(ids, row.ID)
			if row.Inserted {
				_, err = q.AppendAudit(ctx, db.AppendAuditParams{
					FindingID: row.ID, Path: "pending", Reason: "DETECTED by " + r.Tool + " " + r.RuleID,
					CorrelationID: job.String(), Actor: []byte(`{"subject":"concord-worker","kind":"system"}`),
				})
				if err != nil {
					return err
				}
			}
		}
		if job.Valid {
			return q.SetJobFindings(ctx, db.SetJobFindingsParams{ID: job, FindingIds: ids})
		}
		return nil
	})
	return ids, err
}
