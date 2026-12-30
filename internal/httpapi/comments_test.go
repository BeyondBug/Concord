package httpapi_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/BeyondBug/Concord/internal/auth"
	"github.com/BeyondBug/Concord/internal/httpapi"
	"github.com/BeyondBug/Concord/internal/store/db"
	"github.com/BeyondBug/Concord/internal/testdb"
	"github.com/jackc/pgx/v5/pgtype"
)

func TestCommentCommandsNeedWriteAccess(t *testing.T) {
	dsn := os.Getenv("CONCORD_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("set CONCORD_TEST_POSTGRES_DSN to run the comment command test")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	pool := testdb.Pool(t)

	github := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/o/r/collaborators/writer/permission":
			_ = json.NewEncoder(w).Encode(map[string]string{"permission": "write"})
		case "/repos/o/r/collaborators/reader/permission":
			_ = json.NewEncoder(w).Encode(map[string]string{"permission": "read"})
		case "/repos/o/r/issues":
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]string{"html_url": "https://github.com/o/r/issues/1"})
		default:
			http.NotFound(w, r)
		}
	}))
	defer github.Close()
	authentication, err := auth.New(ctx, auth.Config{KeysJSON: `[{"id":"k","key":"viewer-key","role":"viewer"}]`})
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(httpapi.NewHandler(httpapi.Config{Pool: pool, Queries: db.New(pool), Auth: authentication,
		WebhookSecret: secret, Enqueue: func(context.Context, string, string, string) (db.ConcordJob, error) {
			return db.ConcordJob{}, nil
		}, GitHub: httpapi.GitHub{Token: "gh-token", API: github.URL}}))
	defer server.Close()

	comment := func(repo, login, text string) map[string]any {
		body, _ := json.Marshal(map[string]any{"action": "created", "repository": map[string]string{"full_name": repo},
			"comment": map[string]any{"body": text, "user": map[string]string{"login": login}}})
		request, _ := http.NewRequest(http.MethodPost, server.URL+"/events/github", bytes.NewReader(body))
		request.Header.Set("X-GitHub-Event", "issue_comment")
		request.Header.Set("X-Hub-Signature-256", sign(body))
		response, err := server.Client().Do(request)
		if err != nil {
			t.Error(err)
			return nil
		}
		defer response.Body.Close()
		if response.StatusCode != http.StatusAccepted {
			t.Errorf("%s %q: HTTP %d", login, text, response.StatusCode)
		}
		var out map[string]any
		_ = json.NewDecoder(response.Body).Decode(&out)
		return out
	}
	pending := func(id string) bool {
		row, err := db.New(pool).GetFinding(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		return strings.Contains(string(row.Result), `"needs_approval": true`)
	}
	audit := func(id string) []db.ConcordAudit {
		rows, err := db.New(pool).ListAudit(ctx, db.ListAuditParams{FindingID: pgtype.Text{String: id, Valid: true}, RowLimit: 100})
		if err != nil {
			t.Fatal(err)
		}
		return rows
	}

	// A reader is refused and audited; the finding stays pending.
	seedPending(t, ctx, pool, "F-comment-reader", 0)
	if out := comment("o/r", "reader", "/approve infra F-comment-reader"); out["status"] != "ignored" {
		t.Fatalf("reader: %v", out)
	}
	if !pending("F-comment-reader") {
		t.Fatal("reader's comment decided the finding")
	}
	if rows := audit("F-comment-reader"); len(rows) != 1 || !strings.HasPrefix(rows[0].Reason, "approval_command_ignored: reader") {
		t.Fatalf("reader audit: %+v", rows)
	}

	// A writer on another repository cannot touch o/r's findings.
	if out := comment("x/y", "writer", "/approve infra F-comment-reader"); out["status"] != "ignored" || !pending("F-comment-reader") {
		t.Fatalf("cross-repository comment: %v", out)
	}

	// Concurrent writer comments resolve the tiebreak exactly once.
	seedPending(t, ctx, pool, "F-comment-writer", 0)
	var wg sync.WaitGroup
	var mu sync.Mutex
	statuses := map[any]int{}
	for range 5 {
		wg.Go(func() {
			out := comment("o/r", "writer", "/approve infra F-comment-writer\nthanks")
			mu.Lock()
			statuses[out["status"]]++
			mu.Unlock()
		})
	}
	wg.Wait()
	if statuses["approved"] != 1 || statuses["ignored"] != 4 {
		t.Fatalf("5 concurrent writer comments: %v", statuses)
	}
	rows := audit("F-comment-writer")
	if len(rows) != 1 || rows[0].Reason != "human_approved: agent=infra" || !bytes.Contains(rows[0].Actor, []byte(`"github:writer"`)) {
		t.Fatalf("writer audit: %+v", rows)
	}

	seedPending(t, ctx, pool, "F-comment-reject", 0)
	if out := comment("o/r", "writer", "/reject F-comment-reject false positive"); out["status"] != "rejected" || pending("F-comment-reject") {
		t.Fatalf("reject: %v", out)
	}
}

func TestParseCommentCommands(t *testing.T) {
	for text, want := range map[string]string{
		"/approve infra F-1":                      "approved",
		"  /approve infra F-1  \nok":              "approved",
		"/reject F-1 not real":                    "rejected",
		"/approve F-1":                            "ignored",
		"/approve Infra F-1":                      "ignored",
		"please /approve infra F-1":               "ignored",
		"/approve infra F-1 extra":                "ignored",
		"/reject":                                 "ignored",
		"/reject F-1 " + strings.Repeat("x", 501): "ignored",
	} {
		if got := httpapi.CommandKind(text); got != want {
			t.Errorf("%q: got %s, want %s", text, got, want)
		}
	}
}
