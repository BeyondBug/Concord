package httpapi_test

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/BeyondBug/Concord/internal/auth"
	"github.com/BeyondBug/Concord/internal/httpapi"
	"github.com/BeyondBug/Concord/internal/queue"
	"github.com/BeyondBug/Concord/internal/scan"
	"github.com/BeyondBug/Concord/internal/store"
	"github.com/BeyondBug/Concord/internal/store/db"
	"github.com/BeyondBug/Concord/internal/testgit"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/riverqueue/river"
)

var secret = []byte("test-webhook-secret")

func sign(body []byte) string {
	mac := hmac.New(sha256.New, secret)
	mac.Write(body)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

func pushBody(cloneURL, sha string) []byte {
	body, _ := json.Marshal(map[string]any{
		"repository":  map[string]string{"full_name": "example/project", "clone_url": cloneURL},
		"head_commit": map[string]string{"id": sha},
	})
	return body
}

func post(t *testing.T, server *httptest.Server, event, signature string, body []byte) (int, map[string]string) {
	t.Helper()
	request, _ := http.NewRequest(http.MethodPost, server.URL+"/events/github", bytes.NewReader(body))
	request.Header.Set("X-GitHub-Event", event)
	if signature != "" {
		request.Header.Set("X-Hub-Signature-256", signature)
	}
	response, err := server.Client().Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	var out map[string]string
	_ = json.NewDecoder(response.Body).Decode(&out)
	return response.StatusCode, out
}

func handler(t *testing.T, queries *db.Queries, enqueue httpapi.Enqueue, hosts ...string) http.Handler {
	authentication, err := auth.New(t.Context(), auth.Config{LegacyKey: rand.Text()})
	if err != nil {
		t.Fatal(err)
	}
	return httpapi.NewHandler(httpapi.Config{
		Queries: queries, Auth: authentication, WebhookSecret: secret, GitHosts: hosts, Enqueue: enqueue,
	})
}

func TestWebhookValidation(t *testing.T) {
	var queued []string
	enqueue := func(_ context.Context, repo, cloneURL, sha string) (db.ConcordJob, error) {
		queued = append(queued, repo+" "+cloneURL+" "+sha)
		var id pgtype.UUID
		_ = id.Scan("6f1b0e4e-8d4c-4c64-9e5f-0a1b2c3d4e5f")
		return db.ConcordJob{ID: id}, nil
	}
	server := httptest.NewServer(handler(t, nil, enqueue, "github.com"))
	defer server.Close()
	sha := strings.Repeat("a", 40)
	good := pushBody("https://github.com/example/project.git", sha)

	cases := []struct {
		name, event, signature string
		body                   []byte
		status                 int
		result                 string
	}{
		{"unsigned", "push", "", good, 401, ""},
		{"wrong signature", "push", sign([]byte("other")), good, 401, ""},
		{"not hex", "push", "sha256=zz", good, 401, ""},
		{"ping", "ping", sign([]byte("{}")), []byte("{}"), 202, "pong"},
		{"other event", "issues", sign([]byte("{}")), []byte("{}"), 202, "ignored"},
		{"branch deleted", "push", sign([]byte(`{"head_commit":null}`)), []byte(`{"head_commit":null}`), 202, "ignored"},
		{"short sha", "push", "", pushBody("https://github.com/example/project.git", "abc1234"), 400, ""},
		{"local path", "push", "", pushBody("file:///etc", sha), 400, ""},
		{"other host", "push", "", pushBody("https://evil.example/x.git", sha), 400, ""},
		{"credentials in URL", "push", "", pushBody("https://user:pw@github.com/example/project.git", sha), 400, ""},
		{"not JSON", "push", sign([]byte("[")), []byte("["), 400, ""},
		{"queued", "push", "", good, 202, "queued"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			signature := tc.signature
			if signature == "" && tc.status != 401 {
				signature = sign(tc.body)
			}
			status, out := post(t, server, tc.event, signature, tc.body)
			if status != tc.status || (tc.result != "" && out["status"] != tc.result) {
				t.Fatalf("status = %d, body = %v", status, out)
			}
		})
	}
	if len(queued) != 1 || queued[0] != "example/project https://github.com/example/project.git "+sha {
		t.Fatalf("queued = %v", queued)
	}
}

// TestSignedPushScansThePushedCommit runs the whole step 12 path: a signed push
// to the API, a queued job, a worker that fetches over HTTPS, and cleanup.
func TestSignedPushScansThePushedCommit(t *testing.T) {
	dsn := os.Getenv("CONCORD_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("set CONCORD_TEST_POSTGRES_DSN to run the webhook pipeline test")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	pool := migratedDatabase(t, ctx, dsn)
	cloneURL, shas := testgit.Serve(t, map[string]string{"main.tf": "pushed"}, map[string]string{"main.tf": "tip"})
	pushed := shas[0]
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)

	scanned := make(chan string, 1)
	analyze := func(_ context.Context, dir string, _ queue.ScanArgs) error {
		body, err := os.ReadFile(filepath.Join(dir, "main.tf"))
		scanned <- string(body)
		return err
	}
	worker, err := queue.NewClient(pool, scan.Scanner(analyze), queue.Options{})
	if err != nil {
		t.Fatal(err)
	}
	done, stop := worker.Subscribe(river.EventKindJobCompleted, river.EventKindJobFailed)
	defer stop()
	if err := worker.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer worker.Stop(context.Background()) //nolint:errcheck

	host, _ := url.Parse(cloneURL)
	enqueue := func(ctx context.Context, repo, cloneURL, sha string) (db.ConcordJob, error) {
		return queue.Enqueue(ctx, pool, worker, repo, cloneURL, sha)
	}
	server := httptest.NewServer(handler(t, db.New(pool), enqueue, host.Hostname()))
	defer server.Close()
	body := pushBody(cloneURL, pushed)
	status, out := post(t, server, "push", sign(body), body)
	if status != http.StatusAccepted || out["status"] != "queued" {
		t.Fatalf("status = %d, body = %v", status, out)
	}

	select {
	case event := <-done:
		if event.Kind != river.EventKindJobCompleted {
			t.Fatalf("job failed: %+v", event.Job.Errors)
		}
	case <-ctx.Done():
		t.Fatal("scan did not finish")
	}
	if got := <-scanned; got != "pushed" {
		t.Fatalf("scanned %q, want the pushed commit", got)
	}
	if entries, _ := os.ReadDir(tmp); len(entries) != 0 {
		t.Fatalf("checkout left behind: %v", entries)
	}
	var id pgtype.UUID
	if err := id.Scan(out["job_id"]); err != nil {
		t.Fatal(err)
	}
	job, err := db.New(pool).GetJob(ctx, id)
	if err != nil || job.State != "done" || job.CommitSha.String != pushed {
		t.Fatalf("job = %+v, err = %v", job, err)
	}
}

func migratedDatabase(t *testing.T, ctx context.Context, dsn string) *pgxpool.Pool {
	t.Helper()
	admin, err := store.Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(admin.Close)
	name := "concord_test_" + strings.ToLower(rand.Text())
	if _, err := admin.Exec(ctx, "CREATE DATABASE "+pgx.Identifier{name}.Sanitize()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_, _ = admin.Exec(ctx, "DROP DATABASE "+pgx.Identifier{name}.Sanitize()+" WITH (FORCE)")
	})
	config := admin.Config()
	config.ConnConfig.Database = name
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	migrationDB := stdlib.OpenDBFromPool(pool)
	defer migrationDB.Close()
	migrator, err := store.NewMigrator(migrationDB)
	if err == nil {
		_, err = migrator.Up(ctx)
	}
	if err == nil {
		err = queue.Migrate(ctx, pool)
	}
	if err != nil {
		t.Fatal(err)
	}
	return pool
}
