package httpapi_test

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/cgi"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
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
	cloneURL, pushed := gitServer(t)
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

// gitServer serves a two-commit repository over HTTPS with git http-backend
// and returns its clone URL and the older commit, which is the one pushed.
func gitServer(t *testing.T) (string, string) {
	t.Helper()
	root := t.TempDir()
	repo := filepath.Join(root, "project.git")
	work := t.TempDir()
	git := func(dir string, args ...string) string {
		cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
		cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_AUTHOR_NAME=t",
			"GIT_AUTHOR_EMAIL=t@example.com", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.com")
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	git(work, "init", "--quiet")
	var pushed string
	for _, content := range []string{"pushed", "tip"} {
		if err := os.WriteFile(filepath.Join(work, "main.tf"), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		git(work, "add", "main.tf")
		git(work, "commit", "--quiet", "-m", content)
		if pushed == "" {
			pushed = git(work, "rev-parse", "HEAD")
		}
	}
	git(root, "clone", "--quiet", "--bare", work, repo)
	git(repo, "config", "uploadpack.allowAnySHA1InWant", "true")

	backend := filepath.Join(git(root, "--exec-path"), "git-http-backend")
	server := httptest.NewTLSServer(&cgi.Handler{
		Path: backend,
		Env:  []string{"GIT_PROJECT_ROOT=" + root, "GIT_HTTP_EXPORT_ALL=1", "GIT_CONFIG_GLOBAL=/dev/null"},
	})
	t.Cleanup(server.Close)
	certificate := filepath.Join(t.TempDir(), "ca.pem")
	encoded := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	if err := os.WriteFile(certificate, encoded, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GIT_SSL_CAINFO", certificate)
	return server.URL + "/project.git", pushed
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
