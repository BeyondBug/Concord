// Package contract runs the Stage 0 HTTP contract suite (tests/contract,
// Python) against the real `concord serve` and `concord worker` commands.
package contract

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/BeyondBug/Concord/internal/cli"
	"github.com/BeyondBug/Concord/internal/testgit"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// fakeGitHub records issues so the suite can count them, and answers permission checks.
func fakeGitHub(t *testing.T) *httptest.Server {
	var mu sync.Mutex
	issues := []map[string]any{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if permission, ok := map[string]string{"/repos/o/r/collaborators/writer/permission": "write",
			"/repos/o/r/collaborators/reader/permission": "read"}[r.URL.Path]; ok {
			_ = json.NewEncoder(w).Encode(map[string]string{"permission": permission})
			return
		}
		if r.URL.Path != "/repos/o/r/issues" {
			http.NotFound(w, r)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodPost {
			var issue map[string]any
			_ = json.NewDecoder(r.Body).Decode(&issue)
			issue["number"] = len(issues) + 1
			issue["html_url"] = fmt.Sprintf("https://github.com/o/r/issues/%d", len(issues)+1)
			issues = append(issues, issue)
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(issue)
			return
		}
		_ = json.NewEncoder(w).Encode(issues)
	}))
	t.Cleanup(server.Close)
	return server
}

func TestStageZeroContractAgainstGo(t *testing.T) {
	dsn := os.Getenv("CONCORD_TEST_POSTGRES_DSN")
	if os.Getenv("CONCORD_TEST_CONTRACT") == "" || dsn == "" {
		t.Skip("set CONCORD_TEST_CONTRACT=1 and CONCORD_TEST_POSTGRES_DSN (needs Docker, the scanner images and Python)")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Minute)
	defer cancel()

	// A fresh database for this run.
	admin, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	name := "concord_contract_" + strings.ToLower(rand.Text())
	if _, err := admin.Exec(ctx, "CREATE DATABASE "+pgx.Identifier{name}.Sanitize()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = admin.Exec(context.Background(), "DROP DATABASE "+pgx.Identifier{name}.Sanitize()+" WITH (FORCE)")
	})
	location, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	location.Path = "/" + name
	database := location.String()

	// The pushed commit has one Semgrep finding in app.py; the later tip adds another file.
	cloneURL, shas := testgit.Serve(t,
		map[string]string{"app.py": "import subprocess\n\n\ndef run(cmd):\n    return subprocess.call(cmd, shell=True)\n"},
		map[string]string{"tip_only.py": "import subprocess\n\n\ndef tip(cmd):\n    return subprocess.call(cmd, shell=True)\n"},
	)
	github := fakeGitHub(t)
	host, _ := url.Parse(cloneURL)
	apiKey, secret := "contract-"+rand.Text(), rand.Text()
	t.Setenv("CONCORD_DATABASE_URL", database)
	t.Setenv("CONCORD_API_KEY", "")
	t.Setenv("CONCORD_API_KEYS", fmt.Sprintf(`[{"id":"contract","key":%q,"role":"admin"}]`, apiKey))
	t.Setenv("CONCORD_OIDC_ISSUER", "")
	t.Setenv("CONCORD_OIDC_AUDIENCE", "")
	t.Setenv("WEBHOOK_SECRET", secret)
	t.Setenv("CONCORD_GIT_HOSTS", host.Hostname())
	t.Setenv("GITHUB_TOKEN", "fake-token")
	t.Setenv("CONCORD_GITHUB_API_URL", github.URL)

	run, stop := context.WithCancel(ctx)
	var wg sync.WaitGroup
	var serveOut, serveErr, workerOut, workerErr syncBuffer
	wg.Go(func() { cli.Run(run, []string{"serve", "--listen", "127.0.0.1:0"}, &serveOut, &serveErr) })
	defer func() { stop(); wg.Wait() }()
	address := regexp.MustCompile(`listening on (\S+)`)
	var base string
	for base == "" {
		if m := address.FindStringSubmatch(serveOut.String()); m != nil {
			base = "http://" + m[1]
		} else if ctx.Err() != nil || serveErr.String() != "" {
			t.Fatalf("serve did not start: %s", serveErr.String())
		}
		time.Sleep(100 * time.Millisecond)
	}
	// Start the worker after serve has applied the migrations.
	wg.Go(func() { cli.Run(run, []string{"worker"}, &workerOut, &workerErr) })

	pool, err := pgxpool.New(ctx, database)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	pending := map[string]time.Duration{"F-approve-approve": 0, "F-approve-reject": 0, "F-approve-expire": 48 * time.Hour, "F-identity": 0,
		"F-comment-writer": 0, "F-comment-reader": 0}
	for id, age := range pending {
		_, err := pool.Exec(ctx, `INSERT INTO concord.findings (id, severity, artifact, repo, source, path, result, created_at)
			VALUES ($1, 'HIGH', 'main.tf', 'o/r', 'checkov', 'ai_path',
			'{"path":"ai_path","decision":"HUMAN_REVIEW","agents":{"infra":0.8,"security":0.75},"auto_resolved":false,"needs_approval":true}',
			now() - make_interval(secs => $2))`, id, age.Seconds())
		if err != nil {
			t.Fatal(err)
		}
	}

	cases := map[string]any{
		"scan": map[string]any{
			"push": map[string]any{
				"repository":  map[string]string{"full_name": "o/r", "clone_url": cloneURL},
				"head_commit": map[string]string{"id": shas[0]},
			},
			"artifact": "app.py", "other_commit_artifact": "tip_only.py",
			"zero_violation_agent": "infra", "evidence_agent": "security",
		},
		"approvals": map[string]string{"approve_approve": "F-approve-approve", "approve_reject": "F-approve-reject",
			"approve_expire": "F-approve-expire", "identity": "F-identity",
			"comment_writer": "F-comment-writer", "comment_reader": "F-comment-reader"},
		"comments":       map[string]string{"repository": "o/r", "writer": "writer", "reader": "reader"},
		"approval_agent": "infra", "approver_subject": "contract", "expiry_age_hours": 24,
	}
	manifest := filepath.Join(t.TempDir(), "cases.json")
	body, _ := json.Marshal(cases)
	if err := os.WriteFile(manifest, body, 0o600); err != nil {
		t.Fatal(err)
	}

	python := os.Getenv("CONCORD_CONTRACT_PYTHON")
	if python == "" {
		python = "python3"
	}
	cmd := exec.CommandContext(ctx, python, "-m", "pytest", "-q", "-p", "no:cacheprovider", "-rA", "tests/contract")
	cmd.Dir = filepath.Join("..", "..")
	cmd.Env = append(os.Environ(),
		"CONCORD_CONTRACT_URL="+base, "CONCORD_CONTRACT_API_KEY="+apiKey,
		"CONCORD_CONTRACT_WEBHOOK_SECRET="+secret, "CONCORD_CONTRACT_CASES="+manifest,
		"CONCORD_CONTRACT_ISSUES_URL="+github.URL+"/repos/o/r/issues", "CONCORD_DB_PATH=:memory:")
	out, err := cmd.CombinedOutput()
	t.Logf("contract suite:\n%s", out)
	if err != nil {
		t.Logf("serve stderr: %s\nworker stderr: %s", serveErr.String(), workerErr.String())
		t.Fatalf("contract suite failed: %v", err)
	}
	if bytes.Contains(out, []byte("skipped")) || !bytes.Contains(out, []byte("11 passed")) {
		t.Fatal("expected all 11 contract tests to run and pass")
	}
}
