// Package testgit serves throwaway git repositories over HTTPS for tests.
package testgit

import (
	"encoding/pem"
	"net/http/cgi"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// Serve commits each map of path to content in order, serves the repository
// with git http-backend over HTTPS, points GIT_SSL_CAINFO at its certificate,
// and returns the clone URL and the commit SHAs, oldest first.
func Serve(t testing.TB, commits ...map[string]string) (string, []string) {
	t.Helper()
	root, work := t.TempDir(), t.TempDir()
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
	var shas []string
	for _, files := range commits {
		for name, content := range files {
			path := filepath.Join(work, name)
			if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		git(work, "add", "--all")
		git(work, "commit", "--quiet", "--allow-empty", "-m", "commit")
		shas = append(shas, git(work, "rev-parse", "HEAD"))
	}
	repo := filepath.Join(root, "project.git")
	git(root, "clone", "--quiet", "--bare", work, repo)
	git(repo, "config", "uploadpack.allowAnySHA1InWant", "true")

	server := httptest.NewTLSServer(&cgi.Handler{
		Path: filepath.Join(git(root, "--exec-path"), "git-http-backend"),
		Env:  []string{"GIT_PROJECT_ROOT=" + root, "GIT_HTTP_EXPORT_ALL=1", "GIT_CONFIG_GLOBAL=/dev/null"},
	})
	t.Cleanup(server.Close)
	certificate := filepath.Join(t.TempDir(), "ca.pem")
	encoded := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	if err := os.WriteFile(certificate, encoded, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GIT_SSL_CAINFO", certificate)
	return server.URL + "/project.git", shas
}
