package scan_test

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/BeyondBug/Concord/internal/queue"
	"github.com/BeyondBug/Concord/internal/scan"
)

func run(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.com",
		"GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.com")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

// source makes a repository with two commits and returns the older one, so
// the test proves the worker scans the pushed commit, not the branch tip.
func source(t *testing.T) (url, old string) {
	dir := t.TempDir()
	run(t, dir, "init", "--quiet")
	run(t, dir, "config", "uploadpack.allowAnySHA1InWant", "true")
	write := func(body string) {
		if err := os.WriteFile(filepath.Join(dir, "main.tf"), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		run(t, dir, "add", "main.tf")
		run(t, dir, "commit", "--quiet", "-m", body)
	}
	write("pushed")
	old = run(t, dir, "rev-parse", "HEAD")
	write("tip")
	return "file://" + dir, old
}

func TestScannerChecksOutThePushedCommitAndCleansUp(t *testing.T) {
	url, sha := source(t)
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)

	var seen string
	analyze := func(_ context.Context, dir string, _ queue.ScanArgs) error {
		body, err := os.ReadFile(filepath.Join(dir, "main.tf"))
		seen = string(body)
		return err
	}
	if err := scan.Scanner(analyze)(t.Context(), queue.ScanArgs{CloneURL: url, CommitSHA: sha}); err != nil {
		t.Fatal(err)
	}
	if seen != "pushed" {
		t.Fatalf("scanned %q, want the pushed commit", seen)
	}
	assertEmpty(t, tmp)

	failed := errors.New("analyzer failed")
	err := scan.Scanner(func(context.Context, string, queue.ScanArgs) error { return failed })(
		t.Context(), queue.ScanArgs{CloneURL: url, CommitSHA: sha})
	if !errors.Is(err, failed) {
		t.Fatalf("err = %v", err)
	}
	assertEmpty(t, tmp)
}

func TestScannerRejectsAMissingCommit(t *testing.T) {
	url, _ := source(t)
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	err := scan.Scanner(func(context.Context, string, queue.ScanArgs) error { return nil })(
		t.Context(), queue.ScanArgs{CloneURL: url, CommitSHA: strings.Repeat("a", 40)})
	if err == nil || !strings.Contains(err.Error(), "git fetch failed") {
		t.Fatalf("err = %v", err)
	}
	assertEmpty(t, tmp)
}

func assertEmpty(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 0 {
		t.Fatalf("temporary checkouts left behind: %v %v", entries, err)
	}
}
