// Package scan checks out the pushed commit for the scan worker.
package scan

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"

	"github.com/BeyondBug/Concord/internal/queue"
)

// Analyzer inspects one checkout. The directory is deleted when it returns.
type Analyzer func(ctx context.Context, dir string, args queue.ScanArgs) error

// Scanner returns a queue scanner that checks out exactly args.CommitSHA into a
// fresh temporary directory, runs analyze on it, and always removes it.
func Scanner(analyze Analyzer) queue.Scanner {
	return func(ctx context.Context, args queue.ScanArgs) error {
		dir, err := os.MkdirTemp("", "concord-scan-")
		if err != nil {
			return err
		}
		defer os.RemoveAll(dir)
		if err := checkout(ctx, dir, args.CloneURL, args.CommitSHA); err != nil {
			return err
		}
		return analyze(ctx, dir, args)
	}
}

func checkout(ctx context.Context, dir, cloneURL, sha string) error {
	for _, args := range [][]string{
		{"init", "--quiet"},
		{"fetch", "--quiet", "--depth=1", "--no-tags", "--", cloneURL, sha},
		{"checkout", "--quiet", "--detach", "FETCH_HEAD"},
	} {
		if _, err := git(ctx, dir, args...); err != nil {
			return err
		}
	}
	head, err := git(ctx, dir, "rev-parse", "HEAD")
	if err != nil {
		return err
	}
	if head != sha {
		return fmt.Errorf("checked out %s, want %s", head, sha)
	}
	return nil
}

// git runs with no user or system config, no hooks, no prompts, no LFS
// downloads and no symlinks, so a hostile repository cannot reach outside dir.
func git(ctx context.Context, dir string, args ...string) (string, error) {
	base := []string{"-C", dir, "-c", "core.hooksPath=/dev/null", "-c", "core.symlinks=false",
		"-c", "submodule.recurse=false", "-c", "protocol.ext.allow=never"}
	cmd := exec.CommandContext(ctx, "git", append(base, args...)...)
	cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0", "GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=/dev/null", "GIT_LFS_SKIP_SMUDGE=1")
	out, err := cmd.CombinedOutput()
	text := strings.TrimSpace(string(out))
	if err != nil {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		if len(text) > 500 {
			text = text[:500]
		}
		return "", errors.New("git " + args[0] + " failed: " + text)
	}
	return text, nil
}
