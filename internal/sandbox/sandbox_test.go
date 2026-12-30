package sandbox_test

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/BeyondBug/Concord/internal/sandbox"
)

const image = "busybox:1.37@sha256:5b0da975d434fb4475a57a353c505122dffbe8b066b7414a3a4391e20bc41028"

func spec(t *testing.T, script string) sandbox.Spec {
	t.Helper()
	if os.Getenv("CONCORD_TEST_DOCKER") == "" {
		t.Skip("set CONCORD_TEST_DOCKER=1 to run sandbox tests against Docker")
	}
	source := t.TempDir()
	if err := os.WriteFile(filepath.Join(source, "main.tf"), []byte("resource {}"), 0o600); err != nil {
		t.Fatal(err)
	}
	return sandbox.Spec{Image: image, Args: []string{"sh", "-c", script}, Source: source, Timeout: 30 * time.Second, MemoryMB: 64}
}

func leftovers(t *testing.T) {
	t.Helper()
	out, err := exec.Command("docker", "ps", "-aq", "--filter", "name=concord-scan-").Output()
	if err != nil || strings.TrimSpace(string(out)) != "" {
		t.Fatalf("containers left behind: %q %v", out, err)
	}
}

func TestReadsSourceAndWritesOutput(t *testing.T) {
	s := spec(t, "cat /src/main.tf; echo found > /out/result.sarif; exit 1")
	s.Output = t.TempDir()
	result, err := sandbox.Run(t.Context(), s)
	if err != nil || string(result.Stdout) != "resource {}" || result.ExitCode != 1 {
		t.Fatalf("result = %+v, err = %v", result, err)
	}
	if body, err := os.ReadFile(filepath.Join(s.Output, "result.sarif")); err != nil || string(body) != "found\n" {
		t.Fatalf("output = %q, err = %v", body, err)
	}
	leftovers(t)
}

func TestSourceAndRootAreReadOnly(t *testing.T) {
	result, err := sandbox.Run(t.Context(), spec(t, "touch /src/x || touch /etc/x || echo blocked"))
	if err != nil || !strings.Contains(string(result.Stdout), "blocked") {
		t.Fatalf("result = %+v, err = %v", result, err)
	}
	leftovers(t)
}

func TestNetworkIsUnreachable(t *testing.T) {
	result, err := sandbox.Run(t.Context(), spec(t, "wget -q -T 3 -O- http://1.1.1.1/ && echo reached || echo offline"))
	if err != nil || strings.TrimSpace(string(result.Stdout)) != "offline" {
		t.Fatalf("result = %+v, err = %v", result, err)
	}
	leftovers(t)
}

func TestTimeLimitKillsTheScanner(t *testing.T) {
	s := spec(t, "sleep 60")
	s.Timeout = 2 * time.Second
	start := time.Now()
	_, err := sandbox.Run(t.Context(), s)
	if !errors.Is(err, sandbox.ErrTimeout) || time.Since(start) > 20*time.Second {
		t.Fatalf("err = %v after %v", err, time.Since(start))
	}
	leftovers(t)
}

func TestMemoryLimitKillsTheScanner(t *testing.T) {
	_, err := sandbox.Run(t.Context(), spec(t, "head -c 512m /dev/zero | tail > /dev/null"))
	if !errors.Is(err, sandbox.ErrOutOfMemory) {
		t.Fatalf("err = %v", err)
	}
	leftovers(t)
}

func TestMissingImageIsAnError(t *testing.T) {
	s := spec(t, "true")
	s.Image = "concord.invalid/missing:0"
	if _, err := sandbox.Run(t.Context(), s); err == nil {
		t.Fatal("expected an error")
	}
	leftovers(t)
}
