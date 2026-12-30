// Package scanners runs Trivy, Checkov and Semgrep in the sandbox and reads
// every result through the one SARIF parser.
package scanners

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/BeyondBug/Concord/internal/sandbox"
	"github.com/BeyondBug/Concord/internal/sarif"
)

// Scanner is one tool and how to run it offline. It writes SARIF to /out/<Output>.
type Scanner struct {
	Name   string
	Image  string
	Args   []string
	Output string
	// NeedsRules mounts the rules directory at /rules.
	NeedsRules bool
}

// Images are pinned by digest; Renovate (step 28) keeps them current.
var Default = []Scanner{
	{
		Name:  "trivy",
		Image: "aquasec/trivy:0.77.0@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36",
		Args: []string{"fs", "--scanners", "misconfig,secret", "--skip-check-update", "--skip-db-update",
			"--cache-dir", "/tmp/trivy", "--format", "sarif", "--output", "/out/trivy.sarif", "--quiet", "/src"},
		Output: "trivy.sarif",
	},
	{
		Name:   "checkov",
		Image:  "bridgecrew/checkov:3.4.20@sha256:1c5f618d66e66483f015ece1beded362239ab77ac9de6841a3c89c44b2dadfb3",
		Args:   []string{"-d", "/src", "-o", "sarif", "--output-file-path", "/out", "--quiet", "--compact", "--skip-download"},
		Output: "results_sarif.sarif",
	},
	{
		Name:  "semgrep",
		Image: "semgrep/semgrep:1.189.0@sha256:2408c330d17e5454690bb878ecbe48161ca20dca131c763128f0dc4b01e27d40",
		Args: []string{"semgrep", "scan", "--config", "/rules/semgrep.yaml", "--metrics", "off",
			"--disable-version-check", "--sarif", "--output", "/out/semgrep.sarif", "--quiet", "/src"},
		Output:     "semgrep.sarif",
		NeedsRules: true,
	},
}

// Limits per scanner run.
var Limits = struct {
	Timeout  time.Duration
	CPUs     float64
	MemoryMB int
}{10 * time.Minute, 2, 2048}

// RunAll runs every scanner on dir. It returns the results of the scanners
// that worked and an error naming the ones that did not.
func RunAll(ctx context.Context, scanners []Scanner, dir, rulesDir string) ([]sarif.Result, error) {
	var results []sarif.Result
	var failures []error
	for _, s := range scanners {
		found, err := Run(ctx, s, dir, rulesDir)
		if err != nil {
			failures = append(failures, fmt.Errorf("%s: %w", s.Name, err))
			continue
		}
		results = append(results, found...)
	}
	return results, errors.Join(failures...)
}

// Run runs one scanner on dir and parses its SARIF output.
func Run(ctx context.Context, s Scanner, dir, rulesDir string) ([]sarif.Result, error) {
	out, err := os.MkdirTemp("", "concord-out-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(out)
	spec := sandbox.Spec{Image: s.Image, Args: s.Args, Source: dir, Output: out,
		Timeout: Limits.Timeout, CPUs: Limits.CPUs, MemoryMB: Limits.MemoryMB}
	if s.NeedsRules {
		if rulesDir == "" {
			return nil, errors.New("no rules directory configured")
		}
		spec.Rules = rulesDir
	}
	result, err := sandbox.Run(ctx, spec)
	if err != nil {
		return nil, err
	}
	// Scanners exit 1 when they find something; anything higher is a crash.
	if result.ExitCode > 1 {
		return nil, fmt.Errorf("exited %d: %s", result.ExitCode, result.Stderr)
	}
	data, err := os.ReadFile(filepath.Join(out, s.Output))
	if err != nil {
		return nil, fmt.Errorf("no SARIF output: %w", err)
	}
	found, err := sarif.Parse(data, "/src")
	if err != nil {
		return nil, err
	}
	for i := range found {
		found[i].Tool = s.Name // drivers name themselves inconsistently ("Semgrep OSS")
	}
	return found, nil
}

// SemgrepRegistry is the ruleset fetched when no local rules file is given.
const SemgrepRegistry = "https://semgrep.dev/c/p/default"

// PrepareRules returns a directory holding rules for the sandbox. With a local
// file it copies it; otherwise it downloads the Semgrep registry ruleset,
// outside the sandbox, so scans themselves stay offline. The caller removes it.
func PrepareRules(ctx context.Context, localFile string) (string, error) {
	dir, err := os.MkdirTemp("", "concord-rules-")
	if err != nil {
		return "", err
	}
	data, err := readRules(ctx, localFile)
	if err == nil {
		err = os.WriteFile(filepath.Join(dir, "semgrep.yaml"), data, 0o644)
	}
	if err != nil {
		os.RemoveAll(dir)
		return "", fmt.Errorf("semgrep rules: %w", err)
	}
	return dir, nil
}

func readRules(ctx context.Context, localFile string) ([]byte, error) {
	if localFile != "" {
		return os.ReadFile(localFile)
	}
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, SemgrepRegistry, nil)
	if err != nil {
		return nil, err
	}
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("registry returned HTTP %d", response.StatusCode)
	}
	return io.ReadAll(io.LimitReader(response.Body, 64<<20))
}
