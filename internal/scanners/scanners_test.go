package scanners_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/BeyondBug/Concord/internal/scanners"
)

// TestScannersFindIssuesOnTheBenchmark is the step 14 check: every scanner,
// run offline in the sandbox, reports findings on the pinned benchmark repos.
// Fetch them first with: python -m benchmark.fetch
func TestScannersFindIssuesOnTheBenchmark(t *testing.T) {
	if os.Getenv("CONCORD_TEST_SCANNERS") == "" {
		t.Skip("set CONCORD_TEST_SCANNERS=1 (needs Docker and the scanner images)")
	}
	bench, err := filepath.Abs(filepath.Join("..", "..", ".bench"))
	if err != nil {
		t.Fatal(err)
	}
	rules, err := scanners.PrepareRules(t.Context(), os.Getenv("CONCORD_SEMGREP_RULES"))
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(rules)

	repos := map[string]string{"trivy": "terragoat", "checkov": "terragoat", "semgrep": "pygoat"}
	for _, s := range scanners.Default {
		t.Run(s.Name, func(t *testing.T) {
			dir := filepath.Join(bench, repos[s.Name])
			if _, err := os.Stat(dir); err != nil {
				t.Fatalf("benchmark repo missing, run python -m benchmark.fetch: %v", err)
			}
			results, err := scanners.Run(t.Context(), s, dir, rules)
			if err != nil {
				t.Fatal(err)
			}
			located := 0
			for _, r := range results {
				if r.Tool != s.Name {
					t.Fatalf("tool = %q", r.Tool)
				}
				if r.File != "" {
					if _, err := os.Stat(filepath.Join(dir, r.File)); err != nil {
						t.Fatalf("result points at a file that is not in the repo: %+v", r)
					}
					located++
				}
			}
			t.Logf("%s: %d results, %d located", s.Name, len(results), located)
			if located == 0 {
				t.Fatal("no located findings")
			}
		})
	}
}
