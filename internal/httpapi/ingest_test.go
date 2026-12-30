package httpapi_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/BeyondBug/Concord/internal/auth"
	"github.com/BeyondBug/Concord/internal/httpapi"
	"github.com/BeyondBug/Concord/internal/store/db"
	"github.com/BeyondBug/Concord/internal/testdb"
)

const pushedSarif = `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"Gitleaks"}},"results":[
  {"ruleId":"aws-access-key","level":"error","message":{"text":"AWS key"},
   "locations":[{"physicalLocation":{"artifactLocation":{"uri":"config/app.env"},"region":{"startLine":3}}}]},
  {"ruleId":"generic-api-key","level":"warning","message":{"text":"API key"},
   "locations":[{"physicalLocation":{"artifactLocation":{"uri":"src/client.go"},"region":{"startLine":40}}}]}]}]}`

func TestPushedSarifBecomesFindings(t *testing.T) {
	dsn := os.Getenv("CONCORD_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("set CONCORD_TEST_POSTGRES_DSN to run the ingest test")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	pool := testdb.Pool(t)
	keys := `[{"id":"ci","key":"triager-key","role":"triager"},{"id":"bob","key":"viewer-key","role":"viewer"}]`
	authentication, err := auth.New(ctx, auth.Config{KeysJSON: keys})
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(httpapi.NewHandler(httpapi.Config{Pool: pool, Queries: db.New(pool), Auth: authentication}))
	defer server.Close()
	call := func(method, key, path string, body []byte) (int, map[string]any) {
		request, _ := http.NewRequest(method, server.URL+path, bytes.NewReader(body))
		request.Header.Set("X-API-Key", key)
		request.Header.Set("Content-Type", "application/sarif+json")
		response, err := server.Client().Do(request)
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		var out map[string]any
		_ = json.NewDecoder(response.Body).Decode(&out)
		return response.StatusCode, out
	}
	target := "/ingest/sarif?repository=o/r&commit=" + strings.Repeat("c", 40)

	for _, tc := range []struct {
		key, path, body string
		status          int
	}{
		{"viewer-key", target, pushedSarif, 403},
		{"triager-key", "/ingest/sarif?repository=o/r", pushedSarif, 422},
		{"triager-key", "/ingest/sarif?repository=..&commit=abcdef1", pushedSarif, 422},
		{"triager-key", target, `{"version":"2.0.0","runs":[]}`, 400},
		{"triager-key", target, strings.Repeat(" ", 21<<20), 413},
	} {
		if status, out := call(http.MethodPost, tc.key, tc.path, []byte(tc.body)); status != tc.status {
			t.Fatalf("%s %.40s: status = %d, body = %v", tc.path, tc.body, status, out)
		}
	}

	status, out := call(http.MethodPost, "triager-key", target, []byte(pushedSarif))
	if status != http.StatusAccepted {
		t.Fatalf("status = %d, body = %v", status, out)
	}
	status, job := call(http.MethodGet, "viewer-key", "/jobs/"+out["job_id"].(string), nil)
	ids, _ := job["finding_ids"].([]any)
	if status != 200 || job["state"] != "done" || job["kind"] != "sarif_ingest" || len(ids) != 2 {
		t.Fatalf("job = %v", job)
	}
	status, list := call(http.MethodGet, "viewer-key", "/findings/?path=ai_path", nil)
	found, _ := list["findings"].([]any)
	if status != 200 || len(found) != 2 {
		t.Fatalf("findings = %v", list)
	}
	first := found[0].(map[string]any)
	if first["source"] != "gitleaks" || first["state"] != "open" || first["repo"] != "o/r" || first["agent"] != "security" {
		t.Fatalf("finding = %v", first)
	}

	// Pushing the same log again does not duplicate the findings.
	if status, _ := call(http.MethodPost, "triager-key", target, []byte(pushedSarif)); status != http.StatusAccepted {
		t.Fatalf("repeat status = %d", status)
	}
	_, list = call(http.MethodGet, "viewer-key", "/findings/", nil)
	if found, _ := list["findings"].([]any); len(found) != 2 {
		t.Fatalf("repeat push duplicated findings: %d", len(found))
	}
}
