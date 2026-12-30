package store_test

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/BeyondBug/Concord/internal/auth"
	"github.com/BeyondBug/Concord/internal/httpapi"
	"github.com/BeyondBug/Concord/internal/store"
	"github.com/BeyondBug/Concord/internal/store/db"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/stdlib"
)

func TestGoReadContract(t *testing.T) {
	dsn := os.Getenv("CONCORD_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("set CONCORD_TEST_POSTGRES_DSN to run the read contract against PostgreSQL")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	pool := testDatabase(t, ctx, dsn)
	migrations := stdlib.OpenDBFromPool(pool)
	defer migrations.Close()
	provider, err := store.NewMigrator(migrations)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := provider.Up(ctx); err != nil {
		t.Fatal(err)
	}
	queries := db.New(pool)
	checkVerification(t, ctx, queries, 0, -1)
	for _, row := range []db.CreateFindingParams{
		{ID: "F-1", Severity: "HIGH", Artifact: "main.tf", Repo: "test/repo", Source: "test", Path: "ai_path",
			Agent:  pgtype.Text{String: "infra", Valid: true},
			Result: []byte(`{"path":"ai_path","agent":"infra","agents":{"infra":0.8},"analyses":{},"auto_resolved":false,"timeline":[]}`)},
		{ID: "F-2", Severity: "LOW", Artifact: "main.tf", Repo: "test/repo", Source: "test", Path: "fast_path",
			Result: []byte(`{"path":"fast_path"}`)},
	} {
		if _, err := queries.CreateFinding(ctx, row); err != nil {
			t.Fatal(err)
		}
	}
	for _, entry := range []db.AppendAuditParams{
		{FindingID: "F-1", Path: "ai_path", Reason: "ESCALATE", CorrelationID: "req-1"},
		{FindingID: "F-1", Path: "ai_path", Reason: "TIEBREAK", CorrelationID: "req-1"},
		{FindingID: "F-2", Path: "fast_path", Reason: "RULE", CorrelationID: "req-2",
			Actor: []byte(`{"subject":"operator","kind":"api_key","role":"triager"}`)},
	} {
		if _, err := queries.AppendAudit(ctx, entry); err != nil {
			t.Fatal(err)
		}
	}

	key := rand.Text()
	credentials := map[auth.Role]string{auth.Viewer: key, auth.Triager: rand.Text(), auth.Admin: rand.Text()}
	var keys []map[string]string
	for role, credential := range credentials {
		keys = append(keys, map[string]string{"id": string(role), "role": string(role), "key": credential})
	}
	encoded, err := json.Marshal(keys)
	if err != nil {
		t.Fatal(err)
	}
	authentication, err := auth.New(ctx, auth.Config{KeysJSON: string(encoded)})
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(httpapi.NewHandler(httpapi.Config{Pool: pool, Queries: queries, Auth: authentication, Provider: "ollama"}))
	defer server.Close()

	cases := []struct {
		path   string
		status int
		wants  map[string]any
	}{
		{"/health", 200, map[string]any{"status": "ok", "service": "concord", "version": "0.1.0", "auth_enforced": true}},
		{"/version", 200, map[string]any{"service": "concord", "version": "0.1.0"}},
		{"/findings/?limit=1", 200, map[string]any{"findings.0.id": "F-2", "stats.total": 2, "stats.fast": 1, "stats.ai": 1, "stats.tiebreaks": 1, "llm_provider": "ollama"}},
		{"/findings/?severity=high&path=ai_path", 200, map[string]any{"findings.0.id": "F-1", "filters.severity": "high", "filters.path": "ai_path"}},
		{"/findings/?severity=CRITICAL", 200, map[string]any{"findings": []any{}}},
		{"/findings/severity", 200, map[string]any{"by_severity.HIGH": 1, "by_severity.LOW": 1}},
		{"/findings/incidents", 200, map[string]any{"total": 1, "incidents.0.artifact": "main.tf", "incidents.0.count": 2, "incidents.0.max_severity": "HIGH", "incidents.0.unresolved": 1}},
		{"/findings/F-1", 200, map[string]any{"id": "F-1", "agent": "infra", "result.agents.infra": 0.8}},
		{"/findings/F-2", 200, map[string]any{"id": "F-2", "agent": nil}},
		{"/findings/F-1/detail", 200, map[string]any{"finding.id": "F-1", "agents.infra": 0.8, "auto_resolved": false, "timeline.0.reason": "ESCALATE", "timeline.1.reason": "TIEBREAK"}},
		{"/findings/F-2/detail", 200, map[string]any{"finding.id": "F-2", "agents": map[string]any{}, "skipped_agents": map[string]any{}}},
		{"/audit/?limit=1", 200, map[string]any{"total": 1, "entries.0.finding_id": "F-2", "entries.0.correlation_id": "req-2", "entries.0.actor.subject": "operator"}},
		{"/audit/?finding_id=F-1", 200, map[string]any{"total": 2, "entries.0.reason": "TIEBREAK"}},
		{"/agents/", 200, map[string]any{"active": 0, "blocked": 5, "agents.0.status": "blocked"}},
		{"/findings/?limit=0", 422, map[string]any{"detail": "Invalid limit"}},
		{"/findings/?limit=4294967297", 422, map[string]any{"detail": "Invalid limit"}},
		{"/findings/?severity=unknown", 422, map[string]any{"detail": "Invalid severity"}},
		{"/findings/?path=unknown", 422, map[string]any{"detail": "Invalid path"}},
		{"/audit/?finding_id=%20", 422, map[string]any{"detail": "Invalid finding ID"}},
		{"/findings/%20", 422, map[string]any{"detail": "Invalid finding ID"}},
		{"/findings/MISSING", 404, map[string]any{"detail": "Finding not found"}},
		{"/findings/MISSING/detail", 404, map[string]any{"detail": "Finding not found"}},
	}
	for _, tc := range cases {
		t.Run(tc.path, func(t *testing.T) {
			response := readRequest(t, server, tc.path, "X-API-Key", key, tc.status)
			var document any
			if err := json.NewDecoder(response.Body).Decode(&document); err != nil {
				t.Fatal(err)
			}
			for path, want := range tc.wants {
				assertJSONValue(t, document, path, want)
			}
		})
	}

	for _, path := range []string{"/findings/", "/findings/severity", "/findings/incidents",
		"/findings/F-1", "/findings/F-1/detail", "/audit/", "/agents/"} {
		readRequest(t, server, path, "", "", 401)
		for _, credential := range credentials {
			readRequest(t, server, path, "X-API-Key", credential, 200)
		}
	}
	readRequest(t, server, "/audit/verify", "", "", 401)
	for _, role := range []auth.Role{auth.Viewer, auth.Triager} {
		readRequest(t, server, "/audit/verify", "X-API-Key", credentials[role], 403)
	}
	verify := func(valid bool) {
		t.Helper()
		response := readRequest(t, server, "/audit/verify", "X-API-Key", credentials[auth.Admin], 200)
		var result map[string]any
		if err := json.NewDecoder(response.Body).Decode(&result); err != nil {
			t.Fatal(err)
		}
		assertJSONValue(t, result, "valid", valid)
		assertJSONValue(t, result, "checked", 3)
		if !valid {
			assertJSONValue(t, result, "first_bad_entry", 0)
		}
	}
	verify(true)
	if _, err := pool.Exec(ctx, "UPDATE concord.audit SET reason = 'changed' WHERE chain_position = 1"); err != nil {
		t.Fatal(err)
	}
	verify(false)
	readRequest(t, server, "/health", "", "", 200)
	readRequest(t, server, "/version", "", "", 200)
	readRequest(t, server, "/findings/", "", "", 401)
	readRequest(t, server, "/findings/", "X-API-Key", rand.Text(), 401)
	readRequest(t, server, "/audit/", "Authorization", "Bearer "+key, 200)
	response := readRequest(t, server, "/", "", "", 200)
	page, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(response.Header.Get("Content-Type"), "text/html") ||
		!strings.Contains(response.Header.Get("Content-Security-Policy"), "script-src 'sha256-") ||
		!strings.Contains(string(page), "<h1>Security dashboard</h1>") {
		t.Fatal("expected the embedded dashboard with its content security policy")
	}
}

func readRequest(t *testing.T, server *httptest.Server, path, header, value string, status int) *http.Response {
	t.Helper()
	request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, server.URL+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	if header != "" {
		request.Header.Set(header, value)
	}
	response, err := server.Client().Do(request)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { response.Body.Close() })
	if response.StatusCode != status {
		body, _ := io.ReadAll(response.Body)
		t.Fatalf("GET %s = %d, want %d. Body %s", path, response.StatusCode, status, body)
	}
	return response
}

func assertJSONValue(t *testing.T, document any, path string, want any) {
	t.Helper()
	for _, part := range strings.Split(path, ".") {
		switch node := document.(type) {
		case map[string]any:
			var ok bool
			document, ok = node[part]
			if !ok {
				t.Fatalf("missing %s in %s", part, path)
			}
		case []any:
			index, err := strconv.Atoi(part)
			if err != nil || index < 0 || index >= len(node) {
				t.Fatalf("invalid index %s in %s", part, path)
			}
			document = node[index]
		default:
			t.Fatalf("cannot resolve %s in %s", part, path)
		}
	}
	gotJSON, _ := json.Marshal(document)
	wantJSON, _ := json.Marshal(want)
	if string(gotJSON) != string(wantJSON) {
		t.Errorf("%s = %s, want %s", path, gotJSON, wantJSON)
	}
}
