package httpapi_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/BeyondBug/Concord/internal/auth"
	"github.com/BeyondBug/Concord/internal/findings"
	"github.com/BeyondBug/Concord/internal/httpapi"
	"github.com/BeyondBug/Concord/internal/sarif"
	"github.com/BeyondBug/Concord/internal/store/db"
	"github.com/BeyondBug/Concord/internal/testdb"
	"github.com/jackc/pgx/v5/pgtype"
)

func TestTriageChangesAreAudited(t *testing.T) {
	dsn := os.Getenv("CONCORD_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("set CONCORD_TEST_POSTGRES_DSN to run the triage test")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	pool := testdb.Pool(t)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "main.tf"), []byte("acl = \"public-read\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ids, err := findings.Record(ctx, pool, pgtype.UUID{}, "o/r", strings.Repeat("a", 40), dir,
		[]sarif.Result{{Tool: "checkov", RuleID: "CKV_AWS_20", File: "main.tf", StartLine: 1}})
	if err != nil {
		t.Fatal(err)
	}
	id := ids[0]

	keys := `[{"id":"alice","key":"triager-key","role":"triager"},{"id":"bob","key":"viewer-key","role":"viewer"}]`
	authentication, err := auth.New(ctx, auth.Config{KeysJSON: keys})
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(httpapi.NewHandler(httpapi.Config{Pool: pool, Queries: db.New(pool), Auth: authentication}))
	defer server.Close()
	patch := func(key, target, body string) (int, map[string]any) {
		request, _ := http.NewRequest(http.MethodPatch, server.URL+"/findings/"+target, bytes.NewBufferString(body))
		request.Header.Set("X-API-Key", key)
		response, err := server.Client().Do(request)
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		var out map[string]any
		_ = json.NewDecoder(response.Body).Decode(&out)
		return response.StatusCode, out
	}

	if status, _ := patch("viewer-key", id, `{"state":"suppressed"}`); status != http.StatusForbidden {
		t.Fatalf("viewer patch = %d", status)
	}
	for _, body := range []string{`{}`, `{"state":"closed"}`, `{"assignee":""}`, `{"other":1}`, `[`} {
		if status, _ := patch("triager-key", id, body); status != http.StatusUnprocessableEntity {
			t.Fatalf("%s = %d", body, status)
		}
	}
	if status, _ := patch("triager-key", "F-missing", `{"state":"resolved"}`); status != http.StatusNotFound {
		t.Fatalf("missing = %d", status)
	}

	steps := []struct{ body, state, assignee string }{
		{`{"assignee":"carol"}`, "assigned", "carol"},
		{`{"assignee":null}`, "open", ""},
		{`{"state":"false_positive","reason":"test fixture"}`, "false_positive", ""},
	}
	for _, step := range steps {
		status, out := patch("triager-key", id, step.body)
		assignee, _ := out["assignee"].(string)
		if status != http.StatusOK || out["state"] != step.state || assignee != step.assignee {
			t.Fatalf("%s: status = %d, body = %v", step.body, status, out)
		}
	}

	timeline, err := db.New(pool).FindingTimeline(ctx, id)
	if err != nil || len(timeline) != 4 {
		t.Fatalf("timeline = %+v, err = %v", timeline, err)
	}
	last := timeline[3]
	var actor auth.Principal
	_ = json.Unmarshal(last.Actor, &actor)
	if last.Reason != "TRIAGE state open->false_positive assignee none->none: test fixture" || actor.Subject != "alice" {
		t.Fatalf("last audit = %s by %s", last.Reason, last.Actor)
	}
	if result, err := db.New(pool).VerifyAudit(ctx); err != nil || result.FirstBadEntry != -1 {
		t.Fatalf("audit chain = %+v, err = %v", result, err)
	}
}
