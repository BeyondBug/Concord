package httpapi_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/BeyondBug/Concord/internal/auth"
	"github.com/BeyondBug/Concord/internal/httpapi"
	"github.com/BeyondBug/Concord/internal/store/db"
	"github.com/BeyondBug/Concord/internal/testdb"
	"github.com/jackc/pgx/v5/pgxpool"
)

func seedPending(t *testing.T, ctx context.Context, pool *pgxpool.Pool, id string, age time.Duration) {
	t.Helper()
	q := db.New(pool)
	_, err := q.CreateFinding(ctx, db.CreateFindingParams{ID: id, Severity: "HIGH", Artifact: "main.tf", Repo: "o/r",
		Source: "checkov", Path: "ai_path",
		Result: []byte(`{"path":"ai_path","decision":"HUMAN_REVIEW","agents":{"infra":0.8,"security":0.75},"auto_resolved":false,"needs_approval":true}`)})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, "UPDATE concord.findings SET created_at = now() - $2::interval WHERE id = $1", id, fmt.Sprintf("%d seconds", int(age.Seconds()))); err != nil {
		t.Fatal(err)
	}
}

func TestApprovalsFinalizeExactlyOnce(t *testing.T) {
	dsn := os.Getenv("CONCORD_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("set CONCORD_TEST_POSTGRES_DSN to run the approval test")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	pool := testdb.Pool(t)

	var issues atomic.Int32
	github := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/repos/o/r/issues" || r.Header.Get("Authorization") != "Bearer gh-token" {
			http.Error(w, "unexpected", http.StatusBadRequest)
			return
		}
		n := issues.Add(1)
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]string{"html_url": fmt.Sprintf("https://github.com/o/r/issues/%d", n)})
	}))
	defer github.Close()

	keys := `[{"id":"alice","key":"triager-key","role":"triager"},{"id":"root","key":"admin-key","role":"admin"}]`
	authentication, err := auth.New(ctx, auth.Config{KeysJSON: keys})
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(httpapi.NewHandler(httpapi.Config{Pool: pool, Queries: db.New(pool), Auth: authentication,
		GitHub: httpapi.GitHub{Token: "gh-token", API: github.URL}}))
	defer server.Close()
	post := func(key, path string) (int, map[string]any) {
		request, _ := http.NewRequest(http.MethodPost, server.URL+path, nil)
		request.Header.Set("X-API-Key", key)
		response, err := server.Client().Do(request)
		if err != nil {
			t.Error(err)
			return 0, nil
		}
		defer response.Body.Close()
		var out map[string]any
		_ = json.NewDecoder(response.Body).Decode(&out)
		return response.StatusCode, out
	}
	race := func(requests ...func() int) map[int]int {
		var wg sync.WaitGroup
		var mu sync.Mutex
		codes := map[int]int{}
		start := make(chan struct{})
		for _, request := range requests {
			wg.Go(func() {
				<-start
				code := request()
				mu.Lock()
				codes[code]++
				mu.Unlock()
			})
		}
		close(start)
		wg.Wait()
		return codes
	}
	approve := func(id string) func() int {
		return func() int { code, _ := post("triager-key", "/events/findings/"+id+"/approve/infra"); return code }
	}

	seedPending(t, ctx, pool, "F-race", 0)
	many := make([]func() int, 20)
	for i := range many {
		many[i] = approve("F-race")
	}
	if codes := race(many...); codes[200] != 1 || codes[409] != 19 {
		t.Fatalf("20 concurrent approvals: %v", codes)
	}
	if issues.Load() != 1 {
		t.Fatalf("%d GitHub issues created, want 1", issues.Load())
	}

	seedPending(t, ctx, pool, "F-reject", 0)
	codes := race(approve("F-reject"), func() int { c, _ := post("triager-key", "/events/findings/F-reject/reject?reason=no"); return c })
	if codes[200] != 1 || codes[409] != 1 {
		t.Fatalf("approve vs reject: %v", codes)
	}

	seedPending(t, ctx, pool, "F-expire", 48*time.Hour)
	var expired []any
	codes = race(approve("F-expire"), func() int {
		c, out := post("admin-key", "/events/approvals/expire?max_age_hours=24")
		expired, _ = out["expired"].([]any)
		return c
	})
	if (codes[200] == 2) == (len(expired) == 1) {
		t.Fatalf("approve vs expire: codes %v, expired %v", codes, expired)
	}

	seedPending(t, ctx, pool, "F-identity", 0)
	if code, _ := post("triager-key", "/events/findings/F-identity/approve/kubernetes"); code != http.StatusBadRequest {
		t.Fatalf("non-candidate agent = %d", code)
	}
	if code, _ := post("triager-key", "/events/findings/F-none/approve/infra"); code != http.StatusNotFound {
		t.Fatalf("missing finding = %d", code)
	}
	code, out := post("triager-key", "/events/findings/F-identity/approve/infra")
	approver, _ := out["approver"].(map[string]any)
	if code != 200 || approver["subject"] != "alice" || out["github_url"] == nil {
		t.Fatalf("approve = %d %v", code, out)
	}

	// Each finding has exactly one final decision in the audit log, and the chain holds.
	q := db.New(pool)
	for _, id := range []string{"F-race", "F-reject", "F-expire", "F-identity"} {
		timeline, err := q.FindingTimeline(ctx, id)
		if err != nil || len(timeline) != 1 {
			t.Fatalf("%s timeline = %+v, err = %v", id, timeline, err)
		}
	}
	if result, err := q.VerifyAudit(ctx); err != nil || result.FirstBadEntry != -1 {
		t.Fatalf("audit = %+v, %v", result, err)
	}
	if code, out := post("triager-key", "/events/approvals/pending"); code != http.StatusMethodNotAllowed {
		t.Fatalf("POST pending = %d %v", code, out)
	}
}
