package defectdojo_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/BeyondBug/Concord/internal/defectdojo"
	"github.com/BeyondBug/Concord/internal/findings"
	"github.com/BeyondBug/Concord/internal/testdb"
)

func TestResultMapping(t *testing.T) {
	var f defectdojo.Finding
	_ = json.Unmarshal([]byte(`{"id":7,"title":"Open bucket","severity":"Critical","description":"d","file_path":"/main.tf","line":3,
		"vuln_id_from_tool":"","vulnerability_ids":[{"vulnerability_id":"CVE-2026-1"}],
		"related_fields":{"test":{"test_type":{"name":"Checkov Scan"}}}}`), &f)
	r := defectdojo.Result(f)
	if r.Tool != "checkov" || r.RuleID != "CVE-2026-1" || r.Level != "critical" || r.File != "main.tf" || r.StartLine != 3 {
		t.Fatalf("mapped %+v", r)
	}
	if findings.Severity(r.Level) != "CRITICAL" {
		t.Fatal("Critical must stay CRITICAL")
	}
	if r := defectdojo.Result(defectdojo.Finding{Title: "t", Severity: "Nope"}); r.Tool != "defectdojo" || r.RuleID != "t" || r.Level != "warning" {
		t.Fatalf("fallbacks %+v", r)
	}
}

// fakeDojo serves findings in pages of 100 and records notes and tags.
type fakeDojo struct {
	mu       sync.Mutex
	findings []map[string]any
	notes    map[int][]string
	tags     map[int][]string
}

func (d *fakeDojo) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Authorization") != "Token dojo-key" {
		http.Error(w, "no", http.StatusUnauthorized)
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	if r.Method == http.MethodGet && r.URL.Path == "/api/v2/findings/" {
		q := r.URL.Query()
		if q.Get("test__engagement__product") != "3" || q.Get("active") != "true" || q.Get("related_fields") != "true" {
			http.Error(w, "bad filter "+r.URL.RawQuery, http.StatusBadRequest)
			return
		}
		offset, _ := strconv.Atoi(q.Get("offset"))
		limit, _ := strconv.Atoi(q.Get("limit"))
		page := []map[string]any{}
		for i := offset; i < min(offset+limit, len(d.findings)); i++ {
			f := d.findings[i]
			f["tags"] = d.tags[f["id"].(int)]
			page = append(page, f)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"count": len(d.findings), "results": page})
		return
	}
	var id int
	var kind string
	if _, err := fmt.Sscanf(strings.ReplaceAll(r.URL.Path, "/", " "), " api v2 findings %d %s", &id, &kind); err != nil || r.Method != http.MethodPost {
		http.NotFound(w, r)
		return
	}
	var body struct {
		Entry string   `json:"entry"`
		Tags  []string `json:"tags"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body)
	switch kind {
	case "notes":
		d.notes[id] = append(d.notes[id], body.Entry)
	case "tags":
		d.tags[id] = append(d.tags[id], body.Tags...)
	}
	w.WriteHeader(http.StatusCreated)
	_, _ = w.Write([]byte("{}"))
}

func TestSyncTriagesAndWritesBackOnce(t *testing.T) {
	pool := testdb.Pool(t)
	dojo := &fakeDojo{notes: map[int][]string{}, tags: map[int][]string{999: {"concord:human-review"}}}
	// 150 findings: two pages. Findings 1 and 2 are the same rule at the same place (a duplicate).
	for i := 1; i <= 150; i++ {
		line := i
		if i == 2 {
			line = 1
		}
		dojo.findings = append(dojo.findings, map[string]any{"id": i, "title": "Bucket is public", "severity": "Low",
			"file_path": fmt.Sprintf("infra/%d.tf", line), "line": 1, "vuln_id_from_tool": "CKV_AWS_20",
			"related_fields": map[string]any{"test": map[string]any{"test_type": map[string]string{"name": "Checkov Scan"}}}})
	}
	dojo.findings = append(dojo.findings, map[string]any{"id": 999, "title": "already decided", "severity": "High"})
	server := httptest.NewServer(dojo)
	defer server.Close()
	client := defectdojo.Client{URL: server.URL, Token: "dojo-key"}

	report, err := defectdojo.Sync(t.Context(), client, pool, 3, "o/r", findings.DefaultTriage)
	if err != nil {
		t.Fatal(err)
	}
	if report != (defectdojo.Report{Read: 151, Skipped: 1, Triaged: 150, WrittenBack: 150}) {
		t.Fatalf("first sync: %+v", report)
	}
	// Exactly one of the two identical findings is the duplicate; which one depends on triage order.
	pair := []string{dojo.tags[1][0], dojo.tags[2][0]}
	if len(dojo.tags[1]) != 1 || len(dojo.tags[2]) != 1 || (pair[0] == "concord:duplicate") == (pair[1] == "concord:duplicate") {
		t.Fatalf("duplicate pair tags: %v", pair)
	}
	if got := dojo.tags[3]; len(got) != 1 || !strings.HasPrefix(got[0], "concord:") || got[0] == "concord:duplicate" {
		t.Fatalf("third finding tags: %v", got)
	}
	if len(dojo.notes[1]) != 1 || !strings.Contains(dojo.notes[1][0], "Concord triage of finding F-") {
		t.Fatalf("note: %v", dojo.notes[1])
	}
	if len(dojo.notes[999]) != 0 {
		t.Fatal("an already decided finding was written to")
	}
	// A second run finds everything tagged and changes nothing.
	report, err = defectdojo.Sync(t.Context(), client, pool, 3, "o/r", findings.DefaultTriage)
	if err != nil || report != (defectdojo.Report{Read: 151, Skipped: 151}) {
		t.Fatalf("second sync: %+v %v", report, err)
	}
	if len(dojo.notes[1]) != 1 || len(dojo.tags[1]) != 1 {
		t.Fatal("second sync wrote again")
	}
}
