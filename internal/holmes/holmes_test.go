package holmes_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/BeyondBug/Concord/internal/holmes"
	"github.com/BeyondBug/Concord/internal/triage"
)

// fakeHolmes answers /api/chat with the given analysis and tool call statuses.
func fakeHolmes(t *testing.T, analysis string, statuses ...string) *httptest.Server {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/readyz":
			return
		case "/api/chat":
		default:
			http.NotFound(w, r)
			return
		}
		var body struct {
			Ask            string         `json:"ask"`
			ResponseFormat map[string]any `json:"response_format"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		if !strings.Contains(body.Ask, `"artifact":"deploy.yaml"`) || body.ResponseFormat["type"] != "json_schema" {
			http.Error(w, "unexpected request", http.StatusBadRequest)
			return
		}
		calls := []map[string]any{}
		for i, status := range statuses {
			calls = append(calls, map[string]any{"tool_call_id": i, "tool_name": "kubectl_get", "description": "d",
				"result": map[string]any{"status": status}})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"analysis": analysis, "conversation_history": []any{}, "tool_calls": calls})
	}))
	t.Cleanup(server.Close)
	return server
}

var subject = holmes.Subject{Repo: "o/r", Artifact: "deploy.yaml", Claims: []holmes.Claim{
	{Agent: "kubernetes", Severity: "HIGH", Evidence: []triage.Evidence{{File: "deploy.yaml", Line: 3, Rule: "CKV_K8S_6", Tool: "checkov"}}},
	{Agent: "security", Severity: "HIGH", Evidence: []triage.Evidence{{File: "deploy.yaml", Line: 9, Rule: "secret", Tool: "semgrep"}}},
}}

func TestCorroborate(t *testing.T) {
	confirm := `{"corroborated_agents":["kubernetes","made-up"],"observations":["pod web-1 runs as uid 0"]}`
	for name, tc := range map[string]struct {
		analysis string
		statuses []string
		want     []string
	}{
		"confirmed by a tool result": {confirm, []string{"error", "success"}, []string{"kubernetes"}},
		"claim without tool calls":   {confirm, nil, []string{}},
		"only failed tool calls":     {confirm, []string{"error", "no_data"}, []string{}},
		"nothing confirmed":          {`{"corroborated_agents":[],"observations":[]}`, []string{"success"}, []string{}},
	} {
		w, err := holmes.Client{URL: fakeHolmes(t, tc.analysis, tc.statuses...).URL}.Corroborate(t.Context(), subject)
		if err != nil || !slices.Equal(w.Corroborated, tc.want) {
			t.Errorf("%s: %+v %v", name, w, err)
		}
		if name == "claim without tool calls" && !slices.Equal(w.Claimed, []string{"kubernetes"}) {
			t.Errorf("unknown agents must be dropped from the claim: %v", w.Claimed)
		}
	}
	if _, err := (holmes.Client{URL: fakeHolmes(t, "free text answer", "success").URL}).Corroborate(t.Context(), subject); err == nil {
		t.Error("a non-JSON analysis must be an error")
	}
}

func TestReadyAndRefusals(t *testing.T) {
	if err := (holmes.Client{URL: fakeHolmes(t, "{}").URL}).Ready(t.Context()); err != nil {
		t.Fatal(err)
	}
	for _, url := range []string{"ftp://h", "http://holmes.example.com", "nope"} {
		if _, err := (holmes.Client{URL: url}).Corroborate(t.Context(), subject); err == nil {
			t.Errorf("%s: expected a refusal", url)
		}
	}
}
