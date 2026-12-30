package llm_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/BeyondBug/Concord/internal/llm"
	"github.com/BeyondBug/Concord/internal/triage"
	"github.com/anthropics/anthropic-sdk-go/v2/option"
)

var finding = llm.Finding{ID: "F-1", Repo: "o/r", Severity: "HIGH", Artifact: "deploy.yaml", Tool: "checkov",
	Rule: "CKV_K8S_6", Message: "Containers should not run as root",
	Evidence: []triage.Evidence{{File: "deploy.yaml", Line: 12, Rule: "CKV_K8S_6", Tool: "checkov"}}}

// recorded serves testdata/name at path after check accepts the request body and headers.
func recorded(t *testing.T, path, name string, check func(r *http.Request, body map[string]any) string) *httptest.Server {
	reply, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		if r.URL.Path != path {
			http.NotFound(w, r)
			return
		}
		if problem := check(r, body); problem != "" {
			t.Errorf("%s request: %s", name, problem)
			http.Error(w, problem, http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(reply)
	}))
	t.Cleanup(server.Close)
	return server
}

// prompt checks what every provider must send: the system prompt and the evidence as data.
func prompt(user string) string {
	var sent llm.Finding
	if err := json.Unmarshal([]byte(user), &sent); err != nil || len(sent.Evidence) != 1 || sent.Evidence[0].Line != 12 {
		return "user message does not carry the finding and its evidence as JSON"
	}
	return ""
}

func anthropicCheck(r *http.Request, body map[string]any) string {
	format, _ := body["output_config"].(map[string]any)["format"].(map[string]any)
	switch {
	case r.Header.Get("X-Api-Key") != "test-key" && r.Header.Get("Authorization") != "Bearer test-key":
		return "missing API key"
	case !strings.Contains(r.Header.Get("Anthropic-Beta"), "server-side-fallback-2026-07-01") || body["fallbacks"] != "default":
		return "missing refusal fallbacks"
	case body["model"] != "claude-opus-5-6" || format["type"] != "json_schema" || format["schema"] == nil:
		return "missing model or output schema"
	}
	messages := body["messages"].([]any)
	content := messages[0].(map[string]any)["content"].([]any)
	return prompt(content[0].(map[string]any)["text"].(string))
}

func chatCheck(r *http.Request, body map[string]any) string {
	messages := body["messages"].([]any)
	if len(messages) != 2 || messages[0].(map[string]any)["role"] != "system" {
		return "want a system and a user message"
	}
	return prompt(messages[1].(map[string]any)["content"].(string))
}

func TestProvidersReturnLabeledSuggestions(t *testing.T) {
	anthropicServer := recorded(t, "/v1/messages", "anthropic.json", anthropicCheck)
	openaiServer := recorded(t, "/v1/chat/completions", "openai.json", func(r *http.Request, body map[string]any) string {
		format := body["response_format"].(map[string]any)
		if r.Header.Get("Authorization") != "Bearer sk-test" || format["type"] != "json_schema" {
			return "missing key or response_format"
		}
		return chatCheck(r, body)
	})
	ollamaServer := recorded(t, "/api/chat", "ollama.json", func(r *http.Request, body map[string]any) string {
		if body["stream"] != false || body["format"] == nil {
			return "want stream=false and a format schema"
		}
		return chatCheck(r, body)
	})
	for name, provider := range map[string]llm.Provider{
		"anthropic": llm.NewAnthropic("claude-opus-5-6", option.WithBaseURL(anthropicServer.URL), option.WithAPIKey("test-key")),
		"openai":    llm.OpenAI{BaseURL: openaiServer.URL + "/v1", APIKey: "sk-test", Model: "gpt-compatible-model"},
		"ollama":    llm.Ollama{BaseURL: ollamaServer.URL, Model: "llama3.2"},
	} {
		s, err := llm.Suggest(t.Context(), provider, finding)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if s.Label != llm.Label || s.Provider != name || s.Model == "" || !strings.Contains(s.RootCause, "runAsNonRoot") ||
			len(s.Rollback) != 2 {
			t.Errorf("%s: %+v", name, s)
		}
	}
}

func TestUnusableAnswersAreErrors(t *testing.T) {
	accept := func(*http.Request, map[string]any) string { return "" }
	for name, provider := range map[string]llm.Provider{
		"anthropic refusal": llm.NewAnthropic("claude-opus-5-6", option.WithAPIKey("k"),
			option.WithBaseURL(recorded(t, "/v1/messages", "anthropic_refusal.json", accept).URL)),
		"anthropic schema failure": llm.NewAnthropic("claude-opus-5-6", option.WithAPIKey("k"),
			option.WithBaseURL(recorded(t, "/v1/messages", "anthropic_schema_failed.json", accept).URL)),
		"openai refusal":   llm.OpenAI{BaseURL: recorded(t, "/chat/completions", "openai_refusal.json", accept).URL, Model: "m"},
		"openai truncated": llm.OpenAI{BaseURL: recorded(t, "/chat/completions", "openai_length.json", accept).URL, Model: "m"},
	} {
		if s, err := llm.Suggest(t.Context(), provider, finding); err == nil {
			t.Errorf("%s: want an error, got %+v", name, s)
		}
	}
}

func TestFromEnv(t *testing.T) {
	t.Setenv("LLM_PROVIDER", "")
	if p, err := llm.FromEnv(); p != nil || err != nil {
		t.Fatalf("unset: %v %v", p, err)
	}
	t.Setenv("LLM_PROVIDER", "openai")
	t.Setenv("OPENAI_MODEL", "")
	if _, err := llm.FromEnv(); err == nil {
		t.Fatal("openai without a model must fail")
	}
	t.Setenv("LLM_PROVIDER", "anthropic")
	t.Setenv("ANTHROPIC_MODEL", "")
	if p, err := llm.FromEnv(); err != nil || p.(llm.Anthropic).Model != llm.DefaultAnthropicModel {
		t.Fatalf("anthropic default: %v %v", p, err)
	}
	t.Setenv("LLM_PROVIDER", "gemini")
	if _, err := llm.FromEnv(); err == nil {
		t.Fatal("unknown provider must fail")
	}
}
