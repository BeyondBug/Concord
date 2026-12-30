package kagent_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/BeyondBug/Concord/internal/kagent"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type invokeIn struct {
	Agent     string `json:"agent"`
	Task      string `json:"task"`
	ContextID string `json:"context_id,omitempty"`
}

type invokeOut struct {
	Agent     string `json:"agent"`
	Text      string `json:"text"`
	ContextID string `json:"context_id,omitempty"`
}

type agentsOut struct {
	Agents []kagent.Agent `json:"agents"`
}

// fakeKagent serves kagent's two controller tools over Streamable HTTP.
// With structured false it answers in text only, like older controllers.
func fakeKagent(t *testing.T, structured bool) *httptest.Server {
	server := mcp.NewServer(&mcp.Implementation{Name: "kagent", Version: "v0.10.0"}, nil)
	if structured {
		mcp.AddTool(server, &mcp.Tool{Name: "list_agents"}, func(context.Context, *mcp.CallToolRequest, struct{}) (*mcp.CallToolResult, agentsOut, error) {
			return nil, agentsOut{Agents: []kagent.Agent{{Ref: "kagent/k8s-agent", Description: "Kubernetes expert"}}}, nil
		})
		mcp.AddTool(server, &mcp.Tool{Name: "invoke_agent"}, func(_ context.Context, _ *mcp.CallToolRequest, in invokeIn) (*mcp.CallToolResult, invokeOut, error) {
			if in.Agent != "kagent/k8s-agent" {
				return &mcp.CallToolResult{IsError: true, Content: []mcp.Content{&mcp.TextContent{Text: "agent not found: " + in.Agent}}}, invokeOut{}, nil
			}
			return nil, invokeOut{Agent: in.Agent, Text: "Pod runs as root: " + in.Task, ContextID: "ctx-1"}, nil
		})
	} else {
		text := func(s string) mcp.ToolHandler {
			return func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
				return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: s}}}, nil
			}
		}
		schema := map[string]any{"type": "object"}
		server.AddTool(&mcp.Tool{Name: "list_agents", InputSchema: schema}, text("kagent/k8s-agent - Kubernetes expert\nkagent/helm-agent - Helm\n"))
		server.AddTool(&mcp.Tool{Name: "invoke_agent", InputSchema: schema}, text("plain answer"))
	}
	httpServer := httptest.NewServer(mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return server }, nil))
	t.Cleanup(httpServer.Close)
	return httpServer
}

func TestStructuredController(t *testing.T) {
	client := kagent.Client{Endpoint: fakeKagent(t, true).URL}
	agents, err := client.ListAgents(t.Context())
	if err != nil || len(agents) != 1 || agents[0] != (kagent.Agent{Ref: "kagent/k8s-agent", Description: "Kubernetes expert"}) {
		t.Fatalf("list: %+v %v", agents, err)
	}
	reply, err := client.Invoke(t.Context(), "kagent/k8s-agent", "check deploy.yaml")
	if err != nil || reply != (kagent.Reply{Agent: "kagent/k8s-agent", Text: "Pod runs as root: check deploy.yaml", ContextID: "ctx-1"}) {
		t.Fatalf("invoke: %+v %v", reply, err)
	}
	if _, err := client.Invoke(t.Context(), "kagent/missing", "x"); err == nil || !strings.Contains(err.Error(), "agent not found") {
		t.Fatalf("tool error not surfaced: %v", err)
	}
}

func TestTextOnlyController(t *testing.T) {
	client := kagent.Client{Endpoint: fakeKagent(t, false).URL}
	agents, err := client.ListAgents(t.Context())
	if err != nil || len(agents) != 2 || agents[1] != (kagent.Agent{Ref: "kagent/helm-agent", Description: "Helm"}) {
		t.Fatalf("list: %+v %v", agents, err)
	}
	reply, err := client.Invoke(t.Context(), "kagent/k8s-agent", "x")
	if err != nil || reply.Text != "plain answer" || reply.Agent != "kagent/k8s-agent" {
		t.Fatalf("invoke: %+v %v", reply, err)
	}
}

func TestRefusals(t *testing.T) {
	for _, endpoint := range []string{"ftp://x/mcp", "not a url", "http://kagent.example.com:8083/mcp"} {
		if _, err := (kagent.Client{Endpoint: endpoint}).ListAgents(t.Context()); err == nil {
			t.Errorf("%s: expected a refusal", endpoint)
		}
	}
	for _, ref := range []string{"k8s-agent", "/x", "a/", "a/b/c"} {
		if _, err := (kagent.Client{Endpoint: "http://127.0.0.1:1/mcp"}).Invoke(t.Context(), ref, "x"); err == nil || !strings.Contains(err.Error(), "namespace/name") {
			t.Errorf("%s: %v", ref, err)
		}
	}
}
