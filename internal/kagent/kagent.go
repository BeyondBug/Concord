// Package kagent calls the kagent controller's MCP endpoint (kagent v0.10.x):
// list_agents and invoke_agent over Streamable HTTP. kagent is composed, not rebuilt.
package kagent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// Client talks to one kagent controller, e.g. http://127.0.0.1:8083/mcp.
type Client struct {
	Endpoint string
	HTTP     *http.Client
	// AllowHTTP permits plaintext http:// to a non-loopback host, such as an
	// in-cluster service. kagent's controller has no auth of its own.
	AllowHTTP bool
}

// Agent is one invokable kagent agent.
type Agent struct {
	Ref         string `json:"ref"` // namespace/name
	Description string `json:"description"`
}

// Reply is what an agent answered.
type Reply struct {
	Agent     string `json:"agent"`
	Text      string `json:"text"`
	ContextID string `json:"context_id"`
}

func (c Client) connect(ctx context.Context) (*mcp.ClientSession, error) {
	u, err := url.Parse(c.Endpoint)
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
		return nil, fmt.Errorf("kagent endpoint must be http(s)://host/path, got %q", c.Endpoint)
	}
	if u.Scheme == "http" && !c.AllowHTTP && !loopback(u.Hostname()) {
		return nil, fmt.Errorf("refusing plaintext http to %s: use https or allow http explicitly", u.Host)
	}
	client := mcp.NewClient(&mcp.Implementation{Name: "concord", Version: "0.1.0"}, nil)
	// One request-response exchange per call: no standalone SSE stream, no reconnects.
	return client.Connect(ctx, &mcp.StreamableClientTransport{
		Endpoint: c.Endpoint, HTTPClient: c.HTTP, DisableStandaloneSSE: true, MaxRetries: -1}, nil)
}

func loopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func (c Client) call(ctx context.Context, tool string, args map[string]any, structured any) (string, error) {
	session, err := c.connect(ctx)
	if err != nil {
		return "", err
	}
	defer session.Close()
	result, err := session.CallTool(ctx, &mcp.CallToolParams{Name: tool, Arguments: args})
	if err != nil {
		return "", fmt.Errorf("kagent %s: %w", tool, err)
	}
	var text []string
	for _, content := range result.Content {
		if t, ok := content.(*mcp.TextContent); ok {
			text = append(text, t.Text)
		}
	}
	joined := strings.Join(text, "\n")
	if result.IsError {
		return "", fmt.Errorf("kagent %s failed: %s", tool, joined)
	}
	if result.StructuredContent != nil {
		raw, err := json.Marshal(result.StructuredContent)
		if err == nil {
			err = json.Unmarshal(raw, structured)
		}
		if err != nil {
			return "", fmt.Errorf("kagent %s: unexpected structured result: %w", tool, err)
		}
	}
	return joined, nil
}

// ListAgents returns the agents the controller can invoke.
func (c Client) ListAgents(ctx context.Context) ([]Agent, error) {
	var out struct {
		Agents []Agent `json:"agents"`
	}
	text, err := c.call(ctx, "list_agents", map[string]any{}, &out)
	if err != nil || out.Agents != nil {
		return out.Agents, err
	}
	// Older servers only return text lines: "ns/name - description".
	var agents []Agent
	if strings.HasPrefix(text, "No invokable agents") {
		return agents, nil
	}
	for line := range strings.Lines(text) {
		ref, description, _ := strings.Cut(strings.TrimSpace(line), " - ")
		if ref != "" {
			agents = append(agents, Agent{Ref: strings.TrimSpace(ref), Description: description})
		}
	}
	return agents, nil
}

// Invoke sends task to the agent ref ("namespace/name") and returns its answer.
func (c Client) Invoke(ctx context.Context, ref, task string) (Reply, error) {
	if ns, name, ok := strings.Cut(ref, "/"); !ok || ns == "" || name == "" || strings.Contains(name, "/") {
		return Reply{}, errors.New("agent ref must be namespace/name")
	}
	var reply Reply
	text, err := c.call(ctx, "invoke_agent", map[string]any{"agent": ref, "task": task}, &reply)
	if err != nil {
		return Reply{}, err
	}
	if reply.Text == "" {
		reply.Text = text
	}
	if reply.Agent == "" {
		reply.Agent = ref
	}
	return reply, nil
}
