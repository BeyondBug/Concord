package llm

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/anthropics/anthropic-sdk-go/v2"
	"github.com/anthropics/anthropic-sdk-go/v2/option"
)

// DefaultAnthropicModel is used when ANTHROPIC_MODEL is unset. Claude Opus 5.6
// needs 30-day data retention; under zero data retention set claude-opus-5-5.
const DefaultAnthropicModel = "claude-opus-5-6"

// Anthropic calls the Claude Messages API through the official Go SDK.
type Anthropic struct {
	Client anthropic.Client
	Model  string
}

// NewAnthropic resolves credentials from the environment; opts are for tests (base URL, key).
func NewAnthropic(model string, opts ...option.RequestOption) Anthropic {
	return Anthropic{Client: anthropic.NewClient(opts...), Model: model}
}

func (a Anthropic) Complete(ctx context.Context, r Request) (Response, error) {
	message, err := a.Client.Beta.Messages.New(ctx, anthropic.BetaMessageNewParams{
		Model:     a.Model,
		MaxTokens: 16000,
		System:    []anthropic.BetaTextBlockParam{{Text: r.System}},
		Messages:  []anthropic.BetaMessageParam{anthropic.NewBetaUserMessage(anthropic.NewBetaTextBlock(r.User))},
		OutputConfig: anthropic.BetaOutputConfigParam{
			Effort: anthropic.BetaOutputConfigEffortMedium,
			Format: anthropic.BetaJSONOutputFormatParam{Schema: r.Schema},
		},
		// A policy decline is re-served by a fallback model inside the same call.
		Fallbacks: anthropic.BetaFallbacksParamOfDefault(),
		Betas:     []anthropic.AnthropicBeta{anthropic.AnthropicBetaServerSideFallback2026_07_01},
	})
	if err != nil {
		return Response{}, fmt.Errorf("anthropic: %w", err)
	}
	switch message.StopReason {
	case anthropic.BetaStopReasonEndTurn:
	case anthropic.BetaStopReasonRefusal:
		return Response{}, errors.New("anthropic: the model declined this finding")
	default:
		// schema_enforcement_failed, max_tokens and the rest: the JSON is not usable.
		return Response{}, fmt.Errorf("anthropic: stopped with %s", message.StopReason)
	}
	var text strings.Builder
	for _, block := range message.Content {
		if b, ok := block.AsAny().(anthropic.BetaTextBlock); ok {
			text.WriteString(b.Text)
		}
	}
	return Response{Text: text.String(), Provider: "anthropic", Model: string(message.Model)}, nil
}

func postJSON(ctx context.Context, client *http.Client, url string, headers map[string]string, body, out any) error {
	payload, err := json.Marshal(body)
	if err != nil {
		return err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	request.Header.Set("Content-Type", "application/json")
	for k, v := range headers {
		request.Header.Set(k, v)
	}
	if client == nil {
		client = http.DefaultClient
	}
	response, err := client.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		detail, _ := io.ReadAll(io.LimitReader(response.Body, 512))
		return fmt.Errorf("HTTP %d: %s", response.StatusCode, strings.TrimSpace(string(detail)))
	}
	return json.NewDecoder(io.LimitReader(response.Body, 16<<20)).Decode(out)
}

// OpenAI calls any OpenAI-compatible /chat/completions endpoint.
type OpenAI struct {
	BaseURL, APIKey, Model string
	HTTP                   *http.Client
}

func (o OpenAI) Complete(ctx context.Context, r Request) (Response, error) {
	var out struct {
		Model   string `json:"model"`
		Choices []struct {
			FinishReason string `json:"finish_reason"`
			Message      struct {
				Content *string `json:"content"`
				Refusal *string `json:"refusal"`
			} `json:"message"`
		} `json:"choices"`
	}
	body := map[string]any{
		"model": o.Model,
		"messages": []map[string]string{
			{"role": "system", "content": r.System}, {"role": "user", "content": r.User}},
		"response_format": map[string]any{"type": "json_schema",
			"json_schema": map[string]any{"name": "concord_answer", "strict": true, "schema": r.Schema}},
	}
	headers := map[string]string{}
	if o.APIKey != "" {
		headers["Authorization"] = "Bearer " + o.APIKey
	}
	if err := postJSON(ctx, o.HTTP, strings.TrimRight(o.BaseURL, "/")+"/chat/completions", headers, body, &out); err != nil {
		return Response{}, fmt.Errorf("openai: %w", err)
	}
	if len(out.Choices) == 0 {
		return Response{}, errors.New("openai: no choices in the reply")
	}
	choice := out.Choices[0]
	switch {
	case choice.Message.Refusal != nil && *choice.Message.Refusal != "":
		return Response{}, errors.New("openai: the model declined this finding")
	case choice.FinishReason != "stop" || choice.Message.Content == nil:
		return Response{}, fmt.Errorf("openai: stopped with %q", choice.FinishReason)
	}
	return Response{Text: *choice.Message.Content, Provider: "openai", Model: out.Model}, nil
}

// Ollama calls a local Ollama server's /api/chat with a JSON schema format.
type Ollama struct {
	BaseURL, Model string
	HTTP           *http.Client
}

func (o Ollama) Complete(ctx context.Context, r Request) (Response, error) {
	var out struct {
		Model      string `json:"model"`
		Done       bool   `json:"done"`
		DoneReason string `json:"done_reason"`
		Message    struct {
			Content string `json:"content"`
		} `json:"message"`
	}
	body := map[string]any{"model": o.Model, "stream": false, "format": r.Schema,
		"messages": []map[string]string{{"role": "system", "content": r.System}, {"role": "user", "content": r.User}}}
	if err := postJSON(ctx, o.HTTP, strings.TrimRight(o.BaseURL, "/")+"/api/chat", nil, body, &out); err != nil {
		return Response{}, fmt.Errorf("ollama: %w", err)
	}
	if !out.Done || out.DoneReason != "" && out.DoneReason != "stop" {
		return Response{}, fmt.Errorf("ollama: stopped with %q", out.DoneReason)
	}
	return Response{Text: out.Message.Content, Provider: "ollama", Model: out.Model}, nil
}
