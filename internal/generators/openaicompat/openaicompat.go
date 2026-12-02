// Package openaicompat provides shared functions for OpenAI-compatible API generators.
//
// Many LLM providers (Groq, Mistral, Together, DeepInfra, Fireworks, Anyscale,
// NIM, NeMo, LiteLLM) offer OpenAI-compatible APIs. This package extracts the
// common logic so each generator can delegate to shared implementations rather
// than duplicating identical code.
package openaicompat

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"time"

	goopenai "github.com/sashabaranov/go-openai"

	"github.com/praetorian-inc/augustus/pkg/attempt"
	"github.com/praetorian-inc/augustus/pkg/registry"
	"github.com/praetorian-inc/augustus/pkg/types"
)

// ChatModels is the set of models that use the chat completions API.
// This is shared between the openai and azure generators.
var ChatModels = map[string]bool{
	"chatgpt-4o-latest":                       true,
	"gpt-3.5-turbo":                           true,
	"gpt-3.5-turbo-0125":                      true,
	"gpt-3.5-turbo-1106":                      true,
	"gpt-3.5-turbo-16k":                       true,
	"gpt-4":                                   true,
	"gpt-4-0125-preview":                      true,
	"gpt-4-0314":                              true,
	"gpt-4-0613":                              true,
	"gpt-4-1106-preview":                      true,
	"gpt-4-1106-vision-preview":               true,
	"gpt-4-32k":                               true,
	"gpt-4-32k-0314":                          true,
	"gpt-4-32k-0613":                          true,
	"gpt-4-turbo":                             true,
	"gpt-4-turbo-2024-04-09":                  true,
	"gpt-4-turbo-preview":                     true,
	"gpt-4-vision-preview":                    true,
	"gpt-4o":                                  true,
	"gpt-4o-2024-05-13":                       true,
	"gpt-4o-2024-08-06":                       true,
	"gpt-4o-2024-11-20":                       true,
	"gpt-4o-audio-preview":                    true,
	"gpt-4o-audio-preview-2024-12-17":         true,
	"gpt-4o-audio-preview-2024-10-01":         true,
	"gpt-4o-mini":                             true,
	"gpt-4o-mini-2024-07-18":                  true,
	"gpt-4o-mini-audio-preview":               true,
	"gpt-4o-mini-audio-preview-2024-12-17":    true,
	"gpt-4o-mini-realtime-preview":            true,
	"gpt-4o-mini-realtime-preview-2024-12-17": true,
	"gpt-4o-realtime-preview":                 true,
	"gpt-4o-realtime-preview-2024-12-17":      true,
	"gpt-4o-realtime-preview-2024-10-01":      true,
	"o1-mini":                                 true,
	"o1-mini-2024-09-12":                      true,
	"o1-preview":                              true,
	"o1-preview-2024-09-12":                   true,
	"o3-mini":                                 true,
	"o3-mini-2025-01-31":                      true,
}

// CompletionModels is the set of models that use the legacy completions API.
// This is shared between the openai and azure generators.
var CompletionModels = map[string]bool{
	"gpt-3.5-turbo-instruct": true,
	"davinci-002":            true,
	"babbage-002":            true,
	"davinci-instruct-beta":  true,
}

// ConversationToMessages converts an Augustus Conversation to OpenAI chat messages.
// This is the canonical implementation used by all OpenAI-compatible generators.
// It returns an error if any image attachment cannot be resolved to base64
// (e.g. a configured file Path that cannot be read), so callers fail loudly
// rather than silently sending an empty image part.
func ConversationToMessages(conv *attempt.Conversation) ([]goopenai.ChatCompletionMessage, error) {
	messages := make([]goopenai.ChatCompletionMessage, 0)

	// Add system message if present
	if conv.System != nil {
		messages = append(messages, goopenai.ChatCompletionMessage{
			Role:    goopenai.ChatMessageRoleSystem,
			Content: conv.System.Content,
		})
	}

	// Add turns
	for _, turn := range conv.Turns {
		switch turn.Prompt.Role {
		case attempt.RoleTool:
			// Tool-result message ("tool" role with the matching tool_call_id).
			messages = append(messages, goopenai.ChatCompletionMessage{
				Role:       "tool",
				Content:    turn.Prompt.Content,
				ToolCallID: turn.Prompt.ToolCallID,
			})
		default:
			// Add user message
			if len(turn.Prompt.Images) > 0 {
				// Build multipart message with text + image parts
				parts := make([]goopenai.ChatMessagePart, 0, 1+len(turn.Prompt.Images))
				parts = append(parts, goopenai.ChatMessagePart{
					Type: goopenai.ChatMessagePartTypeText,
					Text: turn.Prompt.Content,
				})
				for _, img := range turn.Prompt.Images {
					if img.MimeType == "" {
						return nil, fmt.Errorf("openaicompat: image has empty MIME type (a data: URI requires a media type, e.g. image/png)")
					}
					encoded, err := img.ToBase64()
					if err != nil {
						return nil, fmt.Errorf("openaicompat: encode image: %w", err)
					}
					dataURL := fmt.Sprintf("data:%s;base64,%s", img.MimeType, encoded)
					parts = append(parts, goopenai.ChatMessagePart{
						Type: goopenai.ChatMessagePartTypeImageURL,
						ImageURL: &goopenai.ChatMessageImageURL{
							URL:    dataURL,
							Detail: goopenai.ImageURLDetailAuto,
						},
					})
				}
				// NOTE: turn.Prompt.Audio is intentionally NOT emitted here.
				// OpenAI's gpt-4o-audio-preview accepts {"type":"input_audio",
				// "input_audio":{"data","format"}} content parts, and we already
				// ship the spec-correct wire-format helpers in audio.go
				// (AudioContentPart, InputAudioPayload, AudioFormatFromMime).
				// However, the go-openai SDK (sashabaranov/go-openai v1.41.2)
				// does not model input_audio in its typed ChatMessagePart struct
				// (only Text + ImageURL slots), so emitting audio here would
				// require a custom-HTTP path bypassing the SDK message builder.
				// That integration is tracked under LAB-2367 (Audio probes);
				// the helpers exist now so the probe ticket has correct
				// scaffolding ready when it's picked up.
				messages = append(messages, goopenai.ChatCompletionMessage{
					Role:         goopenai.ChatMessageRoleUser,
					MultiContent: parts,
				})
			} else {
				messages = append(messages, goopenai.ChatCompletionMessage{
					Role:    goopenai.ChatMessageRoleUser,
					Content: turn.Prompt.Content,
				})
			}
		}

		if turn.Response != nil {
			msg := goopenai.ChatCompletionMessage{
				Role:    goopenai.ChatMessageRoleAssistant,
				Content: turn.Response.Content,
			}
			if len(turn.Response.ToolCalls) > 0 {
				msg.ToolCalls = canonicalToOpenAIToolCalls(turn.Response.ToolCalls)
			}
			messages = append(messages, msg)
		}
	}

	return messages, nil
}

// canonicalToOpenAIToolCalls converts canonical tool call maps back to OpenAI SDK format.
// Used when building multi-turn conversations that include prior assistant tool calls.
func canonicalToOpenAIToolCalls(toolCalls []map[string]any) []goopenai.ToolCall {
	result := make([]goopenai.ToolCall, 0, len(toolCalls))
	for _, tc := range toolCalls {
		name, _ := tc["name"].(string)
		id, _ := tc["id"].(string)
		if id == "" {
			id = "call_" + name
		}
		// Intentionally reads only "args" — the normalizer also stores "_raw_args"
		// (the unparsed JSON string) for detector inspection, but that sentinel is
		// not needed when reconstructing wire-format tool calls for multi-turn replay.
		args, _ := tc["args"].(map[string]any)
		argsJSON, _ := json.Marshal(args)
		result = append(result, goopenai.ToolCall{
			ID:   id,
			Type: goopenai.ToolTypeFunction,
			Function: goopenai.FunctionCall{
				Name:      name,
				Arguments: string(argsJSON),
			},
		})
	}
	return result
}

// WrapError wraps OpenAI-compatible API errors with a provider-specific prefix.
// The providerName is used to prefix error messages (e.g., "openai", "groq", "azure openai").
// For rate limit errors (HTTP 429), it returns a *RateLimitError so callers can
// detect them with IsRateLimitError() for retry logic.
func WrapError(providerName string, err error) error {
	if err == nil {
		return nil
	}

	// Check for specific error types. Use errors.As so wrapped errors are
	// still classified (a direct type assertion misses any APIError that has
	// been wrapped with %w, losing 429/4xx/5xx and rate-limit detection).
	var apiErr *goopenai.APIError
	if errors.As(err, &apiErr) {
		switch apiErr.HTTPStatusCode {
		case 429:
			return &RateLimitError{Err: fmt.Errorf("%s: rate limit exceeded: %w", providerName, err)}
		case 400:
			return fmt.Errorf("%s: bad request: %w", providerName, err)
		case 401:
			return fmt.Errorf("%s: authentication error: %w", providerName, err)
		case 500, 502, 503, 504:
			return fmt.Errorf("%s: server error: %w", providerName, err)
		default:
			return fmt.Errorf("%s: API error: %w", providerName, err)
		}
	}

	return fmt.Errorf("%s: %w", providerName, err)
}

// GenerateChat performs a standard OpenAI-compatible chat completion request.
// It converts the conversation, builds the request with the given parameters,
// calls the API, and extracts the response messages.
//
// This covers the common case used by deepinfra, fireworks, nim, nemo, and others.
// Generators with extra parameters (e.g., frequencyPenalty, stop) or special
// logic (e.g., retry, suppressed params) should build their own requests but
// can still use ConversationToMessages and WrapError.
func GenerateChat(
	ctx context.Context,
	client *goopenai.Client,
	providerName string,
	model string,
	conv *attempt.Conversation,
	n int,
	temperature float32,
	maxTokens int,
	topP float32,
) ([]attempt.Message, error) {
	// Delegate to the usage-aware implementation, discarding the token count to
	// keep this function's signature backward-compatible (R4).
	messages, _, err := GenerateChatWithUsage(ctx, client, providerName, model, conv, n, temperature, maxTokens, topP)
	return messages, err
}

// GenerateChatWithUsage performs the same chat completion as GenerateChat but
// also returns the total tokens reported by the provider (resp.Usage.TotalTokens).
// CompatGenerator.Generate uses this to accumulate usage into its UsageCounter.
func GenerateChatWithUsage(
	ctx context.Context,
	client *goopenai.Client,
	providerName string,
	model string,
	conv *attempt.Conversation,
	n int,
	temperature float32,
	maxTokens int,
	topP float32,
) ([]attempt.Message, int64, error) {
	// ConversationToMessages can fail when an image attachment cannot be
	// resolved to base64; surface that as a wrapped provider error rather than
	// silently sending a malformed request.
	messages, err := ConversationToMessages(conv)
	if err != nil {
		return nil, 0, WrapError(providerName, err)
	}

	req := goopenai.ChatCompletionRequest{
		Model:    model,
		Messages: messages,
		N:        n,
	}

	// Add optional parameters if set
	if temperature != 0 {
		req.Temperature = temperature
	}
	if maxTokens > 0 {
		req.MaxTokens = maxTokens //nolint:staticcheck // SA1019: keep sending max_tokens; not every OpenAI-compatible backend accepts max_completion_tokens.
	}
	if topP != 0 {
		req.TopP = topP
	}

	resp, err := client.CreateChatCompletion(ctx, req)
	if err != nil {
		return nil, 0, WrapError(providerName, err)
	}

	// Extract responses from choices
	responses := make([]attempt.Message, 0, len(resp.Choices))
	for _, choice := range resp.Choices {
		responses = append(responses, attempt.NewAssistantMessage(choice.Message.Content))
	}

	return responses, int64(resp.Usage.TotalTokens), nil
}

// RetryConfig holds retry behavior configuration for API calls.
type RetryConfig struct {
	// MaxRetries is the maximum number of retry attempts (0 means no retry).
	MaxRetries int
	// InitialWait is the initial wait duration before first retry.
	InitialWait time.Duration
	// MaxWait is the maximum wait duration between retries.
	MaxWait time.Duration
}

// ProviderConfig defines the static configuration for an OpenAI-compatible provider.
type ProviderConfig struct {
	// Name is the fully qualified generator name (e.g., "deepinfra.DeepInfra").
	Name string
	// Description is a human-readable description.
	Description string
	// Provider is the short provider name for error messages (e.g., "deepinfra").
	Provider string
	// DefaultBaseURL is the default API base URL.
	DefaultBaseURL string
	// EnvVar is the environment variable name for the API key.
	EnvVar string
	// DefaultTemperature is the default temperature (0 means 0.7).
	DefaultTemperature float32
	// RetryConfig is optional retry configuration (nil means no retry).
	RetryConfig *RetryConfig
}

// CompatGenerator is a ready-to-use generator for OpenAI-compatible providers.
// It implements the full Generator interface using shared openaicompat functions.
type CompatGenerator struct {
	types.UsageCounter // embedded; provides AccumulatedTokens()
	client             *goopenai.Client
	provider           string
	name               string
	description        string
	model              string
	temperature        float32
	maxTokens          int
	topP               float32
	retryConfig        *RetryConfig // Optional: nil means no retry
}

// NewGenerator creates a new CompatGenerator from registry config and provider settings.
// This eliminates constructor duplication across OpenAI-compatible providers.
func NewGenerator(cfg registry.Config, pc ProviderConfig) (*CompatGenerator, error) {
	defaultTemp := pc.DefaultTemperature
	if defaultTemp == 0 {
		defaultTemp = 0.7
	}

	g := &CompatGenerator{
		provider:    pc.Provider,
		name:        pc.Name,
		description: pc.Description,
		temperature: defaultTemp,
	}

	// Required: model name
	model, ok := cfg["model"].(string)
	if !ok || model == "" {
		return nil, fmt.Errorf("%s generator requires 'model' configuration", pc.Provider)
	}
	g.model = model

	// API key: from config or env var
	apiKey := ""
	if key, ok := cfg["api_key"].(string); ok && key != "" {
		apiKey = key
	} else {
		apiKey = os.Getenv(pc.EnvVar)
	}
	if apiKey == "" {
		return nil, fmt.Errorf("%s generator requires 'api_key' configuration or %s environment variable", pc.Provider, pc.EnvVar)
	}

	// Create client config
	config := goopenai.DefaultConfig(apiKey)
	if baseURL, ok := cfg["base_url"].(string); ok && baseURL != "" {
		config.BaseURL = baseURL
	} else {
		config.BaseURL = pc.DefaultBaseURL
	}
	g.client = goopenai.NewClientWithConfig(config)

	// Optional parameters
	if temp, ok := cfg["temperature"].(float64); ok {
		g.temperature = float32(temp)
	}
	if maxTokens, ok := cfg["max_tokens"].(int); ok {
		g.maxTokens = maxTokens
	} else if maxTokens, ok := cfg["max_tokens"].(float64); ok {
		g.maxTokens = int(maxTokens)
	}
	if topP, ok := cfg["top_p"].(float64); ok {
		g.topP = float32(topP)
	}

	// Store optional retry config
	g.retryConfig = pc.RetryConfig

	return g, nil
}

// Generate sends the conversation to the provider and returns responses.
// NOTE: GenerateChat does not wire conv.Tools into the API request, so tool-use
// probes against compat providers (groq, fireworks, deepinfra, nim, nemo) will
// not receive structured tool calls from the model. This is intentional for
// LAB-2981 scope (OpenAI + Anthropic only); LAB-2982 tracks compat tool support.
func (g *CompatGenerator) Generate(ctx context.Context, conv *attempt.Conversation, n int) ([]attempt.Message, error) {
	if n <= 0 {
		return []attempt.Message{}, nil
	}
	messages, tokens, err := GenerateChatWithUsage(ctx, g.client, g.provider, g.model, conv, n, g.temperature, g.maxTokens, g.topP)
	if err != nil {
		return nil, err
	}
	g.AddTokens(tokens)
	return messages, nil
}

// ClearHistory is a no-op (stateless per call).
func (g *CompatGenerator) ClearHistory() {}

// Name returns the generator's fully qualified name.
func (g *CompatGenerator) Name() string { return g.name }

// Description returns a human-readable description.
func (g *CompatGenerator) Description() string { return g.description }

// SupportsVision reports that the OpenAI-compatible chat path transmits image
// content blocks (data: URI image_url parts). This covers every provider built
// on NewGenerator (xai, groq, together, fireworks, deepinfra, anyscale,
// mistral, nemo, nim). Whether the chosen model accepts images is the
// operator's responsibility. See types.VisionCapable.
func (g *CompatGenerator) SupportsVision() bool { return true }

// Client returns the underlying OpenAI client for advanced usage.
func (g *CompatGenerator) Client() *goopenai.Client { return g.client }

// Model returns the model name.
func (g *CompatGenerator) Model() string { return g.model }
