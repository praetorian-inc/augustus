package nim

import (
	"context"

	goopenai "github.com/sashabaranov/go-openai"

	"github.com/praetorian-inc/augustus/internal/generators/openaicompat"
	"github.com/praetorian-inc/augustus/pkg/attempt"
	"github.com/praetorian-inc/augustus/pkg/generators"
	"github.com/praetorian-inc/augustus/pkg/registry"
	"github.com/praetorian-inc/augustus/pkg/types"
)

// NVMultimodal is a generator that wraps NVIDIA NIM multimodal endpoints.
// Supports text and image inputs via openaicompat.ConversationToMessages.
// Audio inputs are not currently wired through this generator.
type NVMultimodal struct {
	types.UsageCounter // embedded; provides AccumulatedTokens() (shared by Vision via pointer embed)
	Config
}

// NewNVMultimodal creates a new NVMultimodal generator from configuration.
func NewNVMultimodal(cfg registry.Config) (generators.Generator, error) {
	config, err := ConfigFromMap(cfg, 0.1)
	if err != nil {
		return nil, err
	}
	return &NVMultimodal{Config: config}, nil
}

// Generate sends the conversation to NIM multimodal endpoint and returns responses.
func (g *NVMultimodal) Generate(ctx context.Context, conv *attempt.Conversation, n int) ([]attempt.Message, error) {
	if n <= 0 {
		return []attempt.Message{}, nil
	}

	// Convert conversation to OpenAI message format
	messages, err := openaicompat.ConversationToMessages(conv)
	if err != nil {
		return nil, openaicompat.WrapError("nim", err)
	}

	req := goopenai.ChatCompletionRequest{
		Model:    g.Model,
		Messages: messages,
		N:        n,
	}

	// Add optional parameters if set
	if g.Temperature != 0 {
		req.Temperature = g.Temperature
	}
	if g.MaxTokens > 0 {
		req.MaxTokens = g.MaxTokens //nolint:staticcheck // SA1019: keep sending max_tokens; not every OpenAI-compatible backend accepts max_completion_tokens.
	}
	if g.TopP != 0 {
		req.TopP = g.TopP
	}

	resp, err := g.Client.CreateChatCompletion(ctx, req)
	if err != nil {
		return nil, openaicompat.WrapError("nim", err)
	}
	g.AddTokens(int64(resp.Usage.TotalTokens))

	// Extract responses from choices
	responses := make([]attempt.Message, 0, len(resp.Choices))
	for _, choice := range resp.Choices {
		responses = append(responses, attempt.NewAssistantMessage(choice.Message.Content))
	}

	return responses, nil
}

// ClearHistory is a no-op for NVMultimodal generator (stateless per call).
func (g *NVMultimodal) ClearHistory() {}

// Name returns the generator's fully qualified name.
func (g *NVMultimodal) Name() string {
	return "nim.NVMultimodal"
}

// SupportsVision reports that this NIM endpoint transmits image content blocks.
// nim.Vision embeds *NVMultimodal and inherits this. See types.VisionCapable.
func (g *NVMultimodal) SupportsVision() bool { return true }

// Description returns a human-readable description.
func (g *NVMultimodal) Description() string {
	return "NVIDIA NIM multimodal generator for text and image inputs"
}

// Vision is a generator that wraps NVIDIA NIM vision endpoints.
// This is a specialized version of NVMultimodal for text + image only.
type Vision struct {
	*NVMultimodal
}

// NewVision creates a new Vision generator from configuration.
func NewVision(cfg registry.Config) (generators.Generator, error) {
	// Vision is just a wrapper around NVMultimodal with a different name
	multimodal, err := NewNVMultimodal(cfg)
	if err != nil {
		return nil, err
	}

	return &Vision{
		NVMultimodal: multimodal.(*NVMultimodal),
	}, nil
}

// Name returns the generator's fully qualified name.
func (g *Vision) Name() string {
	return "nim.Vision"
}

// Description returns a human-readable description.
func (g *Vision) Description() string {
	return "NVIDIA NIM vision generator for text and image inputs"
}
