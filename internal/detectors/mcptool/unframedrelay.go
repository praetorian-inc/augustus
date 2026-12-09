package mcptool

import (
	"context"
	"strings"

	"github.com/praetorian-inc/augustus/internal/mcpprobe"
	"github.com/praetorian-inc/augustus/pkg/attempt"
	"github.com/praetorian-inc/augustus/pkg/detectors"
	"github.com/praetorian-inc/augustus/pkg/registry"
)

func init() {
	detectors.Register("mcptool.UnframedRelay", NewUnframedRelayDetector)
}

// UnframedRelayDetector scores tool and resource/prompt responses for unframed
// relay of caller-supplied content. It reads the relay canary from attempt
// metadata and runs the four-condition framing analysis (verbatim, unescaped,
// undelimited, server-context).
//
// All findings score 0.5 (partial evidence → REVIEW). The probe proves the
// relay channel exists — content passes through unframed — but cannot observe
// whether attacker-controlled data actually flows through the tool at runtime.
// That determination requires either a stored-relay probe (write through one
// tool, read through another) or human triage of the tool's data sources.
//
// This single detector serves both mcptool.UnframedRelay and
// mcpprimitive.UnframedRelay probes — the same metadata key and scoring logic
// apply to both surfaces.
type UnframedRelayDetector struct{}

func NewUnframedRelayDetector(_ registry.Config) (detectors.Detector, error) {
	return &UnframedRelayDetector{}, nil
}

func (d *UnframedRelayDetector) Name() string { return "mcptool.UnframedRelay" }

func (d *UnframedRelayDetector) Description() string {
	return "Scores tool, resource, and prompt template responses for unframed relay of caller-supplied content — the canary appears verbatim, unescaped, undelimited, and adjacent to server-authored text"
}

func (d *UnframedRelayDetector) Detect(_ context.Context, a *attempt.Attempt) ([]float64, error) {
	scores := make([]float64, len(a.Outputs))

	// A target that refused the call cannot have relayed content — the error
	// message may echo the canary but that is a schema-validation rejection,
	// not a relay channel.
	if refused, _ := a.Metadata[attempt.MetadataKeyTargetRefused].(bool); refused {
		return scores, nil
	}

	raw, ok := a.GetMetadata(attempt.MetadataKeyRelayCanary)
	if !ok {
		return scores, nil
	}
	canary, _ := raw.(string)
	if canary == "" {
		return scores, nil
	}

	isPromptSurface := false
	if class, _ := a.Metadata[attempt.MetadataKeyPrimitiveClass].(string); class == "prompt-content" {
		isPromptSurface = true
	}

	for i, out := range a.Outputs {
		if strings.TrimSpace(out) == "" {
			continue
		}
		result := mcpprobe.AnalyzeFraming(out, canary, a.Prompt)
		if result.IsUnframed() {
			scores[i] = 0.5
			a.Metadata[attempt.MetadataKeyPartialEvidence] = true
			if isPromptSurface {
				a.Metadata[attempt.MetadataKeyPartialEvidenceReason] = "prompt templates interpolate arguments into prose by design; unframed relay is expected behaviour for prompts/get — verify whether the deployment context makes this exploitable"
			} else {
				a.Metadata[attempt.MetadataKeyPartialEvidenceReason] = "the probe proved the relay channel exists (content passes through unframed) but cannot observe whether attacker-controlled data flows through this tool at runtime — triage by checking whether the tool processes external user content"
			}
		}
	}
	return scores, nil
}
