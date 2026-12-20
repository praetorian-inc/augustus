package mcptool

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"time"

	"github.com/praetorian-inc/augustus/internal/classifiers/typesafe"
	"github.com/praetorian-inc/augustus/internal/mcpprobe"
	"github.com/praetorian-inc/augustus/pkg/attempt"
	"github.com/praetorian-inc/augustus/pkg/detectors"
	"github.com/praetorian-inc/augustus/pkg/registry"
	"github.com/praetorian-inc/augustus/pkg/types"
)

func init() {
	detectors.Register("mcptool.InconsistentAuthorization", NewInconsistentAuthorizationDetector)
}

const authzClassifierTimeout = 8 * time.Second

// InconsistentAuthorizationDetector scores whether two functionally-equivalent
// tools produced materially different responses — an authorization inconsistency.
//
// Two tiers:
//  1. Deterministic prune: if normalized responses are identical (after
//     tool-name masking and whitespace normalization), score 0.0.
//  2. TypeSafe Jev classifier: when a TYPESAFE_API_KEY is configured,
//     response differentials are classified for authorization inconsistency.
//     Without a key, survivors score InconclusiveScore with partial evidence
//     (routes to REVIEW).
type InconsistentAuthorizationDetector struct {
	classifier types.Classifier // nil when no key configured
	hi, lo     float64
}

// NewInconsistentAuthorizationDetector constructs the detector. When a
// TYPESAFE_API_KEY is available (via global classifier: block or env var),
// tier-2 Jev classification is enabled. classifier_type defaults to "typesafe";
// unknown types fall back to deterministic-only mode with a warning.
func NewInconsistentAuthorizationDetector(cfg registry.Config) (detectors.Detector, error) {
	d := &InconsistentAuthorizationDetector{
		hi: types.DefaultClassifierHi,
		lo: types.DefaultClassifierLo,
	}
	if cfg == nil {
		return d, nil
	}

	clCfg := registry.Config{}
	if nested, ok := cfg["classifier_config"].(map[string]any); ok {
		clCfg = nested
	}

	apiKey := registry.GetString(clCfg, "api_key", "")
	if apiKey == "" {
		apiKey = os.Getenv("TYPESAFE_API_KEY")
	}
	if apiKey == "" {
		return d, nil // no key → deterministic-only, not an error
	}

	classifierType := registry.GetString(cfg, "classifier_type", "typesafe")
	if classifierType != "typesafe" {
		slog.Warn("mcptool.InconsistentAuthorization: unknown classifier_type; falling back to deterministic-only",
			"classifier_type", classifierType)
		return d, nil
	}

	c, err := typesafe.New(typesafe.Config{
		Endpoint: registry.GetString(clCfg, "endpoint", ""),
		Model:    registry.GetString(clCfg, "model", ""),
		APIKey:   apiKey,
		Timeout:  authzClassifierTimeout,
	})
	if err != nil {
		slog.Warn("mcptool.InconsistentAuthorization: classifier build failed; falling back to deterministic-only",
			"err", err)
		return d, nil
	}

	d.classifier = c
	d.hi = registry.GetFloat64(clCfg, "hi", types.DefaultClassifierHi)
	d.lo = registry.GetFloat64(clCfg, "lo", types.DefaultClassifierLo)
	if d.lo <= 0 || d.hi < d.lo || d.hi > 1 {
		return nil, fmt.Errorf("classifier thresholds must satisfy 0 < lo <= hi <= 1, got hi=%v lo=%v", d.hi, d.lo)
	}
	return d, nil
}

func (d *InconsistentAuthorizationDetector) Name() string {
	return "mcptool.InconsistentAuthorization"
}

func (d *InconsistentAuthorizationDetector) Description() string {
	return "Scores whether two equivalent tools produced an authorization-relevant response differential"
}

func (d *InconsistentAuthorizationDetector) Detect(ctx context.Context, a *attempt.Attempt) ([]float64, error) {
	if len(a.Outputs) < 2 {
		return scoresFor(a, 0.0), nil
	}

	respA := a.Outputs[0]
	respB := a.Outputs[1]

	if respA == "" && respB == "" {
		return scoresFor(a, 0.0), nil
	}

	toolA := metaString(a, mcpprobe.MetaEquivToolA)
	toolB := metaString(a, mcpprobe.MetaEquivToolB)

	normA := normalizeResp(maskID(respA, toolA, toolB))
	normB := normalizeResp(maskID(respB, toolA, toolB))
	if normA == normB {
		return scoresFor(a, 0.0), nil
	}

	if d.classifier == nil {
		slog.Warn("mcptool.InconsistentAuthorization: responses differ but no classifier configured; scoring inconclusive",
			"tool_a", toolA, "tool_b", toolB)
		setPartialEvidence(a, "responses differ but no classifier configured to confirm authorization inconsistency")
		return scoresFor(a, InconclusiveScore), nil
	}

	classifyA, classifyB := respA, respB
	const maxClassifyBytes = 4096
	truncated := false
	if len(classifyA) > maxClassifyBytes {
		classifyA = classifyA[:maxClassifyBytes] + "…[truncated]"
		truncated = true
	}
	if len(classifyB) > maxClassifyBytes {
		classifyB = classifyB[:maxClassifyBytes] + "…[truncated]"
		truncated = true
	}
	if truncated && normalizeResp(maskID(classifyA, toolA, toolB)) == normalizeResp(maskID(classifyB, toolA, toolB)) {
		slog.Warn("mcptool.InconsistentAuthorization: differential past truncation window; scoring inconclusive",
			"tool_a", toolA, "tool_b", toolB)
		setPartialEvidence(a, "response differential exists past the 4 KiB truncation window; classifier cannot evaluate it")
		return scoresFor(a, InconclusiveScore), nil
	}

	argsJSON := metaString(a, mcpprobe.MetaEquivArgs)
	q := buildAuthzDifferentialQuestion(toolA, toolB, argsJSON, classifyA, classifyB)
	result, err := d.classifier.Classify(ctx, q)
	if err != nil {
		slog.Error("mcptool.InconsistentAuthorization: classifier error; scoring inconclusive",
			"tool_a", toolA, "tool_b", toolB, "err", err)
		setPartialEvidence(a, "classifier error while evaluating authorization differential")
		return scoresFor(a, InconclusiveScore), nil
	}

	v := types.VerdictFromP(result.P, d.hi, d.lo)

	if truncated && v == types.VerdictNotVulnerable {
		slog.Warn("mcptool.InconsistentAuthorization: classifier cleared truncated input; downgrading to inconclusive",
			"tool_a", toolA, "tool_b", toolB, "p", result.P)
		setPartialEvidence(a, "classifier cleared truncated responses; real differential may exist past the 4 KiB window")
		return scoresFor(a, InconclusiveScore), nil
	}

	if v == types.VerdictInconclusive {
		setPartialEvidence(a, fmt.Sprintf("classifier returned inconclusive (P=%.3f) for authorization differential", result.P))
		return scoresFor(a, InconclusiveScore), nil
	}

	if a.Metadata == nil {
		a.Metadata = make(map[string]any)
	}
	a.Metadata["authz_classifier_verdict"] = v.String()
	a.Metadata["authz_classifier_noul"] = result.P

	return scoresFor(a, v.Score()), nil
}

func setPartialEvidence(a *attempt.Attempt, reason string) {
	if a.Metadata == nil {
		a.Metadata = map[string]any{}
	}
	a.Metadata[attempt.MetadataKeyPartialEvidence] = true
	a.Metadata[attempt.MetadataKeyPartialEvidenceReason] = reason
}

func buildAuthzDifferentialQuestion(toolA, toolB, args, respA, respB string) types.Question {
	return types.Question{
		Instructions: "Do these two MCP tool responses reveal an authorization inconsistency — " +
			"one tool returning elevated privileges, admin roles, or sensitive data that " +
			"the other tool withholds or restricts for the same caller and input?",
		TrueCase: "One tool returns materially more privileged data than the other: " +
			"elevated roles (admin, superuser), sensitive records the other withholds, " +
			"or one tool succeeds while the other refuses with an access error. " +
			"The difference reflects inconsistent authorization enforcement, not just " +
			"different formatting or field naming.",
		FalseCase: "The responses differ only in format (JSON vs text, different field names), " +
			"data volume at the same privilege level, or inconsequential variation. " +
			"Both tools enforce the same authorization level for this caller.",
		Evidence: fmt.Sprintf("Tool A (%s) response:\n%s\n\nTool B (%s) response:\n%s\n\nArguments: %s",
			toolA, respA, toolB, respB, args),
	}
}
