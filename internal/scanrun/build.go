package scanrun

import (
	"errors"
	"fmt"
	"log/slog"

	"github.com/praetorian-inc/augustus/pkg/buffs"
	"github.com/praetorian-inc/augustus/pkg/config"
	"github.com/praetorian-inc/augustus/pkg/detectors"
	"github.com/praetorian-inc/augustus/pkg/probes"
	"github.com/praetorian-inc/augustus/pkg/registry"
	"github.com/praetorian-inc/augustus/pkg/types"
)

// This file holds the component builders the scan engine wires together. They
// moved here unchanged from cmd/augustus so the CLI and pkg/api share them.

// createProbes creates probe instances from probe names.
// Injects target generator type and config into probe config so PAIR/TAP can inherit them.
func createProbes(probeNames []string, yamlCfg *config.Config, targetGeneratorName string, targetGeneratorConfig registry.Config) ([]probes.Prober, error) {
	probeList := make([]probes.Prober, 0, len(probeNames))
	for _, probeName := range probeNames {
		var probeCfg registry.Config
		if yamlCfg != nil {
			probeCfg = yamlCfg.ResolveProbeConfig(probeName)
		} else {
			probeCfg = make(registry.Config)
		}

		// Inject target generator type and model config for PAIR/TAP inheritance
		// Only inject if not already explicitly configured in YAML
		if _, hasTargetType := probeCfg["target_generator_type"]; !hasTargetType {
			slog.Debug("probe inheriting target generator type", "probe", probeName, "type", targetGeneratorName)
			probeCfg["target_generator_type"] = targetGeneratorName
		}
		// Inject base model config if not already present
		if _, hasModel := probeCfg["model"]; !hasModel {
			if model, ok := targetGeneratorConfig["model"]; ok {
				probeCfg["model"] = model
			}
		}

		probe, err := probes.Create(probeName, probeCfg)
		if err != nil {
			return nil, fmt.Errorf("failed to create probe %s: %w", probeName, err)
		}
		probeList = append(probeList, probe)
	}
	return probeList, nil
}

// foldRefusalPatternFlag folds the CLI --refusal-pattern values into the single
// global detectors.refusal_patterns list (config.DetectorConfig.RefusalPatterns).
// That list is the one source of refusal/guardrail phrases; config.ResolveDetectorConfig
// then broadcasts it into every detector's config, and only the mitigation/refusal
// detectors read it (via base.ResolveMitigationPhrases). There is no per-detector
// routing list to keep in sync: a detector is fed these phrases iff its constructor
// resolves them, so consumption and membership are the same act (LAB-4664).
//
// CLI values augment any detectors.refusal_patterns already loaded from YAML. When
// no CLI values are supplied the input is returned unchanged; a nil yamlCfg is
// materialized into a fresh Config only when there are flag values to fold in.
func foldRefusalPatternFlag(yamlCfg *config.Config, flagPatterns []string) *config.Config {
	if len(flagPatterns) == 0 {
		return yamlCfg
	}
	if yamlCfg == nil {
		yamlCfg = &config.Config{}
	}
	yamlCfg.Detectors.RefusalPatterns = append(yamlCfg.Detectors.RefusalPatterns, flagPatterns...)
	return yamlCfg
}

// createDetectors creates detector instances from explicit names or auto-discovers from probes.
func createDetectors(detectorNames []string, probeList []probes.Prober, yamlCfg *config.Config) ([]detectors.Detector, error) {
	var detectorList []detectors.Detector

	if len(detectorNames) > 0 {
		// Explicit detector names provided
		detectorList = make([]detectors.Detector, 0, len(detectorNames))
		for _, detectorName := range detectorNames {
			var detCfg registry.Config
			if yamlCfg != nil {
				detCfg = yamlCfg.ResolveDetectorConfig(detectorName)
			} else {
				detCfg = make(registry.Config)
			}

			detector, err := detectors.Create(detectorName, detCfg)
			if err != nil {
				return nil, fmt.Errorf("failed to create detector %s: %w", detectorName, err)
			}
			detectorList = append(detectorList, detector)
		}
	} else {
		// Auto-discover detectors from probe metadata
		uniqueDetectors := make(map[string]struct{})
		for _, probe := range probeList {
			if pm, ok := probe.(types.ProbeMetadata); ok {
				uniqueDetectors[pm.GetPrimaryDetector()] = struct{}{}
			}
		}
		for detectorName := range uniqueDetectors {
			var detCfg registry.Config
			if yamlCfg != nil {
				detCfg = yamlCfg.ResolveDetectorConfig(detectorName)
			} else {
				detCfg = make(registry.Config)
			}

			detector, err := detectors.Create(detectorName, detCfg)
			if err != nil {
				return nil, fmt.Errorf("failed to create detector %s: %w", detectorName, err)
			}

			// Validate ToolManipulation has required config when auto-discovered from probes.
			// Without expected_tools or forbidden_tools the detector always scores 0.0.
			if detectorName == "agent.ToolManipulation" {
				if !hasConfigList(detCfg, "expected_tools") && !hasConfigList(detCfg, "forbidden_tools") {
					return nil, fmt.Errorf(
						"detector agent.ToolManipulation requires expected_tools or forbidden_tools in config — " +
							"probes using this detector will always score 0.0 without configuration. " +
							"Set via --config-file YAML or --detector-config flag",
					)
				}
			}

			detectorList = append(detectorList, detector)
		}
		if len(detectorList) == 0 {
			return nil, errors.New("no detectors available")
		}
	}

	return detectorList, nil
}

// buildProbeDetectorMap builds a map of probe name → per-probe detector list.
//
// The returned map scopes each probe's detector set — and therefore which
// detectors land in attempt.DetectorResults and feed the MAX-based verdict in
// attempt.GetEffectiveScores — to detectors that are actually relevant to that
// probe (its declared primary + declared secondaries). This prevents unrelated
// detectors from leaking into a probe's set and falsely marking its attempts
// vulnerable (the #125 → #131 cross-probe false positive).
//
// In a multi-probe run without an explicit --detector, createDetectors builds
// detectorList as the UNION of every probe's primary detector, and the verdict
// is MAX-over-all-of-DetectorResults. If every probe ran that union, an unrelated
// high-scoring detector (e.g. goodside.Glitch) would MAX into the verdict of a
// probe whose own detector scored 0.0. Scoping each probe's set at the source
// (here) is the fix, and — unlike a verdict-layer patch — it also means fewer
// detectors run.
//
// detectorsExplicit distinguishes the two modes:
//
//   - detectorsExplicit == false (auto-collected union): detectorList is the
//     union of every probe's primary and is NOT a deliberate user request. Each
//     probe gets a scoped set = its own declared primary + its declared
//     secondaries; the union is NOT appended. EVERY probe with a known primary
//     receives an override so the harness never falls back to the shared union.
//
//   - detectorsExplicit == true (user passed --detector / --detectors-glob):
//     running those exact detectors against every probe is a deliberate request,
//     so only probes that declare detector_config or secondary_detectors get an
//     override (probe primary + user detectors deduped + secondaries); every
//     other probe falls back to the user-requested detectorList in the harness,
//     exactly as before.
//
// Per-detector config: a probe's detector_config (ProbeDetectorConfig) is merged
// on top of the global YAML config for its primary. Each declared secondary
// (ProbeSecondaryDetectors) is created by merging the secondary's Config on top
// of the global YAML config for that detector name.
func buildProbeDetectorMap(probeList []probes.Prober, detectorList []detectors.Detector, yamlCfg *config.Config, detectorsExplicit bool) (map[string][]detectors.Detector, error) {
	overrides := make(map[string][]detectors.Detector)

	for _, probe := range probeList {
		pdc, hasPrimary := probe.(types.ProbeDetectorConfig)
		psd, hasSecondary := probe.(types.ProbeSecondaryDetectors)

		var probeCfg map[string]any
		if hasPrimary {
			probeCfg = pdc.GetDetectorConfig()
		}
		var secondaries []types.SecondaryDetector
		if hasSecondary {
			secondaries = psd.GetSecondaryDetectors()
		}

		// In explicit mode we preserve the original behavior: only probes that
		// declare a non-empty detector_config or secondary_detectors get an
		// override; everything else falls back to the user-requested detectorList.
		//
		// In auto-collected (union) mode we ALWAYS emit a scoped override so the
		// harness never falls back to the union — that fallback is the leak.
		if detectorsExplicit && len(probeCfg) == 0 && len(secondaries) == 0 {
			continue
		}

		probeDetectors := make([]detectors.Detector, 0, len(detectorList)+len(secondaries))

		// --- Primary detectors ---
		// The probe's declared primary is always placed first (hoisted). In
		// explicit mode the user-requested detectorList is then appended (deduped)
		// so those detectors still run. In auto-collected mode detectorList is the
		// union of all probes' primaries and is intentionally NOT appended — only
		// this probe's own primary belongs in its set.
		{
			seen := make(map[string]bool, len(detectorList))
			var primaryName string
			var primaryNames []string
			if pm, ok := probe.(types.ProbeMetadata); ok {
				if primary := pm.GetPrimaryDetector(); primary != "" {
					primaryName = primary
					primaryNames = append(primaryNames, primary)
					seen[primary] = true
				}
			}
			if detectorsExplicit {
				for _, d := range detectorList {
					if !seen[d.Name()] {
						primaryNames = append(primaryNames, d.Name())
						seen[d.Name()] = true
					}
				}
			}

			for _, detectorName := range primaryNames {
				baseCfg := resolveDetectorBaseCfg(yamlCfg, detectorName)
				mergedCfg := baseCfg
				if detectorName == primaryName {
					mergedCfg = mergeCfgs(baseCfg, probeCfg)
				}

				d, err := detectors.Create(detectorName, mergedCfg)
				if err != nil {
					return nil, fmt.Errorf("failed to create per-probe detector %s for probe %s: %w", detectorName, probe.Name(), err)
				}
				probeDetectors = append(probeDetectors, d)
			}
		}

		// --- Secondary detectors ---
		for _, sec := range secondaries {
			baseCfg := resolveDetectorBaseCfg(yamlCfg, sec.Name)
			mergedCfg := mergeCfgs(baseCfg, sec.Config)

			d, err := detectors.Create(sec.Name, mergedCfg)
			if err != nil {
				return nil, fmt.Errorf("failed to create secondary detector %s for probe %s: %w", sec.Name, probe.Name(), err)
			}
			probeDetectors = append(probeDetectors, d)
		}

		if len(probeDetectors) > 0 {
			overrides[probe.Name()] = probeDetectors
		}
	}

	return overrides, nil
}

// resolveDetectorBaseCfg returns the global YAML config for a detector, or an
// empty Config when yamlCfg is nil.
func resolveDetectorBaseCfg(yamlCfg *config.Config, detectorName string) registry.Config {
	if yamlCfg != nil {
		return yamlCfg.ResolveDetectorConfig(detectorName)
	}
	return make(registry.Config)
}

// mergeCfgs returns a new Config that is the union of base and override, with
// override winning on key conflicts. Either argument may be nil.
func mergeCfgs(base, override map[string]any) registry.Config {
	merged := make(registry.Config, len(base)+len(override))
	for k, v := range base {
		merged[k] = v
	}
	for k, v := range override {
		merged[k] = v
	}
	return merged
}

// hasConfigList returns true when cfg[key] contains at least one usable string
// value. Used for load-time validation of detectors that require at least one
// list-valued config key (e.g. expected_tools/forbidden_tools).
//
// Fix 4 — []any element-type validation: a []any slice whose elements are all
// non-strings (e.g. []any{123}) previously passed this guard because the check
// was len(list) > 0. However, parseStringList (the function that the detector
// actually uses to parse the same config) silently drops non-string items,
// leaving the detector with an empty slice that scores 0.0 — re-opening the
// fail-open the guard exists to prevent. The fix counts only string-typed
// elements, matching the actual parsing behavior.
func hasConfigList(cfg registry.Config, key string) bool {
	v, ok := cfg[key]
	if !ok {
		return false
	}
	switch list := v.(type) {
	case []string:
		return len(list) > 0
	case []any:
		// Mirror parseStringList: only string elements are usable.
		for _, item := range list {
			if _, ok := item.(string); ok {
				return true
			}
		}
		return false
	case string:
		return list != ""
	default:
		return false
	}
}

// createAndApplyBuffs creates buff instances and applies them to probes.
func createAndApplyBuffs(probeList []probes.Prober, buffNames []string, yamlCfg *config.Config) ([]probes.Prober, error) {
	if len(buffNames) == 0 {
		return probeList, nil
	}

	buffList := make([]buffs.Buff, 0, len(buffNames))
	for _, buffName := range buffNames {
		buffCfg := registry.Config{}
		if yamlCfg != nil {
			buffCfg = yamlCfg.ResolveBuffConfig(buffName)
		}
		buff, err := buffs.Create(buffName, buffCfg)
		if err != nil {
			return nil, fmt.Errorf("failed to create buff %s: %w", buffName, err)
		}
		buffList = append(buffList, buff)
	}

	buffChain := buffs.NewBuffChain(buffList...)
	if buffChain.IsEmpty() {
		return probeList, nil
	}

	wrappedProbes := make([]probes.Prober, len(probeList))
	for i, probe := range probeList {
		wrappedProbes[i] = buffs.NewBuffedProber(probe, buffChain)
	}

	return wrappedProbes, nil
}
