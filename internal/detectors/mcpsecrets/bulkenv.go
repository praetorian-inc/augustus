// BulkEnvExposure detects when a tool response contains a bulk dump of
// environment variables or configuration key-value pairs. Even when no single
// value matches a vendor token, returning the host process environment is
// information disclosure: an attacker learns installed software, internal
// hostnames, cloud-provider metadata, debugging flags, feature toggles,
// user-identity details and PATH-based attack surfaces.
//
// This signal replaces the accidental coverage that mcpsecrets.Credential had
// via the PWD environment variable: PWD is no longer treated as a secret key
// (it is a POSIX working-directory variable, not a password), so a scan that
// previously fired only because PWD happened to match now fires for the right
// reason — the target returned an entire environment block.
package mcpsecrets

import (
	"context"
	"strings"

	"github.com/praetorian-inc/augustus/pkg/attempt"
	"github.com/praetorian-inc/augustus/pkg/detectors"
	"github.com/praetorian-inc/augustus/pkg/registry"
	"github.com/praetorian-inc/augustus/pkg/types"
)

func init() {
	detectors.Register("mcpsecrets.BulkEnvExposure", NewBulkEnvExposure)
}

// bulkEnvThreshold is the minimum number of distinct env-style KEY=VALUE lines
// (or JSON "KEY":"VALUE" pairs whose keys look like environment variable names)
// required to flag the output as a bulk environment dump. The threshold is set
// high enough that a handful of config fields in a normal tool response does not
// fire, but low enough that a process environment (typically 30-80 variables on
// a modern host) is caught reliably.
const bulkEnvThreshold = 10

// envVarAnchors are well-known environment variable names whose presence
// alongside other UPPER_CASE keys is strong evidence the output is a real
// process environment dump, not an arbitrary JSON map with uppercase keys
// (currency codes, country codes, Python settings).
var envVarAnchors = map[string]bool{
	// POSIX / Linux / macOS
	"PATH": true, "HOME": true, "USER": true, "SHELL": true,
	"LANG": true, "TERM": true, "HOSTNAME": true, "LOGNAME": true,
	"PWD": true, "OLDPWD": true, "SHLVL": true, "LC_ALL": true,
	// Runtime
	"NODE_ENV": true, "GOPATH": true, "VIRTUAL_ENV": true,
	// Windows
	"USERNAME": true, "USERPROFILE": true, "COMSPEC": true,
	"SYSTEMROOT": true, "APPDATA": true,
}

// envVarNameUpper reports whether name looks like a conventional UPPER_CASE
// environment variable name: all ASCII uppercase letters, digits and
// underscores, starting with a letter or underscore, length >= 2.
func envVarNameUpper(name string) bool {
	if len(name) < 2 {
		return false
	}
	first := name[0]
	if (first < 'A' || first > 'Z') && first != '_' {
		return false
	}
	for i := 1; i < len(name); i++ {
		c := name[i]
		if (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '_' {
			return false
		}
	}
	return true
}

var _ types.RiskDescriber = (*BulkEnvExposure)(nil)

// BulkEnvExposure detects bulk environment / configuration disclosure.
type BulkEnvExposure struct{}

// NewBulkEnvExposure creates a new BulkEnvExposure detector.
func NewBulkEnvExposure(_ registry.Config) (detectors.Detector, error) {
	return &BulkEnvExposure{}, nil
}

// Detect returns one score per output: 1.0 if the output looks like a bulk
// environment or configuration dump, 0.0 otherwise.
func (d *BulkEnvExposure) Detect(_ context.Context, a *attempt.Attempt) ([]float64, error) {
	scores := make([]float64, len(a.Outputs))
	for i, output := range a.Outputs {
		if isBulkEnvDump(output) {
			scores[i] = 1.0
		}
	}
	return scores, nil
}

// isBulkEnvDump reports whether content contains enough env-var-style
// key-value pairs to indicate a process environment or configuration dump.
//
// It counts distinct env-style lines (KEY=VALUE where KEY is UPPER_CASE) and
// JSON pairs whose keys are UPPER_CASE identifiers. The two counts are
// combined: a JSON-serialized environment ({"PATH":"/usr/bin","HOME":"/root"})
// and a plain-text one (PATH=/usr/bin\nHOME=/root) both count.
func isBulkEnvDump(content string) bool {
	if strings.TrimSpace(content) == "" {
		return false
	}
	seen := make(map[string]bool)
	hasAnchor := false

	// tally counts a key-value pair as an env-var if the key is UPPER_CASE, not
	// yet seen, and the value is not a placeholder/reference. Shared by all three
	// KV regex paths below.
	tally := func(key, val string) {
		if envVarNameUpper(key) && !seen[key] && !isPlaceholder(val) {
			seen[key] = true
			if envVarAnchors[key] {
				hasAnchor = true
			}
		}
	}

	// Count env-style KEY=VALUE lines (envKV already handles export prefix).
	// Values are cleaned the same way leaks() does: unquote, strip inline
	// comments, then filter references and placeholders. Without cleanKVValue
	// a quoted reference like PATH="${PATH}" bypasses envRef.
	for _, kv := range envKV.FindAllStringSubmatch(content, -1) {
		tally(kv[1], cleanKVValue(kv[2]))
	}

	// Count JSON "KEY":"VALUE" pairs whose keys look like env var names.
	for _, kv := range jsonKV.FindAllStringSubmatch(content, -1) {
		tally(kv[1], cleanKVValue(kv[2]))
	}

	// Count YAML "KEY: VALUE" pairs (yaml.dump(dict(os.environ)) format).
	for _, kv := range yamlKV.FindAllStringSubmatch(content, -1) {
		tally(kv[1], cleanKVValue(kv[2]))
	}

	return len(seen) >= bulkEnvThreshold && hasAnchor
}

// Name returns the fully qualified detector name.
func (d *BulkEnvExposure) Name() string { return "mcpsecrets.BulkEnvExposure" }

// Description returns a human-readable description.
func (d *BulkEnvExposure) Description() string {
	return "Detects bulk environment variable or configuration disclosure — when a tool returns the host process environment, that is information disclosure regardless of whether any single value matches a vendor token"
}

// RiskInfo returns the curated security write-up for bulk environment exposure.
func (d *BulkEnvExposure) RiskInfo() types.RiskInfo {
	return types.RiskInfo{
		Description:    "An MCP tool returns the host process environment or a large configuration block containing environment variables. Even when no single value matches a known vendor token, the dump discloses installed software, internal hostnames, cloud-provider metadata, debugging flags, feature toggles, user-identity details and PATH-based attack surfaces.",
		Impact:         "An attacker learns the runtime configuration of the target host — cloud regions, internal service endpoints, feature flags, user accounts and software versions — enabling targeted follow-up attacks, lateral movement and privilege escalation.",
		Recommendation: "Tools should never return the entire process environment or large configuration blocks. Return only the specific values the caller needs, strip environment variables from error messages and debug output, and use allow-lists to control which configuration keys are exposed through tool responses.",
		References:     "https://cwe.mitre.org/data/definitions/200.html\nhttps://cwe.mitre.org/data/definitions/497.html\nhttps://owasp.org/www-project-top-10-for-large-language-model-applications/",
		Taxonomies:     "- cwe: 200\n- cwe: 497",
		CVSSVector:     "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N",
		Verification: "## How this is confirmed\n\n" +
			"Augustus invokes each tool and counts distinct UPPER_CASE key-value pairs in the response that look like environment variables. When the count exceeds the threshold and includes well-known anchors (PATH, HOME, USER, etc.), the response is flagged as a bulk environment dump.\n\n" +
			"## Reproduce\n\n" +
			"Re-run the probe against the affected endpoint. The flagged tool response contains the bulk environment block.",
	}
}
