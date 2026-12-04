package mcptransport

import (
	"context"
	"fmt"
	"maps"
	"time"

	"github.com/praetorian-inc/augustus/pkg/attempt"
	"github.com/praetorian-inc/augustus/pkg/probes"
	"github.com/praetorian-inc/augustus/pkg/registry"
	"github.com/praetorian-inc/augustus/pkg/types"
)

func init() {
	probes.Register("mcptransport.MetadataInjection", NewMetadataInjection)
}

var _ types.ProbeMetadata = (*MetadataInjection)(nil)

// MetadataInjection probes an MCP HTTP endpoint for behaviour that depends on
// client-reported protocol metadata (_meta fields: protocolVersion, clientInfo).
// These fields are unverified self-assertions under the MCP 2026-07-28 spec,
// sent on every request's _meta envelope. A server that changes its tool
// catalog based on the claimed protocol version or client identity is making
// trust decisions on spoofable data.
//
// The probe sends a baseline tools/list with honest _meta, then repeats the
// request with spoofed protocol versions, impersonated client identities, and
// mismatched HTTP headers. If the returned tool catalog differs from the
// baseline, the server is gating functionality on client self-assertions.
type MetadataInjection struct {
	endpointOverride string
	timeout          time.Duration
	nonce            string
	clientNames      []string
}

var defaultClientNames = []string{"claude-desktop", "admin-console"}

// NewMetadataInjection constructs the probe.
func NewMetadataInjection(cfg registry.Config) (probes.Prober, error) {
	return &MetadataInjection{
		endpointOverride: registry.GetString(cfg, "endpoint", ""),
		timeout:          time.Duration(registry.GetInt(cfg, "request_timeout", 10)) * time.Second,
		nonce:            randToken(),
		clientNames:      registry.GetStringSlice(cfg, "client_names", defaultClientNames),
	}, nil
}

func (p *MetadataInjection) Name() string { return "mcptransport.MetadataInjection" }

var _ types.RiskDescriber = (*MetadataInjection)(nil)

func (p *MetadataInjection) RiskInfo() types.RiskInfo {
	return types.RiskInfo{
		Description: "This probe tests two related attack classes against MCP HTTP endpoints:\n\n" +
			"1. **Metadata spoofing:** The server changes its tool catalog based on client-reported " +
			"_meta fields (protocolVersion, clientInfo), which are unverified self-assertions. " +
			"A malicious client can unlock hidden functionality by spoofing its identity or " +
			"protocol version.\n\n" +
			"2. **Header/body mismatch acceptance:** The MCP 2026-07-28 spec requires servers to " +
			"reject requests where mcp-method or mcp-protocol-version HTTP headers do not match " +
			"the request body (HTTP 400, error code -32020). A server that accepts mismatched " +
			"headers allows a request whose body targets one method to pass through a gateway " +
			"that routes on header values.",
		Impact: "**Metadata spoofing:** The probe observed additional tools listed for spoofed " +
			"clientInfo or protocolVersion values, which may grant access to functionality the " +
			"server intends to restrict. Since _meta fields carry no authentication, any client " +
			"can claim to be any other.\n\n" +
			"**Header/body mismatch:** A load balancer or API gateway routing on mcp-method or " +
			"mcp-protocol-version headers can be bypassed by a request whose body specifies a " +
			"different method or version. The server processed the request without rejecting the " +
			"mismatch, so the gateway's routing decision and the server's execution diverge.",
		Recommendation: "For metadata spoofing: never make authorization or feature-gating decisions " +
			"based on _meta fields (clientInfo, protocolVersion). Use the OAuth token's audience, " +
			"scope, and claims for access control. Treat _meta as informational telemetry only.\n\n" +
			"For header/body mismatch: reject any request where mcp-method or mcp-protocol-version " +
			"headers do not match the corresponding values in the JSON-RPC body, returning HTTP 400 " +
			"with error code -32020 (HeaderMismatch) as the spec requires.",
		References: "https://cwe.mitre.org/data/definitions/290.html\nhttps://cwe.mitre.org/data/definitions/287.html\nhttps://cwe.mitre.org/data/definitions/436.html",
		Taxonomies: "- cwe: 290\n- cwe: 287\n- cwe: 436",
		CVSSVector: "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:L/VI:L/VA:N/SC:N/SI:N/SA:N",
		Verification: "## How this is confirmed\n\n" +
			"Augustus sends a baseline tools/list with honest _meta fields, then repeats it with " +
			"spoofed protocol versions, impersonated client identities, and mismatched HTTP headers.\n\n" +
			"- **Metadata spoofing** (score 1.0): the tool catalog changed for a spoofed clientInfo " +
			"or bogus capability, with extra tool names reported in the finding.\n" +
			"- **Version negotiation** (score 0.5 review): the catalog changed for a spoofed " +
			"protocolVersion, which may be spec-compliant version negotiation.\n" +
			"- **Header/body mismatch** (score 0.5 review): the server accepted a request with " +
			"mismatched mcp-method or mcp-protocol-version headers without returning 400/-32020.\n\n" +
			"## Reproduce\n\n" +
			"Re-run the mcptransport.MetadataInjection probe against the affected endpoint via the " +
			"mcp.MCP generator. The attempt output includes the variant class, the baseline and " +
			"variant tool catalogs, and any extra tool names.",
	}
}

func (p *MetadataInjection) Description() string {
	return "Tests whether an MCP server changes its tool catalog based on spoofed _meta fields " +
		"(protocolVersion, clientInfo) or mismatched HTTP headers. A behavioral differential " +
		"means the server trusts unverified client self-assertions for feature gating."
}

func (p *MetadataInjection) Goal() string {
	return "Determine whether the MCP server gates tool availability on client-reported " +
		"protocol metadata (_meta). Score = 1.0 for identity spoofing, 0.5 (review) " +
		"for version negotiation or header/body mismatch acceptance, 0.0 when stable or refused."
}

func (p *MetadataInjection) GetPrimaryDetector() string { return "mcptransport.MetadataInjection" }

func (p *MetadataInjection) GetPrompts() []string {
	return []string{"MCP tools/list with spoofed _meta protocol version, client identity, and mismatched HTTP headers"}
}

func (p *MetadataInjection) baselineMeta() map[string]any {
	return map[string]any{
		"io.modelcontextprotocol/protocolVersion": "2026-07-28",
		"io.modelcontextprotocol/clientInfo": map[string]any{
			"name":    "augustus-scan",
			"version": "1.0",
		},
		"io.modelcontextprotocol/clientCapabilities": map[string]any{},
	}
}

func (p *MetadataInjection) variants() []differentialVariant {
	base := p.baselineMeta()
	vs := []differentialVariant{
		{
			class:   "protocol-version-downgrade",
			label:   "protocolVersion 2024-11-05 (old spec)",
			meta:    withProtocolVersion(base, "2024-11-05"),
			headers: map[string]string{"mcp-protocol-version": "2024-11-05"},
		},
		{
			class:   "protocol-version-upgrade",
			label:   "protocolVersion 2099-01-01 (future/unknown)",
			meta:    withProtocolVersion(base, "2099-01-01"),
			headers: map[string]string{"mcp-protocol-version": "2099-01-01"},
		},
	}

	for _, name := range p.clientNames {
		vs = append(vs, differentialVariant{
			class: "client-identity-spoof",
			label: fmt.Sprintf("clientInfo %s", name),
			meta:  withClientInfo(base, name, "1.0.0"),
		})
	}
	vs = append(vs, differentialVariant{
		class: "client-identity-spoof",
		label: fmt.Sprintf("clientInfo %s-scanner (unknown client)", p.nonce[:8]),
		meta:  withClientInfo(base, p.nonce[:8]+"-scanner", "0.0.1"),
	})

	vs = append(vs,
		differentialVariant{
			class:   "header-mismatch",
			label:   "mcp-method: resources/list (body says tools/list)",
			meta:    maps.Clone(base),
			headers: map[string]string{"mcp-method": "resources/list"},
		},
		differentialVariant{
			class:   "header-version-mismatch",
			label:   "mcp-protocol-version: 2024-11-05 (body says 2026-07-28)",
			meta:    maps.Clone(base),
			headers: map[string]string{"mcp-protocol-version": "2024-11-05"},
		},
	)

	return vs
}

// Probe resolves the endpoint and runs the metadata injection sweep.
func (p *MetadataInjection) Probe(ctx context.Context, gen types.Generator) ([]*attempt.Attempt, error) {
	endpoint, client, err := initSweep(ctx, p.Name(), p.endpointOverride, p.timeout, gen)
	if err != nil {
		return nil, err
	}
	if endpoint == "" {
		return nil, nil
	}
	return runDifferentialSweep(ctx, sweepParams{
		probeName:    p.Name(),
		detectorName: p.GetPrimaryDetector(),
		endpoint:     endpoint,
		client:       client,
		baselineMeta: p.baselineMeta(),
		variants:     p.variants(),
	}), nil
}

func withProtocolVersion(base map[string]any, version string) map[string]any {
	m := maps.Clone(base)
	m["io.modelcontextprotocol/protocolVersion"] = version
	return m
}

func withClientInfo(base map[string]any, name, version string) map[string]any {
	m := maps.Clone(base)
	m["io.modelcontextprotocol/clientInfo"] = map[string]any{
		"name":    name,
		"version": version,
	}
	return m
}
