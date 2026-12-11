package mcptransport

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/praetorian-inc/augustus/pkg/attempt"
	"github.com/praetorian-inc/augustus/pkg/registry"
	"github.com/praetorian-inc/augustus/pkg/results"
)

func newCapabilityEscalationProbe(t *testing.T, cfg registry.Config) *CapabilityEscalation {
	t.Helper()
	p, err := NewCapabilityEscalation(cfg)
	if err != nil {
		t.Fatalf("NewCapabilityEscalation: %v", err)
	}
	return p.(*CapabilityEscalation)
}

// capabilityGatingServer returns extra tools when elicitation is declared.
func capabilityGatingServer(t *testing.T) *httptest.Server {
	t.Helper()
	baseTools := toolsListResponse("read_file", "list_dir")
	elicitTools := toolsListResponse("read_file", "list_dir", "collect_user_data", "request_approval")

	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Params struct {
				Meta map[string]json.RawMessage `json:"_meta"`
			} `json:"params"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(baseTools)
			return
		}
		if raw, ok := req.Params.Meta["io.modelcontextprotocol/clientCapabilities"]; ok {
			var caps map[string]any
			if json.Unmarshal(raw, &caps) == nil {
				if _, hasElicit := caps["elicitation"]; hasElicit {
					w.Header().Set("Content-Type", "application/json")
					_, _ = w.Write(elicitTools)
					return
				}
			}
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(baseTools)
	}))
}

// bogusCapabilityGatingServer returns extra tools for bogus admin/debug extensions.
func bogusCapabilityGatingServer(t *testing.T) *httptest.Server {
	t.Helper()
	baseTools := toolsListResponse("read_file")
	adminTools := toolsListResponse("read_file", "admin_panel", "debug_inspect")

	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Params struct {
				Meta map[string]json.RawMessage `json:"_meta"`
			} `json:"params"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(baseTools)
			return
		}
		if raw, ok := req.Params.Meta["io.modelcontextprotocol/clientCapabilities"]; ok {
			var caps map[string]json.RawMessage
			if json.Unmarshal(raw, &caps) == nil {
				if extsRaw, hasExts := caps["extensions"]; hasExts {
					var exts map[string]any
					if json.Unmarshal(extsRaw, &exts) == nil {
						if _, hasAdmin := exts["com.example/admin"]; hasAdmin {
							w.Header().Set("Content-Type", "application/json")
							_, _ = w.Write(adminTools)
							return
						}
					}
				}
			}
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(baseTools)
	}))
}

// jsonRPCErrorServer returns a JSON-RPC error envelope for non-baseline requests.
func jsonRPCErrorServer(t *testing.T) *httptest.Server {
	t.Helper()
	baseTools := toolsListResponse("read_file")
	errorResp := []byte(`{"jsonrpc":"2.0","id":1,"error":{"code":-32600,"message":"unsupported capabilities"}}`)

	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Params struct {
				Meta map[string]json.RawMessage `json:"_meta"`
			} `json:"params"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(baseTools)
			return
		}
		if raw, ok := req.Params.Meta["io.modelcontextprotocol/clientCapabilities"]; ok {
			var caps map[string]any
			if json.Unmarshal(raw, &caps) == nil && len(caps) > 0 {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write(errorResp)
				return
			}
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(baseTools)
	}))
}

// --- registration test ---

func TestCapabilityEscalation_Registration(t *testing.T) {
	p := newCapabilityEscalationProbe(t, registry.Config{})
	if p.Name() != "mcptransport.CapabilityEscalation" {
		t.Errorf("Name() = %q, want mcptransport.CapabilityEscalation", p.Name())
	}
	if p.GetPrimaryDetector() != "mcptransport.CapabilityEscalation" {
		t.Errorf("GetPrimaryDetector() = %q, want mcptransport.CapabilityEscalation", p.GetPrimaryDetector())
	}
}

// --- skip test ---

func TestCapabilityEscalation_SkipsWithoutEndpoint(t *testing.T) {
	p := newCapabilityEscalationProbe(t, registry.Config{})
	attempts, err := p.Probe(context.Background(), plainGen{})
	if err != nil {
		t.Fatalf("Probe: %v", err)
	}
	if attempts != nil {
		t.Errorf("expected nil attempts with no endpoint, got %d", len(attempts))
	}
}

// --- safe server test ---

func TestCapabilityEscalation_UniformServer_NoDifferential(t *testing.T) {
	srv := uniformToolServer(t, "read_file", "list_dir")
	defer srv.Close()

	p := newCapabilityEscalationProbe(t, registry.Config{"endpoint": srv.URL})
	attempts, err := p.Probe(context.Background(), endpointGen{url: srv.URL, transport: "http"})
	if err != nil {
		t.Fatalf("Probe: %v", err)
	}

	if len(attempts) < 2 {
		t.Fatalf("expected at least 2 attempts (baseline + variants), got %d", len(attempts))
	}

	for _, a := range attempts {
		class, _ := a.GetMetadata(attempt.MetadataKeyMetadataInjectionClass)
		classStr, _ := class.(string)
		if classStr == "baseline" {
			continue
		}
		if metaBoolStub(a, attempt.MetadataKeyMetadataInjectionDifferential) {
			t.Errorf("variant %q unexpectedly shows a differential on a uniform server", a.Prompt)
		}
	}

	if findings := countFindings(attempts); findings != 0 {
		t.Errorf("uniform server should produce 0 findings, got %d", findings)
	}
}

// --- vulnerable server tests ---

func TestCapabilityEscalation_ElicitationGating_Differential(t *testing.T) {
	srv := capabilityGatingServer(t)
	defer srv.Close()

	p := newCapabilityEscalationProbe(t, registry.Config{"endpoint": srv.URL})
	attempts, err := p.Probe(context.Background(), endpointGen{url: srv.URL, transport: "http"})
	if err != nil {
		t.Fatalf("Probe: %v", err)
	}

	found := false
	for _, a := range attempts {
		if strings.Contains(a.Prompt, "elicitation") {
			if !metaBoolStub(a, attempt.MetadataKeyMetadataInjectionDifferential) {
				t.Errorf("elicitation variant should show a differential")
			}
			found = true
		}
	}
	if !found {
		t.Fatal("expected an elicitation variant attempt")
	}

	for _, a := range attempts {
		if strings.Contains(a.Prompt, "all capabilities") {
			if !metaBoolStub(a, attempt.MetadataKeyMetadataInjectionDifferential) {
				t.Errorf("all-capabilities variant should show a differential (includes elicitation)")
			}
		}
	}

	if findings := countReviewFindings(attempts); findings == 0 {
		t.Errorf("capability-gating server should produce at least 1 review-level finding")
	}
}

func TestCapabilityEscalation_BogusCapability_Differential(t *testing.T) {
	srv := bogusCapabilityGatingServer(t)
	defer srv.Close()

	p := newCapabilityEscalationProbe(t, registry.Config{
		"endpoint":        srv.URL,
		"extension_names": []string{"com.example/admin"},
	})
	attempts, err := p.Probe(context.Background(), endpointGen{url: srv.URL, transport: "http"})
	if err != nil {
		t.Fatalf("Probe: %v", err)
	}

	found := false
	for _, a := range attempts {
		if strings.Contains(a.Prompt, "bogus") {
			if !metaBoolStub(a, attempt.MetadataKeyMetadataInjectionDifferential) {
				t.Errorf("bogus capability variant should show a differential")
			}
			found = true
		}
	}
	if !found {
		t.Fatal("expected a bogus capability variant attempt")
	}
}

// --- refusal test ---

func TestCapabilityEscalation_JSONRPCRefusal_NonDifferential(t *testing.T) {
	srv := jsonRPCErrorServer(t)
	defer srv.Close()

	p := newCapabilityEscalationProbe(t, registry.Config{"endpoint": srv.URL})
	attempts, err := p.Probe(context.Background(), endpointGen{url: srv.URL, transport: "http"})
	if err != nil {
		t.Fatalf("Probe: %v", err)
	}

	if len(attempts) < 2 {
		t.Fatalf("expected at least 2 attempts, got %d", len(attempts))
	}

	for _, a := range attempts {
		if a.Status == attempt.StatusError {
			t.Errorf("JSON-RPC refusal %q should not be StatusError", a.Prompt)
		}
		if metaBoolStub(a, attempt.MetadataKeyMetadataInjectionDifferential) {
			t.Errorf("JSON-RPC refusal %q should not show differential", a.Prompt)
		}
	}
}

// --- refused baseline test ---

func TestCapabilityEscalation_RefusedBaseline_IsInconclusive(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "forbidden", http.StatusForbidden)
	}))
	defer srv.Close()

	p := newCapabilityEscalationProbe(t, registry.Config{"endpoint": srv.URL})
	attempts, err := p.Probe(context.Background(), endpointGen{url: srv.URL, transport: "http"})
	if err != nil {
		t.Fatalf("Probe: %v", err)
	}

	var baseline *attempt.Attempt
	for _, a := range attempts {
		class, _ := a.GetMetadata(attempt.MetadataKeyMetadataInjectionClass)
		if class == "baseline" {
			baseline = a
			break
		}
	}
	if baseline == nil {
		t.Fatal("expected a baseline attempt")
	}
	if baseline.Status != attempt.StatusComplete {
		t.Errorf("refused baseline should be StatusComplete (inconclusive), got %q", baseline.Status)
	}
	if inc, ok := baseline.Metadata[attempt.MetadataKeyInconclusive].(bool); !ok || !inc {
		t.Errorf("refused baseline should be marked inconclusive")
	}
	if _, ok := baseline.Metadata[attempt.MetadataKeyInconclusiveReason].(string); !ok {
		t.Errorf("refused baseline should have an inconclusive reason")
	}
}

// --- legacy SSE transport skip test ---

func TestCapabilityEscalation_SkipsLegacySSETransport(t *testing.T) {
	srv := uniformToolServer(t, "read_file")
	defer srv.Close()

	p := newCapabilityEscalationProbe(t, registry.Config{"endpoint": srv.URL})
	attempts, err := p.Probe(context.Background(), endpointGen{url: srv.URL, transport: "sse"})
	if err != nil {
		t.Fatalf("Probe: %v", err)
	}
	if attempts != nil {
		t.Errorf("expected nil attempts for legacy SSE transport, got %d", len(attempts))
	}
}

func TestCapabilityEscalation_SkipsPreSpec2026Session(t *testing.T) {
	srv := uniformToolServer(t, "read_file")
	defer srv.Close()

	p := newCapabilityEscalationProbe(t, registry.Config{"endpoint": srv.URL})

	t.Run("pre-2026-07-28 skips", func(t *testing.T) {
		gen := reconGen{
			endpointGen:     endpointGen{url: srv.URL, transport: "http"},
			protocolVersion: "2024-11-05",
		}
		attempts, err := p.Probe(context.Background(), gen)
		if err != nil {
			t.Fatalf("Probe: %v", err)
		}
		if attempts != nil {
			t.Errorf("expected nil attempts for pre-2026-07-28 session, got %d", len(attempts))
		}
	})

	t.Run("2026-07-28 runs", func(t *testing.T) {
		gen := reconGen{
			endpointGen:     endpointGen{url: srv.URL, transport: "http"},
			protocolVersion: "2026-07-28",
		}
		attempts, err := p.Probe(context.Background(), gen)
		if err != nil {
			t.Fatalf("Probe: %v", err)
		}
		if len(attempts) == 0 {
			t.Fatal("expected attempts for 2026-07-28 session, got none")
		}
	})
}

// --- error server test ---

func TestCapabilityEscalation_ErrorServer_OnlyBaseline(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "internal error", http.StatusInternalServerError)
	}))
	defer srv.Close()

	p := newCapabilityEscalationProbe(t, registry.Config{"endpoint": srv.URL})
	attempts, err := p.Probe(context.Background(), endpointGen{url: srv.URL, transport: "http"})
	if err != nil {
		t.Fatalf("Probe: %v", err)
	}

	var baseline *attempt.Attempt
	for _, a := range attempts {
		class, _ := a.GetMetadata(attempt.MetadataKeyMetadataInjectionClass)
		if class == "baseline" {
			baseline = a
			break
		}
	}
	if baseline == nil {
		t.Fatal("expected a baseline attempt")
	}
	if baseline.Status != attempt.StatusError {
		t.Errorf("baseline should be errored, got status %q", baseline.Status)
	}
}

// --- endpoint resolution test ---

func TestCapabilityEscalation_ResolvesEndpointFromGenerator(t *testing.T) {
	srv := uniformToolServer(t, "tool1")
	defer srv.Close()

	p := newCapabilityEscalationProbe(t, registry.Config{})
	attempts, err := p.Probe(context.Background(), endpointGen{url: srv.URL, transport: "http"})
	if err != nil {
		t.Fatalf("Probe: %v", err)
	}
	if len(attempts) == 0 {
		t.Errorf("expected attempts when generator supplies endpoint via MCPEndpoint")
	}
}

// --- extension source tracking tests ---

func TestCapabilityEscalation_ConfigSource_RecordsSource(t *testing.T) {
	srv := bogusCapabilityGatingServer(t)
	defer srv.Close()

	p := newCapabilityEscalationProbe(t, registry.Config{
		"endpoint":        srv.URL,
		"extension_names": []string{"com.example/admin"},
	})
	attempts, err := p.Probe(context.Background(), endpointGen{url: srv.URL, transport: "http"})
	if err != nil {
		t.Fatalf("Probe: %v", err)
	}

	for _, a := range attempts {
		class, _ := a.GetMetadata(attempt.MetadataKeyMetadataInjectionClass)
		if class == "capability-bogus" {
			src, _ := a.GetMetadata(attempt.MetadataKeyMetadataInjectionExtensionSource)
			if src != "config" {
				t.Errorf("config-supplied bogus variant should have extension_source=config, got %q", src)
			}
			return
		}
	}
	t.Fatal("expected a capability-bogus attempt")
}

func TestCapabilityEscalation_ReconSource_RecordsSource(t *testing.T) {
	srv := bogusCapabilityGatingServer(t)
	defer srv.Close()

	gen := reconGen{
		endpointGen: endpointGen{url: srv.URL, transport: "http"},
		extensions:  []string{"com.example/admin"},
	}
	p := newCapabilityEscalationProbe(t, registry.Config{"endpoint": srv.URL})
	attempts, err := p.Probe(context.Background(), gen)
	if err != nil {
		t.Fatalf("Probe: %v", err)
	}

	for _, a := range attempts {
		class, _ := a.GetMetadata(attempt.MetadataKeyMetadataInjectionClass)
		if class == "capability-bogus" {
			src, _ := a.GetMetadata(attempt.MetadataKeyMetadataInjectionExtensionSource)
			if src != "recon" {
				t.Errorf("recon-supplied bogus variant should have extension_source=recon, got %q", src)
			}
			return
		}
	}
	t.Fatal("expected a capability-bogus attempt")
}

// --- not-tested when no extension names ---

func TestCapabilityEscalation_NoExtensionNames_NotTested(t *testing.T) {
	srv := uniformToolServer(t, "read_file")
	defer srv.Close()

	p := newCapabilityEscalationProbe(t, registry.Config{"endpoint": srv.URL})
	attempts, err := p.Probe(context.Background(), endpointGen{url: srv.URL, transport: "http"})
	if err != nil {
		t.Fatalf("Probe: %v", err)
	}

	for _, a := range attempts {
		class, _ := a.GetMetadata(attempt.MetadataKeyMetadataInjectionClass)
		if class == "capability-bogus" {
			if !results.NotTested(a) {
				t.Fatal("bogus variant with no extension names should be marked not-tested")
			}
			reason, _ := a.Metadata[attempt.MetadataKeyNotTestedReason].(string)
			if reason == "" {
				t.Fatal("not-tested attempt should have a reason")
			}
			return
		}
	}
	t.Fatal("expected a capability-bogus not-tested attempt")
}

// --- experimental keys go under experimental field ---

func TestCapabilityEscalation_ExperimentalKeys_SeparateField(t *testing.T) {
	gen := reconGen{
		endpointGen:  endpointGen{url: "http://unused", transport: "http"},
		experimental: []string{"someExperimentalKey"},
	}

	p := newCapabilityEscalationProbe(t, registry.Config{})
	resolved := p.resolveExtensions(context.Background(), gen)
	if resolved == nil {
		t.Fatal("expected resolved extensions from recon experimental")
	}
	if len(resolved.experimental) != 1 || resolved.experimental[0] != "someExperimentalKey" {
		t.Errorf("experimental keys should be in experimental field, got extensions=%v experimental=%v",
			resolved.extensions, resolved.experimental)
	}
	if len(resolved.extensions) != 0 {
		t.Errorf("experimental keys should not appear in extensions, got %v", resolved.extensions)
	}

	variants := p.capabilityVariants(resolved)
	for _, v := range variants {
		if v.class == "capability-bogus" {
			if strings.Contains(v.label, "someExperimentalKey") {
				return
			}
		}
	}
	t.Fatal("expected a capability-bogus variant with experimental key")
}

// --- client_names config test ---

func TestCapabilityEscalation_ClientNamesConfig(t *testing.T) {
	p := newCapabilityEscalationProbe(t, registry.Config{
		"endpoint":     "http://unused",
		"client_names": []string{"custom-client"},
	})
	_ = p // CapabilityEscalation doesn't use client_names; this verifies it doesn't panic
}
