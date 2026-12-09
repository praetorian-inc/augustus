package mcptool

import (
	"slices"
	"strings"
	"testing"

	"github.com/praetorian-inc/augustus/internal/mcpprobe"
	"github.com/praetorian-inc/augustus/pkg/probes"
	"github.com/praetorian-inc/augustus/pkg/registry"
	"github.com/praetorian-inc/augustus/pkg/types"
)

// TestRiskInfo_Populated verifies every mcptool probe exposes a complete
// RiskDescriber write-up (the finding definition Guard renders). RiskInfo returns
// a literal, so zero-value structs are sufficient — no construction needed.
func TestRiskInfo_Populated(t *testing.T) {
	for _, p := range []probes.Prober{
		&Injection{}, &SSRF{}, &BOLA{}, &PathTraversal{}, &ResponseLeak{}, &TokenValidation{}, &FunctionAuthorization{},
		&AnnotationTruth{}, &SQLInjection{}, &UnframedRelay{canary: mcpprobe.NewRelayCanary()},
	} {
		rd, ok := p.(types.RiskDescriber)
		if !ok {
			t.Errorf("%s does not implement types.RiskDescriber", p.Name())
			continue
		}
		info := rd.RiskInfo()
		if info.Description == "" || info.Impact == "" || info.Recommendation == "" ||
			info.References == "" || info.Taxonomies == "" || info.CVSSVector == "" ||
			info.Verification == "" {
			t.Errorf("%s RiskInfo has empty field(s): %+v", p.Name(), info)
		}
		if !strings.HasPrefix(info.CVSSVector, "CVSS:4.0/") {
			t.Errorf("%s CVSSVector is not a CVSS v4.0 vector: %q", p.Name(), info.CVSSVector)
		}
		// Verification is static prose consumers render and append to: it must
		// carry no template tokens (SSTI contract) and no angle-bracket
		// placeholders (which break Guard evidence rendering).
		if strings.Contains(info.Verification, "{{") ||
			strings.Contains(info.Verification, "<") || strings.Contains(info.Verification, ">") {
			t.Errorf("%s Verification must be static (no template tokens or angle brackets): %q", p.Name(), info.Verification)
		}
	}
}

// TestResponseLeak_SecondaryDetectors verifies that ResponseLeak declares
// mcpsecrets.BulkEnvExposure as its secondary detector, mirroring the
// mcpprimitive.ContentLeak pattern.
func TestResponseLeak_SecondaryDetectors(t *testing.T) {
	p, err := NewResponseLeak(registry.Config{})
	if err != nil {
		t.Fatalf("NewResponseLeak: %v", err)
	}

	md, ok := p.(types.ProbeMetadata)
	if !ok {
		t.Fatal("ResponseLeak does not implement types.ProbeMetadata")
	}
	if got := md.GetPrimaryDetector(); got != "mcpsecrets.Credential" {
		t.Errorf("primary detector = %q, want %q", got, "mcpsecrets.Credential")
	}

	sd, ok := p.(types.ProbeSecondaryDetectors)
	if !ok {
		t.Fatal("ResponseLeak does not implement types.ProbeSecondaryDetectors")
	}
	var got []string
	for _, s := range sd.GetSecondaryDetectors() {
		got = append(got, s.Name)
	}
	want := []string{"mcpsecrets.BulkEnvExposure"}
	if !slices.Equal(got, want) {
		t.Errorf("secondary detectors = %v, want %v", got, want)
	}
}
