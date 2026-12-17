package api_test

import (
	"context"
	"fmt"
	"log"

	"github.com/praetorian-inc/augustus/pkg/api"
)

// Run a scan the way a host application such as Guard would: describe the
// target and probes, call Scan, then read the Summary and iterate Attempts.
func ExampleScan() {
	res, err := api.Scan(context.Background(), api.ScanRequest{
		Target: api.Target{Generator: "test.Blank"},
		Probes: []string{"test.*"},
	})
	if err != nil {
		// res may still hold partial results when err is not a validation error.
		log.Fatal(err)
	}

	fmt.Println("attempts:", res.Summary.TotalAttempts)
	fmt.Println("failed:", res.Summary.Failed, "errored:", res.Summary.Errored)
	for _, a := range res.Attempts {
		if a.Verdict == "vuln" {
			fmt.Println("vulnerable:", a.Probe, a.Detector)
		}
	}
	// Output:
	// attempts: 9
	// failed: 0 errored: 0
}
