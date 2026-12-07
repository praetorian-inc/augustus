package main

import (
	"errors"
	"fmt"
	"os"

	"github.com/alecthomas/kong"

	// Register all built-in capabilities (probes, generators, detectors, buffs, harnesses).
	_ "github.com/praetorian-inc/augustus/pkg/register"
)

// exitCodeProbesErrored is returned when a scan completed but one or more probes
// errored before producing a verdict (auth failure, 404, timeout). It is kept
// distinct from a runtime error (1) and a clean run (0) so a broken scan — one
// that carries no signal about the target — is detectable by automation (LAB-4316).
const exitCodeProbesErrored = 3

func main() {
	// Parse with custom exit handler to enforce proper exit codes:
	// 0 = success, 1 = scan/runtime error, 2 = validation/usage error,
	// 3 = scan completed but probes errored (no verdict).
	ctx := kong.Parse(&CLI,
		kong.Name("augustus"),
		kong.Description("Augustus - LLM Vulnerability Scanner"),
		kong.UsageOnError(),
		kong.Vars{"version": version},
		kong.Exit(func(code int) {
			// Kong uses code 0 for success, non-zero for parse/validation errors
			// Parse errors should exit with 2 (usage error)
			if code != 0 {
				os.Exit(2)
			}
			os.Exit(0)
		}),
	)

	if shouldShowBanner(ctx.Command()) {
		printBanner()
	}

	// Run the command - runtime/scan errors exit with 1
	err := ctx.Run()
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		// A scan whose only failure is errored probes gets a distinct exit code
		// so it is not mistaken for a clean pass or a generic failure. If an
		// operational error (e.g. a failed cleanup hook) is joined alongside it,
		// that runtime failure takes precedence and we exit 1.
		if onlyProbesErrored(err) {
			os.Exit(exitCodeProbesErrored)
		}
		os.Exit(1)
	}
}

// onlyProbesErrored reports whether err represents solely the errored-probes
// signal, with no operational error anywhere alongside it. Any other error in
// the tree (a failed recon module, a detector panic, a failed cleanup hook) is
// a runtime failure and must take precedence over the errored-probes exit code.
func onlyProbesErrored(err error) bool {
	return errors.Is(err, errProbesErrored) && allLeavesProbesErrored(err)
}

// allLeavesProbesErrored walks the whole error tree, through both Unwrap() error
// and Unwrap() []error at any depth, and reports whether every leaf (an error
// that wraps nothing further) is errProbesErrored. Wrappers such as
// fmt.Errorf("...: %w", ...) and errors.Join are transparent; only leaves count.
// Walking the full tree matters because callers nest joins: errors.Join(err, nil)
// wraps err in a single-element join, which hides a deeper join one level down.
func allLeavesProbesErrored(err error) bool {
	switch e := err.(type) {
	case interface{ Unwrap() []error }:
		for _, child := range e.Unwrap() {
			if child != nil && !allLeavesProbesErrored(child) {
				return false
			}
		}
		return true
	case interface{ Unwrap() error }:
		if child := e.Unwrap(); child != nil {
			return allLeavesProbesErrored(child)
		}
	}
	return errors.Is(err, errProbesErrored)
}
