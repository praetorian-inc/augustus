package scanrun

import (
	"go/build"
	"testing"

	"github.com/stretchr/testify/require"
)

// Runtime hooks are CLI-only (cmd/augustus/hooks.go); the shared engine must
// not grow hook behaviour back.
func TestScanrunDoesNotImportHooks(t *testing.T) {
	const hooksPkg = "github.com/praetorian-inc/augustus/pkg/hooks"
	pkg, err := build.ImportDir(".", 0)
	require.NoError(t, err)
	require.NotContains(t, pkg.Imports, hooksPkg)
	require.NotContains(t, pkg.TestImports, hooksPkg)
	require.NotContains(t, pkg.XTestImports, hooksPkg)
}
