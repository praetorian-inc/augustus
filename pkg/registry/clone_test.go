package registry

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type cloneShape interface{ Area() int }

type cloneSquare struct{ side int }

func (s *cloneSquare) Area() int { return s.side * s.side }

func TestConfigClone_NilConfigStaysNil(t *testing.T) {
	var c Config
	assert.Nil(t, c.Clone())
}

func TestConfigClone_EmptyConfigStaysNonNil(t *testing.T) {
	got := Config{}.Clone()
	require.NotNil(t, got)
	assert.Empty(t, got)
}

func TestConfigClone_PreservesDynamicTypes(t *testing.T) {
	orig := Config{
		"scalar":  "s",
		"anymap":  map[string]any{"k": "v"},
		"regcfg":  Config{"k": "v"},
		"strmap":  map[string]string{"k": "v"},
		"strs":    []string{"a", "b"},
		"anys":    []any{"a", 1},
		"nested":  map[string]any{"list": []any{map[string]any{"x": 1}, Config{"y": 2}}},
		"intsl":   []int{1, 2},
		"ifaces":  map[string][]cloneShape{"s": {&cloneSquare{2}}},
		"strlist": map[string][]string{"k": {"v"}},
	}
	got := orig.Clone()

	assert.Equal(t, orig, got, "clone must be deeply equal to the original")
	for k, v := range orig {
		assert.IsType(t, v, got[k], "key %q must keep its exact dynamic type", k)
	}
	nested := got["nested"].(map[string]any)["list"].([]any)
	assert.IsType(t, map[string]any{}, nested[0])
	assert.IsType(t, Config{}, nested[1], "Config nested in []any must stay a Config")
}

func TestConfigClone_DeepIndependence(t *testing.T) {
	newConfig := func() Config {
		return Config{
			"top":    "v",
			"nested": map[string]any{"inner": map[string]any{"k": "v"}, "list": []any{"a", map[string]any{"x": 1}}},
			"strs":   []string{"one", "two"},
			"anys":   []any{"p", "q"},
			"regcfg": Config{"deep": map[string]any{"z": "z"}},
			"strmap": map[string]string{"k": "v"},
			"ifaces": map[string][]cloneShape{"s": {&cloneSquare{2}}},
		}
	}
	orig := newConfig()
	got := orig.Clone()

	got["top"] = "changed"
	got["added"] = true
	got["nested"].(map[string]any)["inner"].(map[string]any)["k"] = "changed"
	got["nested"].(map[string]any)["list"].([]any)[0] = "changed"
	got["nested"].(map[string]any)["list"].([]any)[1].(map[string]any)["x"] = 99
	got["strs"].([]string)[0] = "changed"
	got["anys"].([]any)[1] = "changed"
	got["regcfg"].(Config)["deep"].(map[string]any)["z"] = "changed"
	got["strmap"].(map[string]string)["k"] = "changed"
	got["ifaces"].(map[string][]cloneShape)["s"][0] = &cloneSquare{9}

	assert.Equal(t, newConfig(), orig, "mutating the clone at any depth must not change the original")
}

func TestConfigClone_SharesNonContainers(t *testing.T) {
	ptr := &cloneSquare{side: 3}
	fn := func() string { return "called" }
	ch := make(chan int)
	orig := Config{
		"ptr":    ptr,
		"fn":     fn,
		"ch":     ch,
		"iface":  cloneShape(ptr),
		"nested": map[string]any{"ptr": ptr},
		"list":   []any{ptr},
	}
	got := orig.Clone()

	assert.Same(t, ptr, got["ptr"])
	assert.Same(t, ptr, got["iface"])
	assert.Same(t, ptr, got["nested"].(map[string]any)["ptr"])
	assert.Same(t, ptr, got["list"].([]any)[0])
	assert.Equal(t, fmt.Sprintf("%p", fn), fmt.Sprintf("%p", got["fn"]), "funcs are shared")
	assert.Equal(t, ch, got["ch"])
}

func TestConfigClone_NilContainersStayNil(t *testing.T) {
	orig := Config{
		"nilmap":    map[string]any(nil),
		"nilstrs":   []string(nil),
		"nilanys":   []any(nil),
		"nilnested": map[string]any{"m": map[string]string(nil), "s": []any(nil)},
		"nilval":    nil,
	}
	got := orig.Clone()

	assert.True(t, got["nilmap"].(map[string]any) == nil, "nil map must stay nil, not empty")
	assert.True(t, got["nilstrs"].([]string) == nil, "nil slice must stay nil, not empty")
	assert.True(t, got["nilanys"].([]any) == nil)
	inner := got["nilnested"].(map[string]any)
	assert.True(t, inner["m"].(map[string]string) == nil)
	assert.True(t, inner["s"].([]any) == nil)
	v, ok := got["nilval"]
	assert.True(t, ok)
	assert.Nil(t, v)
}

func TestConfigClone_EmptyContainersStayEmptyNonNil(t *testing.T) {
	got := Config{"m": map[string]any{}, "s": []string{}}.Clone()
	assert.True(t, got["m"].(map[string]any) != nil)
	assert.True(t, got["s"].([]string) != nil)
}

func TestRegistry_Create_FactoryCannotMutateCallerConfig(t *testing.T) {
	newConfig := func() Config {
		return Config{
			"top":    "v",
			"nested": map[string]any{"inner": map[string]any{"k": "v"}},
			"list":   []any{"a", "b"},
			"strs":   []string{"x", "y"},
		}
	}
	r := New[string]("isolation")
	r.Register("writer", func(cfg Config) (string, error) {
		cfg["top"] = "changed"
		cfg["added"] = true
		cfg["nested"].(map[string]any)["inner"].(map[string]any)["k"] = "changed"
		cfg["nested"].(map[string]any)["new"] = "changed"
		cfg["list"].([]any)[0] = "changed"
		cfg["strs"].([]string)[1] = "changed"
		return "ok", nil
	})

	caller := newConfig()
	got, err := r.Create("writer", caller)
	require.NoError(t, err)
	assert.Equal(t, "ok", got)
	assert.Equal(t, newConfig(), caller, "caller's config must be unchanged after Create")

	// A second Create sees pristine settings, not the first factory's writes.
	r.Register("reader", func(cfg Config) (string, error) {
		return fmt.Sprint(cfg["top"], cfg["nested"].(map[string]any)["inner"]), nil
	})
	got, err = r.Create("reader", caller)
	require.NoError(t, err)
	assert.Equal(t, "vmap[k:v]", got)
}

func TestRegistry_Create_NilConfig(t *testing.T) {
	r := New[bool]("nilcfg")
	r.Register("x", func(cfg Config) (bool, error) { return cfg == nil, nil })
	got, err := r.Create("x", nil)
	require.NoError(t, err)
	assert.True(t, got, "nil config must reach the factory as nil")
}
