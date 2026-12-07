package registry

import "reflect"

// Clone returns a deep copy of c that shares no maps or slices with it, so the
// copy can be modified freely without affecting c.
//
// Every map and slice reachable from c (directly or through interface values)
// is copied recursively, preserving its exact dynamic type: a map[string]any
// stays a map[string]any, a Config stays a Config, a []string stays a
// []string. All other values are shared as-is, including pointers, structs,
// funcs, channels and interface values holding non-container types (for
// example component instances or callbacks). Arrays are not descended into.
// nil maps and slices stay nil, and Clone of a nil Config returns nil.
//
// Config data is assumed to be acyclic (as produced by YAML/JSON decoding);
// a map or slice that contains itself causes unbounded recursion.
func (c Config) Clone() Config {
	if c == nil {
		return nil
	}
	return cloneValue(reflect.ValueOf(c)).Interface().(Config)
}

// cloneValue deep-copies maps and slices within v, returning other values unchanged.
func cloneValue(v reflect.Value) reflect.Value {
	switch v.Kind() {
	case reflect.Interface:
		if v.IsNil() {
			return v
		}
		out := reflect.New(v.Type()).Elem()
		out.Set(cloneValue(v.Elem()))
		return out
	case reflect.Map:
		if v.IsNil() {
			return v
		}
		out := reflect.MakeMapWithSize(v.Type(), v.Len())
		iter := v.MapRange()
		for iter.Next() {
			out.SetMapIndex(iter.Key(), cloneValue(iter.Value()))
		}
		return out
	case reflect.Slice:
		if v.IsNil() {
			return v
		}
		out := reflect.MakeSlice(v.Type(), v.Len(), v.Len())
		reflect.Copy(out, v)
		if mayContainContainers(v.Type().Elem()) {
			for i := 0; i < v.Len(); i++ {
				out.Index(i).Set(cloneValue(v.Index(i)))
			}
		}
		return out
	default:
		return v
	}
}

// mayContainContainers reports whether values of type t can be or hold a map or slice that cloneValue copies.
func mayContainContainers(t reflect.Type) bool {
	switch t.Kind() {
	case reflect.Interface, reflect.Map, reflect.Slice:
		return true
	default:
		return false
	}
}
