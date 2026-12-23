//go:build goexperiment.jsonv2

package httpapi

// The quantity walker (quantity.go, qnode.child) matches object keys with
// bytes.EqualFold, which equals encoding/json's field matching only in the
// default build: go1.26 encoding/json/fold.go is built only without
// GOEXPERIMENT=jsonv2. Under that experiment a key the pod decode reads as a
// quantity field might not be counted, so the quantity bounds could be
// bypassed. Fail every test of this package rather than pass on that build;
// to lift this, check the walker's folding against the v2-backed decoder
// first.
func init() {
	panic("internal/httpapi: the quantity walker's key matching is verified only without GOEXPERIMENT=jsonv2")
}
