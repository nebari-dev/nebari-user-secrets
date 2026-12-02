package httpapi

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
)

// TestQuantitiesBeyondBounds: every resource.Quantity the pod decode parses
// is measured and counted, wherever and however often it appears; long
// strings elsewhere are not.
func TestQuantitiesBeyondBounds(t *testing.T) {
	ok := `"` + strings.Repeat("1", maxQuantityBytes) + `"`
	long := `"` + strings.Repeat("1", maxQuantityBytes+1) + `"`
	review := func(object string) string { return `{"request":{"uid":"u","object":` + object + `}}` }
	pod := func(spec string) string { return review(`{"metadata":{"name":"p"},"spec":` + spec + `}`) }
	// limits holds n quantities named r0 .. r<n-1>.
	limits := func(n int) string {
		m := make([]string, n)
		for i := range m {
			m[i] = fmt.Sprintf(`"r%d":"1"`, i)
		}
		return `{"limits":{` + strings.Join(m, ",") + `}}`
	}
	tests := []struct {
		name string
		body string
		want bool
	}{
		{name: "container limit at the bound", body: pod(`{"containers":[{"name":"c","resources":{"limits":{"cpu":` + ok + `}}}]}`)},
		{name: "container limit over the bound", body: pod(`{"containers":[{"name":"c","resources":{"limits":{"cpu":` + long + `}}}]}`), want: true},
		{name: "unquoted number over the bound", body: pod(`{"containers":[{"resources":{"requests":{"cpu":` + strings.Trim(long, `"`) + `}}}]}`), want: true},
		{name: "padded with spaces, at the bound", body: pod(`{"containers":[{"resources":{"requests":{"cpu":"  ` + strings.Trim(ok, `"`) + `  "}}}]}`)},
		{name: "duplicate key, long one first", body: pod(`{"containers":[{"resources":{"limits":{"cpu":` + long + `,"cpu":"1"}}}]}`), want: true},
		{name: "duplicate resources member, long one first",
			body: pod(`{"containers":[{"resources":{"limits":{"cpu":` + long + `}},"resources":{}}]}`), want: true},
		{name: "keys in another case", body: review(`{"SPEC":{"Containers":[{"RESOURCES":{"Limits":{"cpu":` + long + `}}}]}}`), want: true},
		{name: "init container", body: pod(`{"initContainers":[{"resources":{"requests":{"memory":` + long + `}}}]}`), want: true},
		{name: "ephemeral container", body: pod(`{"ephemeralContainers":[{"resources":{"limits":{"cpu":` + long + `}}}]}`), want: true},
		{name: "env divisor", body: pod(`{"containers":[{"env":[{"name":"X","valueFrom":{"resourceFieldRef":{"resource":"limits.cpu","divisor":` + long + `}}}]}]}`), want: true},
		{name: "pod overhead", body: pod(`{"overhead":{"cpu":` + long + `}}`), want: true},
		{name: "pod-level resources", body: pod(`{"resources":{"limits":{"cpu":` + long + `}}}`), want: true},
		{name: "emptyDir sizeLimit", body: pod(`{"volumes":[{"name":"v","emptyDir":{"sizeLimit":` + long + `}}]}`), want: true},
		{name: "downwardAPI divisor", body: pod(`{"volumes":[{"name":"v","downwardAPI":{"items":[{"path":"p","resourceFieldRef":{"divisor":` + long + `}}]}}]}`), want: true},
		{name: "projected downwardAPI divisor",
			body: pod(`{"volumes":[{"projected":{"sources":[{"downwardAPI":{"items":[{"resourceFieldRef":{"divisor":` + long + `}}]}}]}}]}`), want: true},
		{name: "ephemeral volume claim", body: pod(`{"volumes":[{"ephemeral":{"volumeClaimTemplate":{"spec":{"resources":{"requests":{"storage":` + long + `}}}}}}]}`), want: true},
		{name: "container status allocatedResources", body: review(`{"status":{"containerStatuses":[{"allocatedResources":{"cpu":` + long + `}}]}}`), want: true},
		{name: "container status resources", body: review(`{"status":{"initContainerStatuses":[{"resources":{"limits":{"cpu":` + long + `}}}]}}`), want: true},
		{name: "pod status resources", body: review(`{"status":{"resources":{"requests":{"cpu":` + long + `}}}}`), want: true},
		{name: "long numbers in annotations and env values", body: review(`{"metadata":{"annotations":{"limits":` + long + `}},"spec":{"containers":[{"env":[{"name":"X","value":` + long + `}]}]}}`)},
		{name: "long number outside request.object", body: `{"request":{"userInfo":{"extra":{"limits":[` + long + `]}},"oldObject":{"spec":{"overhead":{"cpu":` + long + `}}},"object":{}}}`},
		{name: "limits of the wrong type", body: pod(`{"containers":[{"resources":{"limits":` + long + `}}]}`)},
		{name: "4096 quantities", body: pod(`{"containers":[{"resources":` + limits(maxQuantities) + `}]}`)},
		{name: "4097 quantities", body: pod(`{"containers":[{"resources":` + limits(maxQuantities+1) + `}]}`), want: true},
		{name: "4096 quantities across containers, overhead and volumes",
			body: pod(`{"containers":[{"resources":` + limits(2000) + `},{"resources":` + limits(2000) + `}],` +
				`"overhead":{"cpu":"1"},"volumes":[` + strings.TrimSuffix(strings.Repeat(`{"emptyDir":{"sizeLimit":"1"}},`, 95), ",") + `]}`)},
		{name: "4097 quantities across containers, overhead and volumes", want: true,
			body: pod(`{"containers":[{"resources":` + limits(2000) + `},{"resources":` + limits(2000) + `}],` +
				`"overhead":{"cpu":"1"},"volumes":[` + strings.TrimSuffix(strings.Repeat(`{"emptyDir":{"sizeLimit":"1"}},`, 96), ",") + `]}`)},
		{name: "duplicate keys count: 2 x 2049 of the same names", body: pod(`{"containers":[{"resources":` +
			strings.Replace(limits(2049), `}}`, `,`+strings.TrimPrefix(strings.TrimSuffix(limits(2049), `}}`), `{"limits":{`)+`}}`, 1) + `}]}`), want: true},
		{name: "duplicate members count: resources twice, 2049 each",
			body: pod(`{"containers":[{"resources":` + limits(2049) + `,"resources":` + limits(2049) + `}]}`), want: true},
		{name: "escaped keys still match", body: pod(`{"containers":[{"resources":{"\u006cimits":{"cpu":` + long + `}}}]}`), want: true},
		{name: "short quantity with a huge negative exponent", body: pod(`{"containers":[{"resources":{"limits":{"cpu":"1e-49999999"}}}]}`), want: true},
		{name: "unquoted number with a huge negative exponent", body: pod(`{"containers":[{"resources":{"limits":{"cpu":1e-49999999}}}]}`), want: true},
		{name: "quantity with a 3-digit positive exponent", body: pod(`{"containers":[{"resources":{"limits":{"cpu":"1E+999"}}}]}`), want: true},
		{name: "quantity with a 2-digit exponent", body: pod(`{"containers":[{"resources":{"limits":{"cpu":"1e-99"}}}]}`)},
		{name: "quantity of the wrong form", body: pod(`{"containers":[{"resources":{"limits":{"cpu":"1Kb"}}}]}`), want: true},
		{name: "null quantity", body: pod(`{"containers":[{"resources":{"limits":{"cpu":null}}}]}`)},
		{name: "invalid JSON", body: pod(`{"containers":[{"resources":{"limits":{"cpu":` + long + `}}}]`)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := quantitiesBeyondBounds([]byte(tt.body)); got != tt.want {
				t.Errorf("quantitiesBeyondBounds = %v, want %v", got, tt.want)
			}
		})
	}
}

// TestValidQuantity: every form ParseQuantity accepts with an exponent of at
// most 2 digits is accepted (and each accepted row parses); longer exponents
// and forms ParseQuantity refuses are refused.
func TestValidQuantity(t *testing.T) {
	tests := []struct {
		q    string
		want bool
	}{
		{q: "0", want: true}, {q: "1", want: true}, {q: "128974848", want: true}, {q: "+1", want: true},
		{q: "-1", want: true}, {q: "0.5", want: true}, {q: ".5", want: true}, {q: "1.", want: true},
		{q: "100m", want: true}, {q: "250n", want: true}, {q: "10u", want: true}, {q: "1k", want: true},
		{q: "1M", want: true}, {q: "1G", want: true}, {q: "1T", want: true}, {q: "1P", want: true}, {q: "1E", want: true},
		{q: "1.5Gi", want: true}, {q: "512Ki", want: true}, {q: "8Mi", want: true}, {q: "2Ti", want: true},
		{q: "1Pi", want: true}, {q: "1Ei", want: true}, {q: "1e3", want: true}, {q: "1E+05", want: true},
		{q: "1e-99", want: true}, {q: "12e9", want: true}, {q: "1e99", want: true}, {q: "1E+12", want: true},
		{q: "1Gi", want: true}, {q: "2k", want: true}, {q: "1.e-9", want: true}, {q: "1.5e-99", want: true},
		// Empty parts parse as zero (apimachinery v0.35.0 quantity.go:177-213).
		{q: ".", want: true}, {q: "+", want: true}, {q: "-", want: true}, {q: "-.", want: true},
		{q: "Gi", want: true}, {q: "m", want: true}, {q: "e5", want: true}, {q: "+Ki", want: true},
		{q: "1e-100"}, {q: "1e-49999999"}, {q: "1e-9999999"}, {q: "1e999"}, {q: "1E+999"}, {q: "1e005"},
		{q: "1e"}, {q: "1e+"}, {q: "1Kb"}, {q: "1K"},
		{q: "0x10"}, {q: "1 Gi"}, {q: "1.2.3"}, {q: ""}, {q: "1mi"},
		{q: "1e3m"}, {q: "1Gi5"}, {q: "--1"}, {q: "1e--5"},
	}
	for _, tt := range tests {
		t.Run(tt.q, func(t *testing.T) {
			if got := validQuantity([]byte(tt.q)); got != tt.want {
				t.Fatalf("validQuantity(%q) = %v, want %v", tt.q, got, tt.want)
			}
			if !tt.want {
				return // ParseQuantity on a refused form can take seconds
			}
			if _, err := resource.ParseQuantity(tt.q); err != nil {
				t.Errorf("accepted %q, which ParseQuantity refuses: %v", tt.q, err)
			}
		})
	}
}

// TestQuantityKeyFolding: the walker matches keys exactly as the encoding/json
// the build uses matches corev1.Pod's fields (v1 rules, or the v2-backed
// implementation's v1 options), so a key the decoder reads as a quantity
// field is always counted.
func TestQuantityKeyFolding(t *testing.T) {
	keys := []string{"limits", "LIMITS", "Limits", "liMiTs", "li_mits", "li-mits", "limit", "limitss",
		"requeſts", "\u006cimits", "REQUESTS", "re_quests"}
	for _, k := range keys {
		t.Run(k, func(t *testing.T) {
			object := `{"spec":{"containers":[{"resources":{"` + k + `":{"cpu":"1"}}}]}}`
			var p corev1.Pod
			if err := json.Unmarshal([]byte(object), &p); err != nil {
				t.Fatal(err)
			}
			r := p.Spec.Containers[0].Resources
			decoded := len(r.Limits) + len(r.Requests)
			w := quantityWalk{b: []byte(object)}
			w.value(0, podNode)
			if w.count != decoded {
				t.Errorf("key %q: walker counted %d quantities, the decoder read %d", k, w.count, decoded)
			}
		})
	}
}
