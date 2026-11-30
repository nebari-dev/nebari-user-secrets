package httpapi

import (
	"bytes"
	"encoding/json"
)

// Quantity bounds, checked before the pod is decoded. resource.ParseQuantity
// is quadratic in the number of digits (1M digits take over a second and
// allocate over 2 GiB), and a decimal quantity costs far more to parse, copy
// and encode than other elements, so both their length and their number are
// bounded. A short quantity can be costly too: an exponent suffix scales by a
// power of ten with as many digits as the exponent (1e-49999999, 11 bytes,
// takes 11 s and 190 MiB), so each quantity must also have a form
// ParseQuantity accepts with an exponent of at most 2 digits (validQuantity).
// Real quantities are under about 30 bytes, and real pods have tens of them.
const (
	// maxQuantityBytes bounds the length of each resource.Quantity.
	maxQuantityBytes = 64
	// maxQuantities bounds the resource.Quantity values in a review,
	// duplicates included.
	maxQuantities = 4096
)

// qnode is one level of the pod's JSON on the way to a resource.Quantity.
type qnode struct {
	fields map[string]*qnode
	elem   *qnode // for an array: the node of every element
	qmap   bool   // an object whose every member value is a quantity
	qty    bool   // a quantity
}

// child returns the node of the member whose key is the quoted JSON string
// raw, matching it like encoding/json matches a struct field: equal under
// bytes.EqualFold. That is encoding/json v1's rule in the default build
// (go1.26 fold.go, built only without GOEXPERIMENT=jsonv2), which the image
// build uses; TestQuantityKeyFolding checks it against the decoder. Under
// GOEXPERIMENT=jsonv2 encoding/json is a different implementation whose
// matching this walker does not claim to equal, so jsonv2_guard_test.go
// fails the package's tests in that build.
func (n *qnode) child(raw []byte) *qnode {
	if n.qmap {
		return qtyNode
	}
	if len(n.fields) == 0 {
		return nil
	}
	key := raw[1 : len(raw)-1]
	if bytes.IndexByte(key, '\\') >= 0 {
		var s string
		_ = json.Unmarshal(raw, &s)
		key = []byte(s)
	}
	for k, c := range n.fields {
		if bytes.EqualFold([]byte(k), key) {
			return c
		}
	}
	return nil
}

func fields(f map[string]*qnode) *qnode { return &qnode{fields: f} }

// These nodes follow corev1.Pod's JSON down to every resource.Quantity its
// decode parses (k8s.io/api v0.35.0 core/v1), and nothing else.
var (
	qtyNode     = &qnode{qty: true}
	qmapNode    = &qnode{qmap: true}
	reqsNode    = fields(map[string]*qnode{"limits": qmapNode, "requests": qmapNode})
	divisorNode = fields(map[string]*qnode{"resourceFieldRef": fields(map[string]*qnode{"divisor": qtyNode})})
	dapiNode    = fields(map[string]*qnode{"items": {elem: divisorNode}})
	ctrNode     = fields(map[string]*qnode{
		"resources": reqsNode,
		"env":       {elem: fields(map[string]*qnode{"valueFrom": divisorNode})},
	})
	ctrStatusNode = fields(map[string]*qnode{"allocatedResources": qmapNode, "resources": reqsNode})
	volNode       = fields(map[string]*qnode{
		"emptyDir":    fields(map[string]*qnode{"sizeLimit": qtyNode}),
		"downwardAPI": dapiNode,
		"projected":   fields(map[string]*qnode{"sources": {elem: fields(map[string]*qnode{"downwardAPI": dapiNode})}}),
		"ephemeral": fields(map[string]*qnode{"volumeClaimTemplate": fields(map[string]*qnode{
			"spec": fields(map[string]*qnode{"resources": reqsNode})})}),
	})
	podNode = fields(map[string]*qnode{
		"spec": fields(map[string]*qnode{
			"containers":          {elem: ctrNode},
			"initContainers":      {elem: ctrNode},
			"ephemeralContainers": {elem: ctrNode},
			"volumes":             {elem: volNode},
			"overhead":            qmapNode,
			"resources":           reqsNode,
		}),
		"status": fields(map[string]*qnode{
			"containerStatuses":          {elem: ctrStatusNode},
			"initContainerStatuses":      {elem: ctrStatusNode},
			"ephemeralContainerStatuses": {elem: ctrStatusNode},
			"allocatedResources":         qmapNode,
			"resources":                  reqsNode,
		}),
	})
	// reviewNode reaches the pod (request.object), the only part of the
	// review the injector decodes into API types.
	reviewNode = fields(map[string]*qnode{"request": fields(map[string]*qnode{"object": podNode})})
)

// quantitiesBeyondBounds reports whether the review body holds a pod
// resource.Quantity longer than maxQuantityBytes or not of the form
// validQuantity accepts, or more than maxQuantities of them. It walks the raw
// body, so it sees every member, duplicates included, as the pod decode
// parses them, and allocates nothing but the rare escaped key. It reports
// false for a body that is not valid JSON, which serveReview refuses before
// calling it.
func quantitiesBeyondBounds(body []byte) bool {
	n, bad := quantityCount(body)
	return bad || n > maxQuantities
}

// quantityCount returns the number of pod resource.Quantity values in the
// review body, duplicates included, and whether any is longer than
// maxQuantityBytes or not of the form validQuantity accepts. A body that is
// not valid JSON gives 0 and false.
func quantityCount(body []byte) (n int, bad bool) {
	if !json.Valid(body) {
		return 0, false
	}
	w := quantityWalk{b: body}
	w.value(skipSpace(body, 0), reviewNode)
	return w.count, w.bad
}

type quantityWalk struct {
	b     []byte
	count int
	bad   bool
}

// value walks the valid JSON value at i along n and returns the index just
// past it.
func (w *quantityWalk) value(i int, n *qnode) int {
	b := w.b
	switch {
	case n == nil:
		return endOfValue(b, i)
	case n.qty:
		end := endOfValue(b, i)
		w.count++
		w.bad = w.bad || quantityRefused(b[i:end])
		return end
	case b[i] != '{' && b[i] != '[':
		return endOfValue(b, i) // a scalar where an object or array is expected
	}
	j := skipSpace(b, i+1)
	for b[j] != '}' && b[j] != ']' {
		child := n.elem
		if b[i] == '{' {
			ke := endOfValue(b, j)
			child = n.child(b[j:ke])
			j = skipSpace(b, skipSpace(b, ke)+1) // past the colon
		}
		j = skipSpace(b, w.value(j, child))
		if b[j] == ',' {
			j = skipSpace(b, j+1)
		}
	}
	return j + 1
}

// quantityRefused reports whether the raw JSON value of a quantity is longer
// than maxQuantityBytes or not of the form validQuantity accepts, taking it as
// resource.Quantity's UnmarshalJSON parses it: a JSON null is the zero
// quantity and is not parsed; otherwise the raw bytes, without the quotes of
// a string, trimmed (apimachinery v0.35.0 quantity.go:733-752).
func quantityRefused(raw []byte) bool {
	if bytes.Equal(raw, []byte("null")) {
		return false
	}
	if l := len(raw); l >= 2 && raw[0] == '"' && raw[l-1] == '"' {
		raw = raw[1 : l-1]
	}
	q := bytes.TrimSpace(raw)
	return len(q) > maxQuantityBytes || !validQuantity(q)
}

// validQuantity reports whether q has the form resource.ParseQuantity
// accepts (apimachinery v0.35.0 parseQuantityString, quantity.go:161-275,
// and suffix.go:111-135 and :180-198), with an exponent of at most 2 digits:
// an optional sign, digits, an optional '.' and digits (each part may be
// empty: "+", "." and "Gi" parse as zero), then at most one suffix, either
// binary SI (Ki Mi Gi Ti Pi Ei), decimal SI (n u m k M G T P E) or an
// exponent (e or E, an optional sign, 1 or 2 digits). The empty string is
// refused, as ParseQuantity refuses it (quantity.go:279). A longer exponent
// is refused: ParseQuantity's cost grows with its value, and real quantities
// never need one.
func validQuantity(q []byte) bool {
	if len(q) == 0 {
		return false
	}
	i := 0
	if q[i] == '+' || q[i] == '-' {
		i++
	}
	i = skipDigits(q, i)
	if i < len(q) && q[i] == '.' {
		i = skipDigits(q, i+1)
	}
	switch string(q[i:]) {
	case "", "Ki", "Mi", "Gi", "Ti", "Pi", "Ei", "n", "u", "m", "k", "M", "G", "T", "P", "E":
		return true
	}
	if q[i] != 'e' && q[i] != 'E' {
		return false
	}
	i++
	if i < len(q) && (q[i] == '+' || q[i] == '-') {
		i++
	}
	digits := skipDigits(q, i) - i
	return digits >= 1 && digits <= 2 && i+digits == len(q)
}

func skipDigits(b []byte, i int) int {
	for i < len(b) && b[i] >= '0' && b[i] <= '9' {
		i++
	}
	return i
}

func skipSpace(b []byte, i int) int {
	for i < len(b) && (b[i] == ' ' || b[i] == '\t' || b[i] == '\n' || b[i] == '\r') {
		i++
	}
	return i
}

// endOfValue returns the index just past the valid JSON value starting at i.
func endOfValue(b []byte, i int) int {
	switch b[i] {
	case '"':
		for i++; i < len(b); i++ {
			switch b[i] {
			case '\\':
				i++
			case '"':
				return i + 1
			}
		}
		return i
	case '{', '[':
		depth := 0
		for ; i < len(b); i++ {
			switch b[i] {
			case '"':
				i = endOfValue(b, i) - 1
			case '{', '[':
				depth++
			case '}', ']':
				depth--
				if depth == 0 {
					return i + 1
				}
			}
		}
		return i
	default:
		for i < len(b) && b[i] != ',' && b[i] != '}' && b[i] != ']' &&
			b[i] != ' ' && b[i] != '\t' && b[i] != '\n' && b[i] != '\r' {
			i++
		}
		return i
	}
}
