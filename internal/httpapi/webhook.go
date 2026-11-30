package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"time"

	"go.opentelemetry.io/otel/trace"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/webhook/admission"

	"github.com/nebari-dev/nebari-user-secrets/internal/inject"
)

// injectPath is the path cluster/webhook.yaml sends admission reviews to.
const injectPath = "/inject"

// injectWarning is returned to the pod's creator when the injector admits a
// pod without mutating it because of an error. It names no pod contents.
const injectWarning = "user-secrets injector: pod admitted without secret delivery after an internal error"

// Webhook limits, for the one port open to any source. maxRequests bounds the
// reviews in progress, from the start of the body read until the response is
// written; inside it, maxInFlight bounds concurrent mutations (one review
// within the shape bounds allocates under 45 MiB and takes under 150 ms,
// measured, Go 1.26, against a 256Mi limit and 230MiB GOMEMLIMIT; the chart now allows 512Mi and 400MiB).
// maxReviewBytes covers the largest object the API server accepts (3 MiB)
// with the review around it. bodyReadTimeout bounds a slow sender, and
// maxReviewDeadline (the API server's own 5 s timeout, cluster/webhook.yaml)
// bounds the wait for a mutation slot whatever timeout a caller asks for.
const (
	maxReviewBytes    = 3 << 20
	maxRequests       = 16
	maxInFlight       = 4
	bodyReadTimeout   = 4 * time.Second
	maxReviewDeadline = 5 * time.Second
)

// Shape bounds: the element count over the whole review, checked before it
// is decoded, and the pod's counts, checked after the pod is decoded and
// before it is mutated (and again on the result, below), so a review of many
// tiny elements cannot make one review expensive.
// They are far above what workload pods use: a KubeSpawner pod has a few
// containers, a few volumes and a few dozen env entries.
//
// The webhook has reinvocationPolicy IfNeeded, so the API server calls it
// again with the patched pod. Every bound therefore holds for the pod as it
// will be after injection, the injector's own additions included, and the
// first call refuses a pod the reinvocation would refuse: a review that gets
// a patch must also pass checkShape on Mutate's output with room for the
// ServiceAccount plugin's mount (saMountItems), and leave
// injectElementHeadroom elements and injectQuantityHeadroom quantities below
// their bounds. A reinvocation finds its pieces in place and gets no patch
// (Mutate on its own output returns an equal pod), so it is checked against
// the full bounds, which its pod meets.
const (
	// maxPodContainers bounds containers, init containers and ephemeral
	// containers together, the injector's init container included.
	maxPodContainers = 64
	// maxPodVolumes bounds spec.volumes, the injector's 4 included.
	maxPodVolumes = 256
	// maxPodItems bounds env, envFrom, volumeMounts, command and args
	// entries summed over every container, the injector's included.
	maxPodItems = 4096
	// maxPodJSONValues bounds the JSON elements (object members and array
	// elements, counted by jsonValues) of the whole AdmissionReview, pod,
	// managedFields and userInfo included, before anything decodes it, so
	// the decode itself stays cheap. A real notebook pod's review has a few
	// thousand (TestWebhookRealisticReview).
	maxPodJSONValues = 32768
)

// Room a patched review leaves for what reaches the reinvocation.
const (
	// saMountItems is the ServiceAccount plugin's token mount, which the API
	// server adds to the injector's init container before it reinvokes the
	// webhook on a pod that automounts its token (contracts.md). It is
	// reserved for every patched pod.
	saMountItems = 1
	// injectElementHeadroom is at least the JSON elements an injection adds
	// to the review: the init container, its 4 volumes, fsGroup, and for each
	// workload container 2 mounts and, with export-env, 2 wrapper args, plus
	// the ServiceAccount mount on the init container. Measured by
	// TestInjectionHeadroom (patched review minus original, the mount
	// included, ephemeral storage configured): 99 elements for a
	// KubeSpawner pod, 102 with strict and export-env, 846 for 63
	// export-env workload containers without args or mounts, the most an
	// admitted pod can have. 1024 leaves 178 (21%) over that worst case. A
	// first call that gets a patch is refused above maxPodJSONValues - 1024
	// = 31744 elements; the reinvocation of a pod admitted there holds at
	// most 31744 + 846 and passes the 32768 pre-scan.
	injectElementHeadroom = 1024
	// injectQuantityHeadroom is the most quantities an injection adds: the
	// init container's cpu and memory requests and limits, ephemeral
	// storage request and limit when configured, and the 2 emptyDir size
	// limits.
	injectQuantityHeadroom = 8
)

// jsonValues counts the commas, braces and brackets outside strings in a
// JSON document: about one per object member or array element. It
// allocates nothing.
func jsonValues(b []byte) int {
	n, inString, escaped := 0, false, false
	for _, c := range b {
		if inString {
			switch {
			case escaped:
				escaped = false
			case c == '\\':
				escaped = true
			case c == '"':
				inString = false
			}
			continue
		}
		switch c {
		case '"':
			inString = true
		case ',', '{', '[':
			n++
		}
	}
	return n
}

// errPodShape is a review or pod beyond the shape bounds.
var errPodShape = errors.New("pod or review exceeds the injector's shape bounds")

// checkShape reports errPodShape for a pod beyond the shape bounds, counting
// extra items beyond those it holds.
func checkShape(p *corev1.Pod, extra int) error {
	s := &p.Spec
	if len(s.Containers)+len(s.InitContainers)+len(s.EphemeralContainers) > maxPodContainers ||
		len(s.Volumes) > maxPodVolumes {
		return errPodShape
	}
	items := extra
	count := func(c *corev1.Container) {
		items += len(c.Env) + len(c.EnvFrom) + len(c.VolumeMounts) + len(c.Command) + len(c.Args)
	}
	for i := range s.Containers {
		count(&s.Containers[i])
	}
	for i := range s.InitContainers {
		count(&s.InitContainers[i])
	}
	for i := range s.EphemeralContainers {
		count((*corev1.Container)(&s.EphemeralContainers[i].EphemeralContainerCommon))
	}
	if items > maxPodItems {
		return errPodShape
	}
	return nil
}

// shapeKey holds, in a review's context, the review's *reviewShape.
type shapeKey struct{}

// reviewShape carries the pre-scan's counts of a review to handle, and back
// the flag handle sets when the review is beyond the shape bounds, so
// serveReview answers 503 instead of the admission response.
type reviewShape struct {
	elements, quantities int
	refused              bool
}

// bufferedResponse holds the admission webhook's response until serveReview
// knows whether to send it.
type bufferedResponse struct {
	header http.Header
	code   int
	body   bytes.Buffer
}

func (b *bufferedResponse) Header() http.Header         { return b.header }
func (b *bufferedResponse) Write(p []byte) (int, error) { return b.body.Write(p) }
func (b *bufferedResponse) WriteHeader(code int)        { b.code = code }

func (b *bufferedResponse) copyTo(w http.ResponseWriter) {
	for k, v := range b.header {
		w.Header()[k] = v
	}
	if b.code == 0 {
		b.code = http.StatusOK
	}
	w.WriteHeader(b.code)
	_, _ = w.Write(b.body.Bytes())
}

// PodMutator is the part of *inject.Injector the webhook uses.
type PodMutator interface {
	Mutate(pod *corev1.Pod) (*corev1.Pod, error)
}

var _ PodMutator = (*inject.Injector)(nil)

type webhookHandler struct {
	m        PodMutator
	log      *slog.Logger
	wh       *admission.Webhook
	maxBytes int64
	slots    chan struct{}
	requests chan struct{}
}

// NewWebhookHandler returns the injector's mutating admission webhook: POST
// /inject with an AdmissionReview v1. It never denies: a pod it mutates gets
// a JSON patch, a pod it leaves unchanged gets no patch at all, and a pod it
// cannot handle is allowed unchanged with a warning and an error log line
// that holds no pod contents. A review that arrives while 16 are in
// progress, one larger than 3 MiB, one whose body takes more than 4 s, and one
// that finds all 4 mutation slots busy until its deadline (the API server's
// timeout query parameter, at most 5 s) get 503, as does a review or pod beyond
// the shape bounds, so the API server applies the entry's failurePolicy.
func NewWebhookHandler(m PodMutator, log *slog.Logger) http.Handler {
	return newWebhookHandler(m, log, maxReviewBytes, maxInFlight)
}

// newWebhookHandler is NewWebhookHandler with the body cap and the number of
// concurrent mutations given, so tests can shrink them.
func newWebhookHandler(m PodMutator, log *slog.Logger, maxBytes int64, inFlight int) http.Handler {
	h := &webhookHandler{m: m, log: log, maxBytes: maxBytes, slots: make(chan struct{}, inFlight),
		requests: make(chan struct{}, maxRequests)}
	h.wh = &admission.Webhook{Handler: admission.HandlerFunc(h.handle)}
	mux := http.NewServeMux()
	mux.Handle("POST "+injectPath, instrument(log, nil, "httpapi.webhook.", "POST "+injectPath, "inject", h.serveReview))
	mux.Handle(injectPath, instrument(log, nil, "httpapi.webhook.", injectPath, "inject.method", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Allow", "POST")
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed")
	}))
	mux.Handle("/", instrument(log, nil, "httpapi.webhook.", "/", "notfound", func(w http.ResponseWriter, _ *http.Request) {
		writeError(w, http.StatusNotFound, "not_found")
	}))
	return mux
}

// serveReview takes one of maxRequests places without waiting and holds it
// until the response is written. It reads at most maxBytes of the review
// within bodyReadTimeout, holding no mutation slot while it reads, refuses a
// body that is not a JSON object with 400, counts its JSON elements and checks
// the pod's quantities, then waits for a mutation slot until the review's deadline
// and hands the review to the admission webhook. A review that finds every
// place taken, is too large, arrives too slowly or finds no slot in time gets
// 503: the injector is overloaded. A review beyond the shape bounds gets 503
// too. The API server then applies the entry's failurePolicy as for an
// unreachable injector (strict refused, soft admitted without delivery).
func (h *webhookHandler) serveReview(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), reviewDeadline(r))
	defer cancel()
	select {
	case h.requests <- struct{}{}:
		defer func() { <-h.requests }()
	default:
		h.overloaded(ctx, w, "requests_full", errors.New("every request place is taken"))
		return
	}
	// Not supported by every ResponseWriter (test recorders); the server's
	// ReadTimeout still applies then.
	_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(bodyReadTimeout))
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, h.maxBytes))
	if err != nil {
		stage := "read"
		if _, tooLarge := errors.AsType[*http.MaxBytesError](err); tooLarge {
			stage = "too_large"
		}
		h.overloaded(ctx, w, stage, err)
		return
	}
	// The admission webhook's decoder also accepts YAML and protobuf bodies,
	// which the checks below cannot read. The API server always sends JSON,
	// so anything else is refused before them.
	if i := skipSpace(body, 0); i == len(body) || body[i] != '{' || !json.Valid(body) {
		h.invalid(ctx, w)
		return
	}
	// Counted before the review is decoded and before a mutation slot is
	// taken: the review around the pod (userInfo, oldObject, options) is
	// decoded too, so the count covers all of it. The pod's quantities are
	// measured and counted too (quantity.go).
	// The full bounds here are the reinvocation ceiling: handle refuses a
	// review it patches unless it leaves the injection's headroom.
	shape := &reviewShape{elements: jsonValues(body)}
	var badQuantity bool
	shape.quantities, badQuantity = quantityCount(body)
	if shape.elements > maxPodJSONValues || badQuantity || shape.quantities > maxQuantities {
		h.refuseShape(ctx, w)
		return
	}
	select {
	case h.slots <- struct{}{}:
		defer func() { <-h.slots }()
	case <-ctx.Done():
		h.overloaded(ctx, w, "busy", errors.New("no free mutation slot before the deadline"))
		return
	}
	r.Body = io.NopCloser(bytes.NewReader(body))
	buf := &bufferedResponse{header: http.Header{}}
	h.wh.ServeHTTP(buf, r.WithContext(context.WithValue(ctx, shapeKey{}, shape)))
	if shape.refused {
		h.refuseShape(ctx, w)
		return
	}
	buf.copyTo(w)
}

// reviewDeadline is the API server's timeout query parameter (it sends the
// webhook's timeoutSeconds as ?timeout=5s), at most and by default 5 s.
func reviewDeadline(r *http.Request) time.Duration {
	d, err := time.ParseDuration(r.URL.Query().Get("timeout"))
	if err != nil || d <= 0 {
		return maxReviewDeadline
	}
	return min(d, maxReviewDeadline)
}

// overloaded answers 503 without an AdmissionReview, so the API server treats
// the call as failed, and logs the stage.
func (h *webhookHandler) overloaded(ctx context.Context, w http.ResponseWriter, stage string, err error) {
	h.unavailable(ctx, w, "injector overloaded, review not answered", stage, err)
}

// invalid answers 400 for a body that is not a JSON object.
func (h *webhookHandler) invalid(ctx context.Context, w http.ResponseWriter) {
	trace.SpanFromContext(ctx).RecordError(errors.New("inject invalid"))
	h.log.LogAttrs(ctx, slog.LevelWarn, "review refused: body is not a JSON object",
		slog.String("stage", "invalid"),
	)
	writeError(w, http.StatusBadRequest, "invalid_review")
}

// refuseShape answers 503 like overloaded, for a review or pod beyond the
// shape bounds, with its own log message: the cause is the review, not load.
func (h *webhookHandler) refuseShape(ctx context.Context, w http.ResponseWriter) {
	h.unavailable(ctx, w, "review refused: pod or review exceeds shape bounds", "shape", errPodShape)
}

func (h *webhookHandler) unavailable(ctx context.Context, w http.ResponseWriter, msg, stage string, err error) {
	trace.SpanFromContext(ctx).RecordError(fmt.Errorf("inject %s", stage))
	h.log.LogAttrs(ctx, slog.LevelWarn, msg,
		slog.String("stage", stage),
		slog.String("error", err.Error()),
	)
	writeError(w, http.StatusServiceUnavailable, "injector_unavailable")
}

// handle mutates the pod in req. A pod beyond the shape bounds, before or
// after injection, is flagged for a 503 instead. The patch writes only the paths the injector changes
// (podPatch), so elements it leaves alone, and fields this binary's API types
// do not know, are never rewritten.
func (h *webhookHandler) handle(ctx context.Context, req admission.Request) (resp admission.Response) {
	// admission.Webhook turns a panic into a denial; the injector never denies.
	defer func() {
		if p := recover(); p != nil {
			resp = h.allowUnchanged(ctx, req, "panic", fmt.Errorf("panic of type %T", p))
		}
	}()
	var pod corev1.Pod
	if err := json.Unmarshal(req.Object.Raw, &pod); err != nil {
		// Decode errors can quote the input; log only their type.
		return h.allowUnchanged(ctx, req, "decode", fmt.Errorf("%T", err))
	}
	// Checked before Mutate too, so Mutate's cost stays bounded.
	if checkShape(&pod, 0) != nil {
		return h.flagShape(ctx, req)
	}
	out, err := h.m.Mutate(&pod)
	if err != nil {
		return h.allowUnchanged(ctx, req, "mutate", err)
	}
	ops, err := podPatch(&pod, out)
	if err != nil {
		return h.allowUnchanged(ctx, req, "patch", err)
	}
	if len(ops) == 0 {
		return admission.Allowed("")
	}
	// The reinvocation sees Mutate's output with the ServiceAccount mount,
	// and a review that much larger: refuse now what it would refuse.
	if checkShape(out, saMountItems) != nil || beyondHeadroom(ctx) {
		return h.flagShape(ctx, req)
	}
	return admission.Patched("", ops...)
}

// beyondHeadroom reports whether the review's pre-scan counts leave less than
// the injection's headroom below the element and quantity bounds. Without
// counts in ctx (handle called directly) it reports false.
func beyondHeadroom(ctx context.Context) bool {
	s, ok := ctx.Value(shapeKey{}).(*reviewShape)
	return ok && (s.elements > maxPodJSONValues-injectElementHeadroom ||
		s.quantities > maxQuantities-injectQuantityHeadroom)
}

// flagShape marks the review for a 503 from serveReview. Without the flag in
// ctx (handle called directly) it admits the pod unchanged with the warning.
func (h *webhookHandler) flagShape(ctx context.Context, req admission.Request) admission.Response {
	if s, ok := ctx.Value(shapeKey{}).(*reviewShape); ok {
		s.refused = true
		return admission.Allowed("")
	}
	return h.allowUnchanged(ctx, req, "shape", errPodShape)
}

// allowUnchanged admits the pod without a patch, with a warning for its
// creator, and logs the failed stage and error with the review's uid and
// namespace only.
func (h *webhookHandler) allowUnchanged(ctx context.Context, req admission.Request, stage string, err error) admission.Response {
	h.logUnchanged(ctx, req.UID, req.Namespace, stage, err)
	return admission.Allowed("").WithWarnings(injectWarning)
}

func (h *webhookHandler) logUnchanged(ctx context.Context, uid types.UID, ns, stage string, err error) {
	trace.SpanFromContext(ctx).RecordError(fmt.Errorf("inject %s failed", stage))
	h.log.LogAttrs(ctx, slog.LevelError, "injector admitted a pod without injection",
		slog.String("uid", string(uid)),
		slog.String("namespace", ns),
		slog.String("stage", stage),
		slog.String("error", err.Error()),
	)
}
