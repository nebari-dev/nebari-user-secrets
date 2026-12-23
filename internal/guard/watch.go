package guard

import (
	"context"
	"errors"
	"fmt"

	"go.opentelemetry.io/otel"
	admissionregistrationv1 "k8s.io/api/admissionregistration/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/cache"
)

// AdmissionWatcher exposes the watched guard objects. Every accessor returns
// ok == false when either object of a pair (or the ConfigMap) is missing.
type AdmissionWatcher interface {
	Policies() (guard, creators *admissionregistrationv1.ValidatingAdmissionPolicy, ok bool)
	Bindings() (guard, creators *admissionregistrationv1.ValidatingAdmissionPolicyBinding, ok bool)
	Creators() (*corev1.ConfigMap, bool)
	Synced() bool
	// Live reads the objects from the API server. A missing object is nil; any
	// other failure is an error. The cached accessors above can be out of date
	// for as long as a watch is broken, so a verdict must rest on this.
	Live(ctx context.Context) (Policies, Bindings, *corev1.ConfigMap, error)
}

// InformerWatcher watches the two policies, the two bindings and the
// user-secrets-creators ConfigMap with one informer each. Every informer uses a
// metadata.name field selector, so a reader role can grant list and watch by
// resourceNames.
type InformerWatcher struct {
	c         kubernetes.Interface
	namespace string
	changed   chan struct{}

	policyGuard, policyCreators   cache.SharedIndexInformer
	bindingGuard, bindingCreators cache.SharedIndexInformer
	configMap                     cache.SharedIndexInformer
}

// NewInformerWatcher builds the informers; call Start to run them.
func NewInformerWatcher(c kubernetes.Interface, namespace string) *InformerWatcher {
	w := &InformerWatcher{c: c, namespace: namespace, changed: make(chan struct{}, 1)}
	policies := c.AdmissionregistrationV1().ValidatingAdmissionPolicies()
	bindings := c.AdmissionregistrationV1().ValidatingAdmissionPolicyBindings()
	cms := c.CoreV1().ConfigMaps(namespace)

	w.policyGuard = w.informer(c, &admissionregistrationv1.ValidatingAdmissionPolicy{}, guardName,
		func(ctx context.Context, o metav1.ListOptions) (runtime.Object, error) { return policies.List(ctx, o) },
		func(ctx context.Context, o metav1.ListOptions) (watch.Interface, error) {
			return policies.Watch(ctx, o)
		})
	w.policyCreators = w.informer(c, &admissionregistrationv1.ValidatingAdmissionPolicy{}, creatorsName,
		func(ctx context.Context, o metav1.ListOptions) (runtime.Object, error) { return policies.List(ctx, o) },
		func(ctx context.Context, o metav1.ListOptions) (watch.Interface, error) {
			return policies.Watch(ctx, o)
		})
	w.bindingGuard = w.informer(c, &admissionregistrationv1.ValidatingAdmissionPolicyBinding{}, guardName,
		func(ctx context.Context, o metav1.ListOptions) (runtime.Object, error) { return bindings.List(ctx, o) },
		func(ctx context.Context, o metav1.ListOptions) (watch.Interface, error) {
			return bindings.Watch(ctx, o)
		})
	w.bindingCreators = w.informer(c, &admissionregistrationv1.ValidatingAdmissionPolicyBinding{}, creatorsName,
		func(ctx context.Context, o metav1.ListOptions) (runtime.Object, error) { return bindings.List(ctx, o) },
		func(ctx context.Context, o metav1.ListOptions) (watch.Interface, error) {
			return bindings.Watch(ctx, o)
		})
	w.configMap = w.informer(c, &corev1.ConfigMap{}, creatorsName,
		func(ctx context.Context, o metav1.ListOptions) (runtime.Object, error) { return cms.List(ctx, o) },
		func(ctx context.Context, o metav1.ListOptions) (watch.Interface, error) { return cms.Watch(ctx, o) })
	return w
}

func (w *InformerWatcher) informer(c kubernetes.Interface, example runtime.Object, name string,
	list func(context.Context, metav1.ListOptions) (runtime.Object, error),
	watchFn func(context.Context, metav1.ListOptions) (watch.Interface, error),
) cache.SharedIndexInformer {
	notify := func() {
		select {
		case w.changed <- struct{}{}:
		default:
		}
	}
	sel := fields.OneTermEqualSelector("metadata.name", name).String()
	lw := &cache.ListWatch{
		ListWithContextFunc: func(ctx context.Context, o metav1.ListOptions) (runtime.Object, error) {
			o.FieldSelector = sel
			return list(ctx, o)
		},
		WatchFuncWithContext: func(ctx context.Context, o metav1.ListOptions) (watch.Interface, error) {
			o.FieldSelector = sel
			return openWatch(notify, func() (watch.Interface, error) { return watchFn(ctx, o) })
		},
	}
	// The wrapper tells the reflector when the client (the fake in tests) cannot
	// stream an initial list, so it falls back to list-then-watch.
	inf := cache.NewSharedIndexInformer(cache.ToListWatcherWithWatchListSemantics(lw, c), example, 0, cache.Indexers{})
	// AddEventHandler fails only on a stopped informer, which these are not yet.
	_, _ = inf.AddEventHandler(cache.ResourceEventHandlerFuncs{
		AddFunc:    func(any) { notify() },
		UpdateFunc: func(_, _ any) { notify() },
		DeleteFunc: func(any) { notify() },
	})
	// A broken watch leaves the cache as it was: ask for an evaluation, which
	// reads the live objects.
	_ = inf.SetWatchErrorHandlerWithContext(func(ctx context.Context, r *cache.Reflector, err error) {
		cache.DefaultWatchErrorHandler(ctx, r, err)
		notify()
	})
	return inf
}

// openWatch opens a watch and calls opened, also when that failed. The reflector
// retries a refused connection and a 429 in a loop, without calling its watch
// error handler (client-go v0.35.0 tools/cache/reflector.go:536-549), and does
// the same for a 429 sent as the first event of a watch that did open.
func openWatch(opened func(), open func() (watch.Interface, error)) (watch.Interface, error) {
	defer opened()
	return open()
}

// Start runs the informers until ctx is done. It returns once they are started,
// not once they are synced; use Synced.
func (w *InformerWatcher) Start(ctx context.Context) {
	_, span := otel.Tracer("nebari-user-secrets").Start(ctx, "guard.Start")
	defer span.End()
	for _, inf := range w.all() {
		go inf.Run(ctx.Done())
	}
}

// Changed signals that a watched object was added, updated or deleted, or that
// a watch failed or was opened again. The
// channel is buffered with capacity 1 and sent to without blocking, so events
// coalesce.
func (w *InformerWatcher) Changed() <-chan struct{} { return w.changed }

// Synced reports whether every informer has completed its initial list.
func (w *InformerWatcher) Synced() bool {
	for _, inf := range w.all() {
		if !inf.HasSynced() {
			return false
		}
	}
	return true
}

func (w *InformerWatcher) all() []cache.SharedIndexInformer {
	return []cache.SharedIndexInformer{w.policyGuard, w.policyCreators, w.bindingGuard, w.bindingCreators, w.configMap}
}

// Live implements AdmissionWatcher.
func (w *InformerWatcher) Live(ctx context.Context) (Policies, Bindings, *corev1.ConfigMap, error) {
	ctx, span := otel.Tracer("nebari-user-secrets").Start(ctx, "guard.Live")
	defer span.End()
	ar := w.c.AdmissionregistrationV1()
	var p Policies
	var b Bindings
	var cm *corev1.ConfigMap
	err := errors.Join(
		getLive(ctx, ar.ValidatingAdmissionPolicies().Get, guardName, &p.Guard),
		getLive(ctx, ar.ValidatingAdmissionPolicies().Get, creatorsName, &p.Creators),
		getLive(ctx, ar.ValidatingAdmissionPolicyBindings().Get, guardName, &b.Guard),
		getLive(ctx, ar.ValidatingAdmissionPolicyBindings().Get, creatorsName, &b.Creators),
		getLive(ctx, w.c.CoreV1().ConfigMaps(w.namespace).Get, creatorsName, &cm),
	)
	if err != nil {
		span.RecordError(err)
		return Policies{}, Bindings{}, nil, err
	}
	return p, b, cm, nil
}

// getLive stores the named object in out, or leaves it nil when there is none.
func getLive[T any](ctx context.Context, get func(context.Context, string, metav1.GetOptions) (*T, error), name string, out **T) error {
	o, err := get(ctx, name, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read %s: %w", name, err)
	}
	*out = o
	return nil
}

// Policies returns deep copies of the two policies.
func (w *InformerWatcher) Policies() (guard, creators *admissionregistrationv1.ValidatingAdmissionPolicy, ok bool) {
	g, gok := get[*admissionregistrationv1.ValidatingAdmissionPolicy](w.policyGuard, guardName)
	c, cok := get[*admissionregistrationv1.ValidatingAdmissionPolicy](w.policyCreators, creatorsName)
	if !gok || !cok {
		return nil, nil, false
	}
	return g.DeepCopy(), c.DeepCopy(), true
}

// Bindings returns deep copies of the two bindings.
func (w *InformerWatcher) Bindings() (guard, creators *admissionregistrationv1.ValidatingAdmissionPolicyBinding, ok bool) {
	g, gok := get[*admissionregistrationv1.ValidatingAdmissionPolicyBinding](w.bindingGuard, guardName)
	c, cok := get[*admissionregistrationv1.ValidatingAdmissionPolicyBinding](w.bindingCreators, creatorsName)
	if !gok || !cok {
		return nil, nil, false
	}
	return g.DeepCopy(), c.DeepCopy(), true
}

// Creators returns a deep copy of the user-secrets-creators ConfigMap.
func (w *InformerWatcher) Creators() (*corev1.ConfigMap, bool) {
	cm, ok := get[*corev1.ConfigMap](w.configMap, w.namespace+"/"+creatorsName)
	if !ok {
		return nil, false
	}
	return cm.DeepCopy(), true
}

func get[T any](inf cache.SharedIndexInformer, key string) (T, bool) {
	var zero T
	obj, exists, err := inf.GetStore().GetByKey(key)
	if err != nil || !exists {
		return zero, false
	}
	t, ok := obj.(T)
	return t, ok
}
