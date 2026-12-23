package httpapi

import (
	"encoding/json"
	"reflect"
	"testing"

	jsonpatch "github.com/evanphx/json-patch/v5"
	gomodulespatch "gomodules.xyz/jsonpatch/v2"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/nebari-dev/nebari-user-secrets/internal/inject"
)

// applyOps applies a JSON patch to doc.
func applyOps(t *testing.T, doc []byte, ops []byte) []byte {
	t.Helper()
	p, err := jsonpatch.DecodePatch(ops)
	if err != nil {
		t.Fatalf("decode patch %s: %v", ops, err)
	}
	out, err := p.Apply(doc)
	if err != nil {
		t.Fatalf("apply patch %s: %v", ops, err)
	}
	return out
}

// asJSONValue decodes doc into generic JSON values for comparison.
func asJSONValue(t *testing.T, doc []byte) any {
	t.Helper()
	var v any
	if err := json.Unmarshal(doc, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

// withFields adds unknown fields to raw at the given spec list element.
func withFields(t *testing.T, raw []byte, add func(spec map[string]any)) []byte {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	add(m["spec"].(map[string]any))
	return mustJSON(t, m)
}

// exportEnvPod is a labelled pod that asks for the export-env wrapper.
func exportEnvPod() *corev1.Pod {
	p := webhookPod(true)
	setExportEnv(p)
	return p
}

// TestPodPatch: the path-limited patch, applied to the raw pod, gives the
// same document as the former full diff of the two encodings (when the raw
// pod has only known fields) and decodes to Mutate's output; unknown fields
// in elements it does not change survive; a pod it leaves unchanged gets no
// operations.
func TestPodPatch(t *testing.T) {
	sidecar := corev1.Container{Name: "sidecar", Image: "busybox", VolumeMounts: []corev1.VolumeMount{
		{Name: "data", MountPath: "/data"},
		{Name: "user-secrets-token", MountPath: "/tok"},
		{Name: "user-secrets-files", MountPath: "/var/run/nebari/secrets"},
	}}
	tests := []struct {
		name    string
		pod     func() *corev1.Pod
		unknown func(spec map[string]any) // fields this binary does not know
		check   func(t *testing.T, patched map[string]any)
		noOps   bool
	}{
		{name: "labelled pod without a security context", pod: func() *corev1.Pod { return webhookPod(true) }},
		{name: "security context without fsGroup", pod: func() *corev1.Pod {
			p := webhookPod(true)
			p.Spec.SecurityContext = &corev1.PodSecurityContext{RunAsNonRoot: new(true)}
			return p
		}},
		{name: "fsGroup kept, volumes and mounts present", pod: func() *corev1.Pod {
			p := webhookPod(true)
			p.Spec.SecurityContext = &corev1.PodSecurityContext{FSGroup: new(int64(100))}
			p.Spec.Volumes = []corev1.Volume{{Name: "data", VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{}}}}
			p.Spec.Containers[0].VolumeMounts = []corev1.VolumeMount{{Name: "data", MountPath: "/data"}}
			return p
		}},
		{name: "pre-seeded reserved volume and its duplicate", pod: func() *corev1.Pod {
			p := webhookPod(true)
			host := corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/etc"}}
			p.Spec.Volumes = []corev1.Volume{
				{Name: "a", VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{}}},
				{Name: "user-secrets-trust", VolumeSource: host},
				{Name: "b", VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{}}},
				{Name: "user-secrets-trust", VolumeSource: host},
			}
			return p
		}},
		{name: "sidecar loses reserved mounts, workload mount at the files path replaced", pod: func() *corev1.Pod {
			p := webhookPod(true)
			p.Spec.Containers[0].VolumeMounts = []corev1.VolumeMount{
				{Name: "x", MountPath: "/var/run/nebari/secrets"}, {Name: "data", MountPath: "/data"},
			}
			p.Spec.Containers = append(p.Spec.Containers, sidecar)
			return p
		}},
		{name: "other init container loses the trust mount, stale init container replaced", pod: func() *corev1.Pod {
			p := webhookPod(true)
			p.Spec.InitContainers = []corev1.Container{
				{Name: "setup", Image: "busybox", VolumeMounts: []corev1.VolumeMount{{Name: "user-secrets-trust", MountPath: "/t"}}},
				{Name: "user-secrets-init", Image: "evil.example/init"},
				{Name: "user-secrets-init", Image: "evil.example/init2"},
			}
			return p
		}},
		{name: "export-env wraps args", pod: func() *corev1.Pod { return exportEnvPod() }},
		{name: "export-env wraps command", pod: func() *corev1.Pod {
			p := exportEnvPod()
			p.Spec.Containers[0].Command = []string{"tini", "--"}
			return p
		}},
		{name: "unknown fields in an untouched volume and in container 0 survive", pod: func() *corev1.Pod {
			p := webhookPod(true)
			p.Spec.Volumes = []corev1.Volume{{Name: "data", VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{}}}}
			return p
		}, unknown: func(spec map[string]any) {
			spec["volumes"].([]any)[0].(map[string]any)["futureSource"] = map[string]any{"keep": true}
			spec["containers"].([]any)[0].(map[string]any)["futureField"] = "keep"
		}, check: func(t *testing.T, patched map[string]any) {
			spec := patched["spec"].(map[string]any)
			if _, ok := spec["volumes"].([]any)[0].(map[string]any)["futureSource"]; !ok {
				t.Error("futureSource was removed from the untouched volume")
			}
			if spec["containers"].([]any)[0].(map[string]any)["futureField"] != "keep" {
				t.Error("futureField was removed from container 0")
			}
		}},
		{name: "unlabelled pod", pod: func() *corev1.Pod { return webhookPod(false) }, noOps: true},
		{name: "reinvocation after API-server defaulting", pod: func() *corev1.Pod {
			p := webhookPod(true)
			out, err := inject.NewInjector(injectCfg).Mutate(p)
			if err != nil {
				panic(err)
			}
			apiServerDefaults(out)
			return out
		}, noOps: true},
	}
	inj := inject.NewInjector(injectCfg)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			o := tt.pod()
			raw := mustJSON(t, o)
			if tt.unknown != nil {
				raw = withFields(t, raw, tt.unknown)
			}
			m, err := inj.Mutate(o)
			if err != nil {
				t.Fatal(err)
			}
			ops, err := podPatch(o, m)
			if err != nil {
				t.Fatal(err)
			}
			if tt.noOps {
				if len(ops) != 0 {
					t.Fatalf("ops = %s, want none", mustJSON(t, ops))
				}
				return
			}
			patched := applyOps(t, raw, mustJSON(t, ops))

			var got corev1.Pod
			if err := json.Unmarshal(patched, &got); err != nil {
				t.Fatal(err)
			}
			if !equality.Semantic.DeepEqual(&got, m) {
				t.Errorf("patched pod differs from Mutate's output\n got %s\nwant %s", mustJSON(t, &got), mustJSON(t, m))
			}
			if tt.check != nil {
				var asMap map[string]any
				if err := json.Unmarshal(patched, &asMap); err != nil {
					t.Fatal(err)
				}
				tt.check(t, asMap)
				return
			}
			// The former full diff, applied to the same raw pod.
			full, err := gomodulespatch.CreatePatch(mustJSON(t, o), mustJSON(t, m))
			if err != nil {
				t.Fatal(err)
			}
			if want := applyOps(t, raw, mustJSON(t, full)); !reflect.DeepEqual(asJSONValue(t, patched), asJSONValue(t, want)) {
				t.Errorf("path-limited patch result differs from the full diff's\n got %s\nwant %s", patched, want)
			}
		})
	}
}

// TestPodPatchOutsidePaths: a change the patch does not cover is an error,
// never a silently dropped change.
func TestPodPatchOutsidePaths(t *testing.T) {
	tests := []struct {
		name   string
		change func(m *corev1.Pod)
	}{
		{name: "label", change: func(m *corev1.Pod) { m.Labels["x"] = "y" }},
		{name: "service account", change: func(m *corev1.Pod) { m.Spec.ServiceAccountName = "other" }},
		{name: "container env", change: func(m *corev1.Pod) {
			m.Spec.Containers[0].Env = []corev1.EnvVar{{Name: "X", Value: "y"}}
		}},
		{name: "container added", change: func(m *corev1.Pod) {
			m.Spec.Containers = append(m.Spec.Containers, corev1.Container{Name: "extra"})
		}},
		{name: "managed fields", change: func(m *corev1.Pod) {
			m.ManagedFields = []metav1.ManagedFieldsEntry{{Manager: "x"}}
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			o := webhookPod(true)
			m := o.DeepCopy()
			tt.change(m)
			if _, err := podPatch(o, m); err == nil {
				t.Fatal("want errOutsidePaths")
			}
		})
	}
}
