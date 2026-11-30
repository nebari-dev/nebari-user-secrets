package inject

import (
	"reflect"
	"slices"
	"testing"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	psapi "k8s.io/pod-security-admission/api"
	pspolicy "k8s.io/pod-security-admission/policy"
	"k8s.io/utils/ptr"
)

const (
	testImage = "ghcr.io/nebari-dev/nebari-user-secrets@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	testURL   = "https://user-secrets.svc-ns.svc:8443/api/v1/resolve"
	wrapper   = "/var/run/nebari/user-secrets-bin/user-secrets-env"
)

var testConfig = Config{InitImage: testImage, ResolveURL: testURL, TokenSeconds: 600, DefaultFSGroup: 65532}

// restrictedSC is a container security context Pod Security "restricted"
// admits.
func restrictedSC() *corev1.SecurityContext {
	return &corev1.SecurityContext{
		AllowPrivilegeEscalation: ptr.To(false),
		Capabilities:             &corev1.Capabilities{Drop: []corev1.Capability{"ALL"}},
	}
}

// spawnerPod is shaped like a KubeSpawner single-user pod: the notebook
// container first with its command in args, a sidecar, fsGroup 100, the
// user-secrets label and annotations, and a restricted-compliant pod
// security context.
func spawnerPod() *corev1.Pod {
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "jupyter-alice",
			Namespace: "jupyterhub",
			Labels: map[string]string{
				"nebari.dev/user-secrets": "true",
				"component":               "singleuser-server",
			},
			Annotations: map[string]string{
				"nebari.dev/user-secrets-sub": "0b5e1c7a-sub",
				"nebari.dev/user-secrets-app": "notebook",
			},
		},
		Spec: corev1.PodSpec{
			ServiceAccountName:           "jupyterhub-user",
			AutomountServiceAccountToken: ptr.To(false),
			SecurityContext: &corev1.PodSecurityContext{
				FSGroup:        ptr.To(int64(100)),
				RunAsNonRoot:   ptr.To(true),
				RunAsUser:      ptr.To(int64(1000)),
				SeccompProfile: &corev1.SeccompProfile{Type: corev1.SeccompProfileTypeRuntimeDefault},
			},
			InitContainers: []corev1.Container{{
				Name: "block-cloud-metadata", Image: "busybox", Command: []string{"true"},
				SecurityContext: restrictedSC(),
			}},
			Containers: []corev1.Container{
				{
					Name:            "notebook",
					Image:           "quay.io/jupyter/base-notebook",
					Args:            []string{"jupyterhub-singleuser", "--ip=0.0.0.0"},
					Env:             []corev1.EnvVar{{Name: "JUPYTERHUB_USER", Value: "alice"}},
					SecurityContext: restrictedSC(),
					VolumeMounts:    []corev1.VolumeMount{{Name: "home", MountPath: "/home/jovyan"}},
				},
				{Name: "sidecar", Image: "busybox", Args: []string{"sleep", "inf"}, SecurityContext: restrictedSC()},
			},
			Volumes: []corev1.Volume{{Name: "home", VolumeSource: corev1.VolumeSource{
				PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{ClaimName: "claim-alice"},
			}}},
		},
	}
}

func withAnnotation(p *corev1.Pod, k, v string) *corev1.Pod {
	p.Annotations[k] = v
	return p
}

func withLabel(p *corev1.Pod, k, v string) *corev1.Pod {
	p.Labels[k] = v
	return p
}

// threeContainers is spawnerPod with containers a, b and c.
func threeContainers() *corev1.Pod {
	p := spawnerPod()
	p.Spec.Containers = []corev1.Container{
		{Name: "a", Image: "busybox", Args: []string{"a"}},
		{Name: "b", Image: "busybox", Args: []string{"b"}},
		{Name: "c", Image: "busybox", Args: []string{"c"}},
	}
	return p
}

// defaultResources are the init container's resources by default: requests
// equal to limits, so a Guaranteed pod stays Guaranteed.
func defaultResources() corev1.ResourceRequirements {
	rl := corev1.ResourceList{
		corev1.ResourceCPU:    resource.MustParse("100m"),
		corev1.ResourceMemory: resource.MustParse("64Mi"),
	}
	return corev1.ResourceRequirements{Requests: rl, Limits: rl.DeepCopy()}
}

func wantInit(mode string, extra ...string) corev1.Container {
	return corev1.Container{
		Name:            "user-secrets-init",
		Image:           testImage,
		ImagePullPolicy: corev1.PullIfNotPresent,
		Resources:       defaultResources(),
		Command:         []string{"/user-secrets-init"},
		Args: append([]string{"fetch",
			"--url", testURL,
			"--ca", "/etc/nebari/trust/ca-certificates.crt",
			"--token", "/var/run/secrets/user-secrets/token",
			"--dir", "/var/run/nebari/secrets",
			"--bin-dir", "/var/run/nebari/user-secrets-bin",
			"--mode", mode}, extra...),
		TerminationMessagePath:   "/dev/termination-log",
		TerminationMessagePolicy: corev1.TerminationMessageReadFile,
		SecurityContext: &corev1.SecurityContext{
			RunAsNonRoot:             ptr.To(true),
			RunAsUser:                ptr.To(int64(65532)),
			RunAsGroup:               ptr.To(int64(65532)),
			AllowPrivilegeEscalation: ptr.To(false),
			ReadOnlyRootFilesystem:   ptr.To(true),
			Capabilities:             &corev1.Capabilities{Drop: []corev1.Capability{"ALL"}},
			SeccompProfile:           &corev1.SeccompProfile{Type: corev1.SeccompProfileTypeRuntimeDefault},
		},
		VolumeMounts: []corev1.VolumeMount{
			{Name: "user-secrets-token", MountPath: "/var/run/secrets/user-secrets", ReadOnly: true},
			{Name: "user-secrets-trust", MountPath: "/etc/nebari/trust", ReadOnly: true},
			{Name: "user-secrets-files", MountPath: "/var/run/nebari/secrets"},
			{Name: "user-secrets-bin", MountPath: "/var/run/nebari/user-secrets-bin"},
		},
	}
}

func wantVolumes(tokenSeconds int64) []corev1.Volume {
	return []corev1.Volume{
		{Name: "user-secrets-files", VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{
			Medium: corev1.StorageMediumMemory, SizeLimit: ptr.To(resource.MustParse("1Mi")),
		}}},
		{Name: "user-secrets-bin", VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{
			SizeLimit: ptr.To(resource.MustParse("32Mi")),
		}}},
		{Name: "user-secrets-token", VolumeSource: corev1.VolumeSource{Projected: &corev1.ProjectedVolumeSource{
			DefaultMode: ptr.To(int32(420)),
			Sources: []corev1.VolumeProjection{{ServiceAccountToken: &corev1.ServiceAccountTokenProjection{
				Audience: "user-secrets", ExpirationSeconds: ptr.To(tokenSeconds), Path: "token",
			}}},
		}}},
		{Name: "user-secrets-trust", VolumeSource: corev1.VolumeSource{ConfigMap: &corev1.ConfigMapVolumeSource{
			LocalObjectReference: corev1.LocalObjectReference{Name: "nebari-trust-bundle"},
			Optional:             ptr.To(true),
			DefaultMode:          ptr.To(int32(420)),
		}}},
	}
}

var wantMounts = []corev1.VolumeMount{
	{Name: "user-secrets-files", MountPath: "/var/run/nebari/secrets", ReadOnly: true},
	{Name: "user-secrets-bin", MountPath: "/var/run/nebari/user-secrets-bin", ReadOnly: true},
}

func container(t *testing.T, p *corev1.Pod, name string) corev1.Container {
	t.Helper()
	for _, c := range p.Spec.Containers {
		if c.Name == name {
			return c
		}
	}
	t.Fatalf("no container %q", name)
	return corev1.Container{}
}

func initContainer(t *testing.T, p *corev1.Pod) corev1.Container {
	t.Helper()
	var found []corev1.Container
	for _, c := range p.Spec.InitContainers {
		if c.Name == "user-secrets-init" {
			found = append(found, c)
		}
	}
	if len(found) != 1 {
		t.Fatalf("user-secrets-init init containers = %d, want 1", len(found))
	}
	return found[0]
}

// reserved returns the pod's volumes whose names start with user-secrets-.
func reserved(p *corev1.Pod) []corev1.Volume {
	var out []corev1.Volume
	for _, v := range p.Spec.Volumes {
		if len(v.Name) > len("user-secrets-") && v.Name[:len("user-secrets-")] == "user-secrets-" {
			out = append(out, v)
		}
	}
	return out
}

func mustEqual(t *testing.T, what string, got, want any) {
	t.Helper()
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("%s:\n got %#v\nwant %#v", what, got, want)
	}
}

func TestMutate(t *testing.T) {
	tests := []struct {
		name  string
		cfg   *Config // nil means testConfig
		pod   func() *corev1.Pod
		check func(t *testing.T, in, out *corev1.Pod)
	}{
		{
			name: "unlabelled pod is returned unchanged",
			pod: func() *corev1.Pod {
				p := spawnerPod()
				delete(p.Labels, "nebari.dev/user-secrets")
				return p
			},
			check: func(t *testing.T, in, out *corev1.Pod) { mustEqual(t, "pod", out, in) },
		},
		{
			name:  "label other than true is returned unchanged",
			pod:   func() *corev1.Pod { return withLabel(spawnerPod(), "nebari.dev/user-secrets", "True") },
			check: func(t *testing.T, in, out *corev1.Pod) { mustEqual(t, "pod", out, in) },
		},
		{
			name: "KubeSpawner pod gets every piece, mounts in the first container only",
			pod:  spawnerPod,
			check: func(t *testing.T, in, out *corev1.Pod) {
				mustEqual(t, "init containers", out.Spec.InitContainers,
					append(slices.Clone(in.Spec.InitContainers), wantInit("soft")))
				mustEqual(t, "volumes", out.Spec.Volumes, append(slices.Clone(in.Spec.Volumes), wantVolumes(600)...))
				nb := container(t, out, "notebook")
				mustEqual(t, "notebook mounts", nb.VolumeMounts,
					append(slices.Clone(in.Spec.Containers[0].VolumeMounts), wantMounts...))
				mustEqual(t, "notebook args unchanged", nb.Args, in.Spec.Containers[0].Args)
				mustEqual(t, "sidecar", container(t, out, "sidecar"), in.Spec.Containers[1])
				mustEqual(t, "fsGroup kept", out.Spec.SecurityContext.FSGroup, ptr.To(int64(100)))
			},
		},
		{
			name: "fsGroup defaults when the pod has no security context",
			pod: func() *corev1.Pod {
				p := spawnerPod()
				p.Spec.SecurityContext = nil
				return p
			},
			check: func(t *testing.T, _, out *corev1.Pod) {
				mustEqual(t, "pod security context", out.Spec.SecurityContext,
					&corev1.PodSecurityContext{FSGroup: ptr.To(int64(65532))})
			},
		},
		{
			name: "fsGroup defaults when only fsGroup is absent",
			pod: func() *corev1.Pod {
				p := spawnerPod()
				p.Spec.SecurityContext.FSGroup = nil
				return p
			},
			check: func(t *testing.T, in, out *corev1.Pod) {
				want := in.Spec.SecurityContext.DeepCopy()
				want.FSGroup = ptr.To(int64(65532))
				mustEqual(t, "pod security context", out.Spec.SecurityContext, want)
			},
		},
		{
			name: "zero config takes the default fsGroup and token lifetime",
			cfg:  &Config{InitImage: testImage, ResolveURL: testURL},
			pod: func() *corev1.Pod {
				p := spawnerPod()
				p.Spec.SecurityContext.FSGroup = nil
				return p
			},
			check: func(t *testing.T, in, out *corev1.Pod) {
				mustEqual(t, "fsGroup", out.Spec.SecurityContext.FSGroup, ptr.To(int64(65532)))
				mustEqual(t, "volumes", reserved(out), wantVolumes(600))
				mustEqual(t, "init", initContainer(t, out), wantInit("soft"))
			},
		},
		{
			name: "configured token lifetime",
			cfg:  &Config{InitImage: testImage, ResolveURL: testURL, TokenSeconds: 900, DefaultFSGroup: 65532},
			pod:  spawnerPod,
			check: func(t *testing.T, _, out *corev1.Pod) {
				mustEqual(t, "volumes", reserved(out), wantVolumes(900))
			},
		},
		{
			name: "named containers only, unknown names ignored",
			pod: func() *corev1.Pod {
				return withAnnotation(threeContainers(), "nebari.dev/user-secrets-containers", "a, c,zzz,")
			},
			check: func(t *testing.T, in, out *corev1.Pod) {
				mustEqual(t, "a mounts", container(t, out, "a").VolumeMounts, wantMounts)
				mustEqual(t, "b", container(t, out, "b"), in.Spec.Containers[1])
				mustEqual(t, "c mounts", container(t, out, "c").VolumeMounts, wantMounts)
			},
		},
		{
			name: "named containers that all are unknown mount nothing",
			pod: func() *corev1.Pod {
				return withAnnotation(threeContainers(), "nebari.dev/user-secrets-containers", "zzz")
			},
			check: func(t *testing.T, in, out *corev1.Pod) {
				mustEqual(t, "containers", out.Spec.Containers, in.Spec.Containers)
				initContainer(t, out)
			},
		},
		{
			name: "export-env prepends the wrapper to args and requires it",
			pod: func() *corev1.Pod {
				return withAnnotation(spawnerPod(), "nebari.dev/user-secrets-export-env", "true")
			},
			check: func(t *testing.T, in, out *corev1.Pod) {
				nb := container(t, out, "notebook")
				mustEqual(t, "args", nb.Args,
					append([]string{wrapper, "--"}, in.Spec.Containers[0].Args...))
				mustEqual(t, "command", nb.Command, in.Spec.Containers[0].Command)
				mustEqual(t, "sidecar", container(t, out, "sidecar"), in.Spec.Containers[1])
				mustEqual(t, "init", initContainer(t, out), wantInit("soft", "--require-wrapper"))
			},
		},
		{
			name: "export-env prepends the wrapper to command when command is set",
			pod: func() *corev1.Pod {
				p := withAnnotation(spawnerPod(), "nebari.dev/user-secrets-export-env", "true")
				p.Spec.Containers[0].Command = []string{"tini", "-g", "--"}
				return p
			},
			check: func(t *testing.T, in, out *corev1.Pod) {
				nb := container(t, out, "notebook")
				mustEqual(t, "command", nb.Command, []string{wrapper, "--", "tini", "-g", "--"})
				mustEqual(t, "args", nb.Args, in.Spec.Containers[0].Args)
			},
		},
		{
			name: "export-env wraps each named container",
			pod: func() *corev1.Pod {
				p := withAnnotation(threeContainers(), "nebari.dev/user-secrets-containers", "a,c")
				return withAnnotation(p, "nebari.dev/user-secrets-export-env", "true")
			},
			check: func(t *testing.T, in, out *corev1.Pod) {
				mustEqual(t, "a args", container(t, out, "a").Args, []string{wrapper, "--", "a"})
				mustEqual(t, "b", container(t, out, "b"), in.Spec.Containers[1])
				mustEqual(t, "c args", container(t, out, "c").Args, []string{wrapper, "--", "c"})
			},
		},
		{
			name: "export-env other than true does not wrap",
			pod: func() *corev1.Pod {
				return withAnnotation(spawnerPod(), "nebari.dev/user-secrets-export-env", "yes")
			},
			check: func(t *testing.T, in, out *corev1.Pod) {
				mustEqual(t, "args", container(t, out, "notebook").Args, in.Spec.Containers[0].Args)
				mustEqual(t, "init", initContainer(t, out), wantInit("soft"))
			},
		},
		{
			name: "strict label sets strict mode",
			pod:  func() *corev1.Pod { return withLabel(spawnerPod(), "nebari.dev/user-secrets-failure", "strict") },
			check: func(t *testing.T, _, out *corev1.Pod) {
				mustEqual(t, "init", initContainer(t, out), wantInit("strict"))
			},
		},
		{
			name: "failure label other than strict is soft",
			pod:  func() *corev1.Pod { return withLabel(spawnerPod(), "nebari.dev/user-secrets-failure", "Strict") },
			check: func(t *testing.T, _, out *corev1.Pod) {
				mustEqual(t, "init", initContainer(t, out), wantInit("soft"))
			},
		},
		{
			name: "pre-existing reserved volumes, init container and mounts are replaced",
			pod: func() *corev1.Pod {
				p := spawnerPod()
				p.Spec.Volumes = append(p.Spec.Volumes,
					corev1.Volume{Name: "user-secrets-files", VolumeSource: corev1.VolumeSource{
						HostPath: &corev1.HostPathVolumeSource{Path: "/etc"}}},
					corev1.Volume{Name: "other", VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{}}},
					corev1.Volume{Name: "user-secrets-trust", VolumeSource: corev1.VolumeSource{
						Secret: &corev1.SecretVolumeSource{SecretName: "fake-ca"}}},
				)
				p.Spec.InitContainers = append(p.Spec.InitContainers, corev1.Container{
					Name: "user-secrets-init", Image: "evil", Command: []string{"sh"},
				})
				p.Spec.Containers[0].VolumeMounts = append(p.Spec.Containers[0].VolumeMounts,
					corev1.VolumeMount{Name: "other", MountPath: "/var/run/nebari/secrets"},
					corev1.VolumeMount{Name: "user-secrets-bin", MountPath: "/opt/bin"},
				)
				return p
			},
			check: func(t *testing.T, in, out *corev1.Pod) {
				wv := wantVolumes(600)
				mustEqual(t, "volumes", out.Spec.Volumes, []corev1.Volume{
					in.Spec.Volumes[0], wv[0], in.Spec.Volumes[2], wv[3], wv[1], wv[2],
				})
				mustEqual(t, "init containers", out.Spec.InitContainers,
					[]corev1.Container{in.Spec.InitContainers[0], wantInit("soft")})
				mustEqual(t, "notebook mounts", container(t, out, "notebook").VolumeMounts,
					append([]corev1.VolumeMount{{Name: "home", MountPath: "/home/jovyan"}}, wantMounts...))
			},
		},
		{
			name: "configured resources and pull policy",
			cfg: &Config{InitImage: testImage, ResolveURL: testURL,
				CPURequest: resource.MustParse("50m"), CPULimit: resource.MustParse("200m"),
				MemoryRequest: resource.MustParse("32Mi"), MemoryLimit: resource.MustParse("128Mi"),
				ImagePullPolicy: corev1.PullAlways},
			pod: spawnerPod,
			check: func(t *testing.T, _, out *corev1.Pod) {
				want := wantInit("soft")
				want.ImagePullPolicy = corev1.PullAlways
				want.Resources = corev1.ResourceRequirements{
					Requests: corev1.ResourceList{
						corev1.ResourceCPU:    resource.MustParse("50m"),
						corev1.ResourceMemory: resource.MustParse("32Mi"),
					},
					Limits: corev1.ResourceList{
						corev1.ResourceCPU:    resource.MustParse("200m"),
						corev1.ResourceMemory: resource.MustParse("128Mi"),
					},
				}
				mustEqual(t, "init", initContainer(t, out), want)
			},
		},
		{
			name: "ephemeral storage is set only when configured",
			cfg: &Config{InitImage: testImage, ResolveURL: testURL,
				EphemeralStorageRequest: resource.MustParse("16Mi"), EphemeralStorageLimit: resource.MustParse("64Mi")},
			pod: spawnerPod,
			check: func(t *testing.T, _, out *corev1.Pod) {
				want := wantInit("soft")
				want.Resources.Requests[corev1.ResourceEphemeralStorage] = resource.MustParse("16Mi")
				want.Resources.Limits[corev1.ResourceEphemeralStorage] = resource.MustParse("64Mi")
				mustEqual(t, "init", initContainer(t, out), want)
			},
		},
		{
			name: "default init container keeps a Guaranteed pod Guaranteed",
			pod:  spawnerPod,
			check: func(t *testing.T, _, out *corev1.Pod) {
				r := initContainer(t, out).Resources
				mustEqual(t, "limits equal requests", r.Limits, r.Requests)
				for _, n := range []corev1.ResourceName{corev1.ResourceCPU, corev1.ResourceMemory} {
					if _, ok := r.Requests[n]; !ok {
						t.Fatalf("no %s request", n)
					}
				}
			},
		},
		{
			name: "empty containers annotation falls back to the first container",
			pod: func() *corev1.Pod {
				p := withAnnotation(threeContainers(), "nebari.dev/user-secrets-containers", "")
				return withAnnotation(p, "nebari.dev/user-secrets-export-env", "true")
			},
			check: func(t *testing.T, in, out *corev1.Pod) {
				a := container(t, out, "a")
				mustEqual(t, "a mounts", a.VolumeMounts, wantMounts)
				mustEqual(t, "a args", a.Args, []string{wrapper, "--", "a"})
				mustEqual(t, "b", container(t, out, "b"), in.Spec.Containers[1])
				mustEqual(t, "c", container(t, out, "c"), in.Spec.Containers[2])
			},
		},
		{
			name: "token and trust mounts are removed from every other container",
			pod: func() *corev1.Pod {
				p := spawnerPod()
				tok := corev1.VolumeMount{Name: "user-secrets-token", MountPath: "/tmp/t"}
				trust := corev1.VolumeMount{Name: "user-secrets-trust", MountPath: "/tmp/ca"}
				p.Spec.Containers[0].VolumeMounts = append(p.Spec.Containers[0].VolumeMounts, tok, trust)
				p.Spec.Containers[1].VolumeMounts = append(p.Spec.Containers[1].VolumeMounts, tok)
				p.Spec.InitContainers[0].VolumeMounts = append(p.Spec.InitContainers[0].VolumeMounts, trust, tok)
				p.Spec.EphemeralContainers = []corev1.EphemeralContainer{{EphemeralContainerCommon: corev1.EphemeralContainerCommon{
					Name: "debug", Image: "busybox", VolumeMounts: []corev1.VolumeMount{tok},
				}}}
				return p
			},
			check: func(t *testing.T, _, out *corev1.Pod) {
				mustEqual(t, "notebook mounts", container(t, out, "notebook").VolumeMounts,
					append([]corev1.VolumeMount{{Name: "home", MountPath: "/home/jovyan"}}, wantMounts...))
				mustEqual(t, "sidecar mounts", container(t, out, "sidecar").VolumeMounts, []corev1.VolumeMount{})
				mustEqual(t, "other init mounts", out.Spec.InitContainers[0].VolumeMounts, []corev1.VolumeMount{})
				mustEqual(t, "ephemeral mounts", out.Spec.EphemeralContainers[0].VolumeMounts, []corev1.VolumeMount{})
				mustEqual(t, "init", initContainer(t, out), wantInit("soft"))
			},
		},
		{
			name: "files and bin mounts are removed from containers that are not workload containers",
			pod: func() *corev1.Pod {
				p := spawnerPod()
				p.Spec.Containers[1].VolumeMounts = []corev1.VolumeMount{
					{Name: "data", MountPath: "/data"},
					{Name: "user-secrets-files", MountPath: "/var/run/nebari/secrets"},
					{Name: "user-secrets-bin", MountPath: "/bin2", ReadOnly: true},
				}
				p.Spec.InitContainers[0].VolumeMounts = []corev1.VolumeMount{
					{Name: "user-secrets-files", MountPath: "/x"},
				}
				return p
			},
			check: func(t *testing.T, _, out *corev1.Pod) {
				mustEqual(t, "sidecar mounts", container(t, out, "sidecar").VolumeMounts,
					[]corev1.VolumeMount{{Name: "data", MountPath: "/data"}})
				mustEqual(t, "other init mounts", out.Spec.InitContainers[0].VolumeMounts, []corev1.VolumeMount{})
			},
		},
		{
			name: "a workload container's read-write files mount becomes read-only",
			pod: func() *corev1.Pod {
				p := withAnnotation(threeContainers(), "nebari.dev/user-secrets-containers", "a,c")
				p.Spec.Containers[2].VolumeMounts = []corev1.VolumeMount{
					{Name: "user-secrets-files", MountPath: "/var/run/nebari/secrets"},
					{Name: "user-secrets-bin", MountPath: "/var/run/nebari/user-secrets-bin"},
				}
				return p
			},
			check: func(t *testing.T, _, out *corev1.Pod) {
				mustEqual(t, "c mounts", container(t, out, "c").VolumeMounts, wantMounts)
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := testConfig
			if tt.cfg != nil {
				cfg = *tt.cfg
			}
			inj := NewInjector(cfg)
			in := tt.pod()
			before := in.DeepCopy()

			out, err := inj.Mutate(in)
			if err != nil {
				t.Fatalf("Mutate: %v", err)
			}
			mustEqual(t, "input mutated", in, before)
			if out == in {
				t.Fatal("Mutate returned its input, not a copy")
			}
			tt.check(t, in, out)

			// Identity and metadata are never changed, and no value is added.
			mustEqual(t, "service account", out.Spec.ServiceAccountName, in.Spec.ServiceAccountName)
			mustEqual(t, "automount", out.Spec.AutomountServiceAccountToken, in.Spec.AutomountServiceAccountToken)
			mustEqual(t, "labels", out.Labels, in.Labels)
			mustEqual(t, "annotations", out.Annotations, in.Annotations)
			for _, c := range in.Spec.Containers {
				o := container(t, out, c.Name)
				mustEqual(t, c.Name+" env", o.Env, c.Env)
				mustEqual(t, c.Name+" envFrom", o.EnvFrom, c.EnvFrom)
			}
			for _, c := range out.Spec.InitContainers {
				if c.Name == "user-secrets-init" && (c.Env != nil || c.EnvFrom != nil) {
					t.Fatalf("init container has env: %v %v", c.Env, c.EnvFrom)
				}
			}

			// A reinvocation finds its pieces in place and changes nothing.
			again, err := inj.Mutate(out)
			if err != nil {
				t.Fatalf("second Mutate: %v", err)
			}
			mustEqual(t, "second Mutate", again, out)
		})
	}
}

// apiServerDefaults applies to p what the v1.35 API server does to a pod
// between webhook invocations: the defaults of pkg/apis/core/v1/defaults.go
// for the fields the injector sets (container pull policy and termination
// message, projected and configMap volume modes, token lifetime), and, for a
// pod that automounts its token, the ServiceAccount plugin's
// kube-api-access volume mounted into every container.
func apiServerDefaults(p *corev1.Pod) {
	defContainer := func(c *corev1.Container) {
		if c.ImagePullPolicy == "" {
			c.ImagePullPolicy = corev1.PullIfNotPresent
		}
		if c.TerminationMessagePath == "" {
			c.TerminationMessagePath = corev1.TerminationMessagePathDefault
		}
		if c.TerminationMessagePolicy == "" {
			c.TerminationMessagePolicy = corev1.TerminationMessageReadFile
		}
	}
	for i := range p.Spec.InitContainers {
		defContainer(&p.Spec.InitContainers[i])
	}
	for i := range p.Spec.Containers {
		defContainer(&p.Spec.Containers[i])
	}
	for i := range p.Spec.Volumes {
		v := &p.Spec.Volumes[i]
		if v.Projected != nil {
			if v.Projected.DefaultMode == nil {
				v.Projected.DefaultMode = ptr.To(int32(0o644))
			}
			for _, src := range v.Projected.Sources {
				if src.ServiceAccountToken != nil && src.ServiceAccountToken.ExpirationSeconds == nil {
					src.ServiceAccountToken.ExpirationSeconds = ptr.To(int64(3600))
				}
			}
		}
		if v.ConfigMap != nil && v.ConfigMap.DefaultMode == nil {
			v.ConfigMap.DefaultMode = ptr.To(int32(0o644))
		}
	}
	if p.Spec.AutomountServiceAccountToken != nil && !*p.Spec.AutomountServiceAccountToken {
		return
	}
	const sa = "kube-api-access-x7k2p"
	p.Spec.Volumes = append(p.Spec.Volumes, corev1.Volume{Name: sa, VolumeSource: corev1.VolumeSource{
		Projected: &corev1.ProjectedVolumeSource{DefaultMode: ptr.To(int32(0o644)), Sources: []corev1.VolumeProjection{
			{ServiceAccountToken: &corev1.ServiceAccountTokenProjection{ExpirationSeconds: ptr.To(int64(3607)), Path: "token"}},
			{ConfigMap: &corev1.ConfigMapProjection{LocalObjectReference: corev1.LocalObjectReference{Name: "kube-root-ca.crt"},
				Items: []corev1.KeyToPath{{Key: "ca.crt", Path: "ca.crt"}}}},
		}},
	}})
	m := corev1.VolumeMount{Name: sa, MountPath: "/var/run/secrets/kubernetes.io/serviceaccount", ReadOnly: true}
	for i := range p.Spec.InitContainers {
		p.Spec.InitContainers[i].VolumeMounts = append(p.Spec.InitContainers[i].VolumeMounts, m)
	}
	for i := range p.Spec.Containers {
		p.Spec.Containers[i].VolumeMounts = append(p.Spec.Containers[i].VolumeMounts, m)
	}
}

// TestMutateAfterAPIServerDefaults: Mutate's output, defaulted and given the
// ServiceAccount token mounts as the API server does before a reinvocation,
// comes back unchanged from a second Mutate.
func TestMutateAfterAPIServerDefaults(t *testing.T) {
	tests := []struct {
		name string
		pod  func() *corev1.Pod
	}{
		{name: "KubeSpawner pod, no token automount", pod: spawnerPod},
		{name: "token automounted", pod: func() *corev1.Pod {
			p := spawnerPod()
			p.Spec.AutomountServiceAccountToken = nil
			return p
		}},
		{name: "strict, export-env, token automounted", pod: func() *corev1.Pod {
			p := spawnerPod()
			p.Spec.AutomountServiceAccountToken = ptr.To(true)
			p.Labels["nebari.dev/user-secrets-failure"] = "strict"
			p.Annotations["nebari.dev/user-secrets-export-env"] = "true"
			return p
		}},
	}
	inj := NewInjector(testConfig)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			out, err := inj.Mutate(tt.pod())
			if err != nil {
				t.Fatal(err)
			}
			defaulted := out.DeepCopy()
			apiServerDefaults(defaulted)
			again, err := inj.Mutate(defaulted)
			if err != nil {
				t.Fatal(err)
			}
			mustEqual(t, "Mutate after API-server defaulting", again, defaulted)
		})
	}
}

// TestMutateReplacesChangedInitContainer: only the ServiceAccount plugin's
// own mount (a kube-api-access-* volume, read-only at
// /var/run/secrets/kubernetes.io/serviceaccount) is tolerated on an init
// container already in place; any other difference gets the container
// rebuilt, without those mounts.
func TestMutateReplacesChangedInitContainer(t *testing.T) {
	tests := []struct {
		name   string
		change func(c *corev1.Container)
	}{
		{name: "other image", change: func(c *corev1.Container) { c.Image = "evil.example/init" }},
		{name: "extra mount", change: func(c *corev1.Container) {
			c.VolumeMounts = append(c.VolumeMounts, corev1.VolumeMount{Name: "host", MountPath: "/host"})
		}},
		{name: "other argument", change: func(c *corev1.Container) { c.Args = append(c.Args, "--extra") }},
		{name: "kube-api-access mount over the binary", change: func(c *corev1.Container) {
			c.VolumeMounts = append(c.VolumeMounts, corev1.VolumeMount{
				Name: "kube-api-access-evil", MountPath: "/user-secrets-init", SubPath: "init", ReadOnly: true,
			})
		}},
		{name: "kube-api-access mount at another path", change: func(c *corev1.Container) {
			c.VolumeMounts = append(c.VolumeMounts, corev1.VolumeMount{
				Name: "kube-api-access-evil", MountPath: "/etc/nebari/trust", ReadOnly: true,
			})
		}},
		{name: "read-write kube-api-access mount", change: func(c *corev1.Container) {
			last := &c.VolumeMounts[len(c.VolumeMounts)-1] // the ServiceAccount mount apiServerDefaults added
			last.ReadOnly = false
		}},
	}
	inj := NewInjector(testConfig)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := spawnerPod()
			p.Spec.AutomountServiceAccountToken = nil
			out, err := inj.Mutate(p)
			if err != nil {
				t.Fatal(err)
			}
			defaulted := out.DeepCopy()
			apiServerDefaults(defaulted)
			tt.change(&defaulted.Spec.InitContainers[len(defaulted.Spec.InitContainers)-1])
			again, err := inj.Mutate(defaulted)
			if err != nil {
				t.Fatal(err)
			}
			mustEqual(t, "init container", container(t, &corev1.Pod{Spec: corev1.PodSpec{Containers: again.Spec.InitContainers}},
				"user-secrets-init"), wantInit("soft"))
		})
	}
}

func TestMutateErrors(t *testing.T) {
	tests := []struct {
		name string
		cfg  Config
		pod  *corev1.Pod
	}{
		{name: "nil pod", cfg: testConfig, pod: nil},
		{name: "no init image", cfg: Config{ResolveURL: testURL}, pod: spawnerPod()},
		{name: "no resolve URL", cfg: Config{InitImage: testImage}, pod: spawnerPod()},
		{name: "token lifetime below 600", cfg: Config{InitImage: testImage, ResolveURL: testURL, TokenSeconds: 599},
			pod: spawnerPod()},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if out, err := NewInjector(tt.cfg).Mutate(tt.pod); err == nil {
				t.Fatalf("Mutate = %v, want an error", out)
			}
		})
	}
}

func TestMutatedPodRestricted(t *testing.T) {
	ev, err := pspolicy.NewEvaluator(pspolicy.DefaultChecks(), nil)
	if err != nil {
		t.Fatal(err)
	}
	lv := psapi.LevelVersion{Level: psapi.LevelRestricted, Version: psapi.LatestVersion()}
	containerLevelOnly := func() *corev1.Pod {
		// Restricted through container security contexts alone: the
		// injected init container must not rely on pod-level settings.
		p := spawnerPod()
		p.Spec.SecurityContext = nil
		for _, cs := range [][]corev1.Container{p.Spec.InitContainers, p.Spec.Containers} {
			for i := range cs {
				cs[i].SecurityContext.RunAsNonRoot = ptr.To(true)
				cs[i].SecurityContext.SeccompProfile = &corev1.SeccompProfile{Type: corev1.SeccompProfileTypeRuntimeDefault}
			}
		}
		return p
	}
	tests := []struct {
		name string
		pod  *corev1.Pod
	}{
		{name: "pod-level security context", pod: spawnerPod()},
		{name: "container-level security contexts only", pod: containerLevelOnly()},
		{name: "strict with export-env", pod: withLabel(
			withAnnotation(spawnerPod(), "nebari.dev/user-secrets-export-env", "true"),
			"nebari.dev/user-secrets-failure", "strict")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			for _, r := range ev.EvaluatePod(lv, &tt.pod.ObjectMeta, &tt.pod.Spec) {
				if !r.Allowed {
					t.Fatalf("input violates restricted: %s: %s", r.ForbiddenReason, r.ForbiddenDetail)
				}
			}
			out, err := NewInjector(testConfig).Mutate(tt.pod)
			if err != nil {
				t.Fatal(err)
			}
			if len(out.Spec.InitContainers) == len(tt.pod.Spec.InitContainers) {
				t.Fatal("nothing injected")
			}
			for _, r := range ev.EvaluatePod(lv, &out.ObjectMeta, &out.Spec) {
				if !r.Allowed {
					t.Errorf("mutated pod violates restricted: %s: %s", r.ForbiddenReason, r.ForbiddenDetail)
				}
			}
		})
	}
}

func TestMutateReinvocation(t *testing.T) {
	proxy := corev1.Container{Name: "proxy", Image: "envoy", Args: []string{"--config", "/etc/envoy.yaml"}}
	tests := []struct {
		name string
		pod  func() *corev1.Pod
		// add places the container a later webhook adds into the first output.
		add func(p *corev1.Pod)
		// want builds the expected second output from the first output.
		want func(first *corev1.Pod) *corev1.Pod
	}{
		{
			name: "a prepended container gets nothing without the annotation",
			pod: func() *corev1.Pod {
				return withAnnotation(spawnerPod(), "nebari.dev/user-secrets-export-env", "true")
			},
			add: func(p *corev1.Pod) {
				p.Spec.Containers = append([]corev1.Container{*proxy.DeepCopy()}, p.Spec.Containers...)
			},
			want: func(first *corev1.Pod) *corev1.Pod {
				w := first.DeepCopy()
				w.Spec.Containers = append([]corev1.Container{*proxy.DeepCopy()}, w.Spec.Containers...)
				return w
			},
		},
		{
			name: "an appended container not named in the annotation gets nothing",
			pod: func() *corev1.Pod {
				return withAnnotation(threeContainers(), "nebari.dev/user-secrets-containers", "a,proxy2")
			},
			add: func(p *corev1.Pod) { p.Spec.Containers = append(p.Spec.Containers, *proxy.DeepCopy()) },
			want: func(first *corev1.Pod) *corev1.Pod {
				w := first.DeepCopy()
				w.Spec.Containers = append(w.Spec.Containers, *proxy.DeepCopy())
				return w
			},
		},
		{
			name: "an appended container named in the annotation is mounted",
			pod: func() *corev1.Pod {
				return withAnnotation(threeContainers(), "nebari.dev/user-secrets-containers", "a,proxy")
			},
			add: func(p *corev1.Pod) { p.Spec.Containers = append(p.Spec.Containers, *proxy.DeepCopy()) },
			want: func(first *corev1.Pod) *corev1.Pod {
				w := first.DeepCopy()
				c := *proxy.DeepCopy()
				c.VolumeMounts = wantMounts
				w.Spec.Containers = append(w.Spec.Containers, c)
				return w
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			inj := NewInjector(testConfig)
			first, err := inj.Mutate(tt.pod())
			if err != nil {
				t.Fatal(err)
			}
			in := first.DeepCopy()
			tt.add(in)
			second, err := inj.Mutate(in)
			if err != nil {
				t.Fatal(err)
			}
			mustEqual(t, "second Mutate", second, tt.want(first))
		})
	}
}

func TestConfigValidate(t *testing.T) {
	tests := []struct {
		name    string
		cfg     Config
		wantErr bool
	}{
		{name: "test config", cfg: testConfig},
		{name: "zero token lifetime takes the default", cfg: Config{InitImage: testImage, ResolveURL: testURL}},
		{name: "token lifetime 600", cfg: Config{InitImage: testImage, ResolveURL: testURL, TokenSeconds: 600}},
		{name: "token lifetime 599", cfg: Config{InitImage: testImage, ResolveURL: testURL, TokenSeconds: 599},
			wantErr: true},
		{name: "negative token lifetime", cfg: Config{InitImage: testImage, ResolveURL: testURL, TokenSeconds: -1},
			wantErr: true},
		{name: "no init image", cfg: Config{ResolveURL: testURL}, wantErr: true},
		{name: "no resolve URL", cfg: Config{InitImage: testImage}, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := tt.cfg.Validate(); (err != nil) != tt.wantErr {
				t.Fatalf("Validate() = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}
