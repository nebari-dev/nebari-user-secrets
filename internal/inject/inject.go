// Package inject adds the user-secrets delivery pieces to a labelled pod: the
// user-secrets-init init container, its volumes and mounts, the projected
// token, the trust bundle, a default fsGroup and, when asked, the
// user-secrets-env wrapper (spec "The injector"). It never adds a value and
// never changes the ServiceAccount, labels or annotations.
package inject

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	"k8s.io/apimachinery/pkg/api/resource"
	"k8s.io/utils/ptr"
)

// Pod metadata the injector reads (docs/architecture/contracts.md).
const (
	labelUserSecrets      = "nebari.dev/user-secrets"
	labelFailure          = "nebari.dev/user-secrets-failure"
	annotationExportEnv   = "nebari.dev/user-secrets-export-env"
	annotationContainers  = "nebari.dev/user-secrets-containers"
	failureStrict         = "strict"
	failureSoft           = "soft"
	defaultTokenSeconds   = 600
	defaultFSGroup        = 65532
	initUID               = 65532
	tokenAudience         = "user-secrets"
	trustBundleConfigMap  = "nebari-trust-bundle"
	trustBundleKey        = "ca-certificates.crt"
	initBinary            = "/user-secrets-init"
	wrapperName           = "user-secrets-env"
	filesSizeLimit        = "1Mi"
	binSizeLimit          = "32Mi"
	defaultCPU            = "100m"
	defaultMemory         = "64Mi"
	minTokenSeconds       = 600
	tokenFile             = "token"
	initContainerName     = "user-secrets-init"
	volumeFiles           = "user-secrets-files"
	volumeBin             = "user-secrets-bin"
	volumeToken           = "user-secrets-token"
	volumeTrust           = "user-secrets-trust"
	filesPath             = "/var/run/nebari/secrets"
	binPath               = "/var/run/nebari/user-secrets-bin"
	tokenPath             = "/var/run/secrets/user-secrets"
	trustPath             = "/etc/nebari/trust"
	wrapperPath           = binPath + "/" + wrapperName
	wrapperSeparator      = "--"
	requireWrapperFlag    = "--require-wrapper"
	labelUserSecretsValue = "true"
	// serviceAccountVolumePrefix names the token volume the ServiceAccount
	// admission plugin adds and mounts into every container of a pod that
	// automounts its token (plugin/pkg/admission/serviceaccount).
	serviceAccountVolumePrefix = "kube-api-access-"
	serviceAccountMountPath    = "/var/run/secrets/kubernetes.io/serviceaccount"
	// defaultVolumeMode is the API server's default for projected and
	// configMap volume modes (0644).
	defaultVolumeMode int32 = 0o644
)

// Config is what the injector needs from the service's values.
type Config struct {
	// InitImage is the image holding /user-secrets-init (the service image).
	InitImage string
	// ResolveURL is the resolve endpoint the init container calls.
	ResolveURL string
	// TokenSeconds is the projected token's lifetime; 0 means 600.
	TokenSeconds int64
	// DefaultFSGroup is set when the pod has no fsGroup; 0 means 65532.
	DefaultFSGroup int64
	// CPURequest, CPULimit, MemoryRequest and MemoryLimit are the init
	// container's resources; a zero value means cpu 100m or memory 64Mi, so
	// by default requests equal limits and a Guaranteed pod stays Guaranteed.
	CPURequest, CPULimit, MemoryRequest, MemoryLimit resource.Quantity
	// EphemeralStorageRequest and EphemeralStorageLimit are set on the init
	// container only when non-zero.
	EphemeralStorageRequest, EphemeralStorageLimit resource.Quantity
	// ImagePullPolicy is the init container's pull policy; "" means
	// IfNotPresent.
	ImagePullPolicy corev1.PullPolicy
}

// Validate reports a Config that would produce pods the API server rejects
// or an init container that cannot resolve: no init image, no resolve URL,
// or a token lifetime below the API server's minimum of 600 seconds (0
// takes the default, 600).
func (c Config) Validate() error {
	if c.InitImage == "" || c.ResolveURL == "" {
		return errors.New("inject: init image and resolve URL are required")
	}
	if c.TokenSeconds != 0 && c.TokenSeconds < minTokenSeconds {
		return fmt.Errorf("inject: token lifetime %d s is below the minimum of %d s", c.TokenSeconds, minTokenSeconds)
	}
	return nil
}

// Injector mutates labelled pods. It is a pure function of the pod and safe
// for concurrent use.
type Injector struct {
	cfg Config
}

// NewInjector returns an Injector for cfg, with zero fields replaced by their
// defaults. Mutate fails while cfg.Validate does.
func NewInjector(cfg Config) *Injector {
	if cfg.TokenSeconds == 0 {
		cfg.TokenSeconds = defaultTokenSeconds
	}
	if cfg.DefaultFSGroup == 0 {
		cfg.DefaultFSGroup = defaultFSGroup
	}
	for _, q := range []struct {
		v   *resource.Quantity
		def string
	}{
		{&cfg.CPURequest, defaultCPU}, {&cfg.CPULimit, defaultCPU},
		{&cfg.MemoryRequest, defaultMemory}, {&cfg.MemoryLimit, defaultMemory},
	} {
		if q.v.IsZero() {
			*q.v = resource.MustParse(q.def)
		}
	}
	if cfg.ImagePullPolicy == "" {
		cfg.ImagePullPolicy = corev1.PullIfNotPresent
	}
	return &Injector{cfg: cfg}
}

// Mutate returns a deep copy of pod with the delivery pieces in place; pod
// itself is never changed. A pod without the label nebari.dev/user-secrets:
// "true" comes back unchanged. Pieces already in place are left as they
// are, so Mutate on its own output returns an equal pod; an existing volume
// or init container with a reserved name is replaced in place, and a
// workload container's mount at a delivery path is replaced by the
// read-only delivery mount. Mounts of the token and trust volumes are
// removed from every container but the injector's init container, and
// mounts of the files and bin volumes from every container that is not a
// workload container.
func (i *Injector) Mutate(pod *corev1.Pod) (*corev1.Pod, error) {
	if pod == nil {
		return nil, errors.New("inject: nil pod")
	}
	if err := i.cfg.Validate(); err != nil {
		return nil, err
	}
	out := pod.DeepCopy()
	if pod.Labels[labelUserSecrets] != labelUserSecretsValue {
		return out, nil
	}
	spec := &out.Spec
	exportEnv := pod.Annotations[annotationExportEnv] == "true"
	initC := i.initContainer(pod.Labels[labelFailure] == failureStrict, exportEnv)
	// Chosen before anything changes: on a reinvocation the workload set is
	// read from the pieces the first invocation left.
	workloads := workloadContainers(pod, initC)

	for _, v := range i.volumes() {
		spec.Volumes = upsert(spec.Volumes, v, func(o corev1.Volume) bool { return o.Name == v.Name })
	}
	// An init container already in place is kept as it is, so a
	// reinvocation after the ServiceAccount plugin mounted its token into
	// it gets no patch; any other difference is replaced.
	keep := initC
	if j := slices.IndexFunc(spec.InitContainers, func(o corev1.Container) bool { return o.Name == initContainerName }); j >= 0 &&
		sameInitContainer(spec.InitContainers[j], initC) {
		keep = spec.InitContainers[j]
	}
	spec.InitContainers = upsert(spec.InitContainers, keep,
		func(o corev1.Container) bool { return o.Name == initContainerName })

	if spec.SecurityContext == nil {
		spec.SecurityContext = &corev1.PodSecurityContext{}
	}
	if spec.SecurityContext.FSGroup == nil {
		spec.SecurityContext.FSGroup = ptr.To(i.cfg.DefaultFSGroup)
	}

	// Only the injector's init container mounts the token and the trust
	// bundle, and only workload containers mount the files and the wrapper.
	for idx := range spec.InitContainers {
		if spec.InitContainers[idx].Name != initContainerName {
			dropMounts(&spec.InitContainers[idx].VolumeMounts, volumeToken, volumeTrust, volumeFiles, volumeBin)
		}
	}
	for idx := range spec.EphemeralContainers {
		dropMounts(&spec.EphemeralContainers[idx].VolumeMounts, volumeToken, volumeTrust, volumeFiles, volumeBin)
	}
	for idx := range spec.Containers {
		if slices.Contains(workloads, idx) {
			dropMounts(&spec.Containers[idx].VolumeMounts, volumeToken, volumeTrust)
		} else {
			dropMounts(&spec.Containers[idx].VolumeMounts, volumeToken, volumeTrust, volumeFiles, volumeBin)
		}
	}

	for _, idx := range workloads {
		c := &spec.Containers[idx]
		for _, m := range workloadMounts() {
			c.VolumeMounts = upsert(c.VolumeMounts, m, func(o corev1.VolumeMount) bool {
				return o.Name == m.Name || o.MountPath == m.MountPath
			})
		}
		if exportEnv {
			if len(c.Command) > 0 {
				c.Command = wrap(c.Command)
			} else {
				c.Args = wrap(c.Args)
			}
		}
	}
	return out, nil
}

// dropMounts removes the mounts of the named volumes.
func dropMounts(mounts *[]corev1.VolumeMount, volumes ...string) {
	*mounts = slices.DeleteFunc(*mounts, func(m corev1.VolumeMount) bool {
		return slices.Contains(volumes, m.Name)
	})
}

// workloadContainers returns the indexes of the containers named in the
// containers annotation that exist. Without names (annotation absent or
// empty), a pod that already holds the init container as built is a
// reinvocation, and the workload containers are the ones that already mount
// the files volume at its path, so a container a later webhook put first is
// not taken for the workload; otherwise it is the first container.
func workloadContainers(pod *corev1.Pod, initC corev1.Container) []int {
	var want []string
	for n := range strings.SplitSeq(pod.Annotations[annotationContainers], ",") {
		if n = strings.TrimSpace(n); n != "" {
			want = append(want, n)
		}
	}
	if len(want) == 0 {
		if hasInitContainer(pod, initC) {
			var idx []int
			for i, c := range pod.Spec.Containers {
				if slices.ContainsFunc(c.VolumeMounts, func(m corev1.VolumeMount) bool {
					return m.Name == volumeFiles && m.MountPath == filesPath
				}) {
					idx = append(idx, i)
				}
			}
			if len(idx) > 0 {
				return idx
			}
		}
		if len(pod.Spec.Containers) == 0 {
			return nil
		}
		return []int{0}
	}
	var idx []int
	for i, c := range pod.Spec.Containers {
		if slices.Contains(want, c.Name) {
			idx = append(idx, i)
		}
	}
	return idx
}

// hasInitContainer reports whether pod holds want's init container with the
// same image, command and arguments. Fields the API server defaults between
// invocations are not compared.
func hasInitContainer(pod *corev1.Pod, want corev1.Container) bool {
	return slices.ContainsFunc(pod.Spec.InitContainers, func(c corev1.Container) bool {
		return c.Name == want.Name && c.Image == want.Image &&
			slices.Equal(c.Command, want.Command) && slices.Equal(c.Args, want.Args)
	})
}

// sameInitContainer reports whether have is want apart from the mount the
// ServiceAccount admission plugin adds after the first invocation: a
// kube-api-access-* volume, read-only, at its fixed path, without subPath.
func sameInitContainer(have, want corev1.Container) bool {
	c := have.DeepCopy()
	c.VolumeMounts = slices.DeleteFunc(c.VolumeMounts, func(m corev1.VolumeMount) bool {
		return strings.HasPrefix(m.Name, serviceAccountVolumePrefix) && m.ReadOnly &&
			m.MountPath == serviceAccountMountPath && m.SubPath == "" && m.SubPathExpr == ""
	})
	return equality.Semantic.DeepEqual(*c, want)
}

// wrap prepends the wrapper to argv unless it is already there.
func wrap(argv []string) []string {
	if len(argv) >= 2 && argv[0] == wrapperPath && argv[1] == wrapperSeparator {
		return argv
	}
	return append([]string{wrapperPath, wrapperSeparator}, argv...)
}

// upsert replaces the first element matching with want and drops any other
// match, or appends want when none matches, so positions stay stable across
// reinvocations.
func upsert[T any](list []T, want T, match func(T) bool) []T {
	out := make([]T, 0, len(list)+1)
	placed := false
	for _, e := range list {
		if !match(e) {
			out = append(out, e)
			continue
		}
		if !placed {
			out = append(out, want)
			placed = true
		}
	}
	if !placed {
		out = append(out, want)
	}
	return out
}

func (i *Injector) volumes() []corev1.Volume {
	return []corev1.Volume{
		{Name: volumeFiles, VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{
			Medium: corev1.StorageMediumMemory, SizeLimit: ptr.To(resource.MustParse(filesSizeLimit)),
		}}},
		{Name: volumeBin, VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{
			SizeLimit: ptr.To(resource.MustParse(binSizeLimit)),
		}}},
		{Name: volumeToken, VolumeSource: corev1.VolumeSource{Projected: &corev1.ProjectedVolumeSource{
			DefaultMode: ptr.To(defaultVolumeMode),
			Sources: []corev1.VolumeProjection{{ServiceAccountToken: &corev1.ServiceAccountTokenProjection{
				Audience: tokenAudience, ExpirationSeconds: ptr.To(i.cfg.TokenSeconds), Path: tokenFile,
			}}},
		}}},
		{Name: volumeTrust, VolumeSource: corev1.VolumeSource{ConfigMap: &corev1.ConfigMapVolumeSource{
			LocalObjectReference: corev1.LocalObjectReference{Name: trustBundleConfigMap},
			Optional:             ptr.To(true),
			DefaultMode:          ptr.To(defaultVolumeMode),
		}}},
	}
}

func workloadMounts() []corev1.VolumeMount {
	return []corev1.VolumeMount{
		{Name: volumeFiles, MountPath: filesPath, ReadOnly: true},
		{Name: volumeBin, MountPath: binPath, ReadOnly: true},
	}
}

// initContainer is user-secrets-init with the flags cmd/user-secrets-init
// defines and a security context Pod Security "restricted" admits on its own.
func (i *Injector) initContainer(strict, requireWrapper bool) corev1.Container {
	mode := failureSoft
	if strict {
		mode = failureStrict
	}
	args := []string{"fetch",
		"--url", i.cfg.ResolveURL,
		"--ca", trustPath + "/" + trustBundleKey,
		"--token", tokenPath + "/" + tokenFile,
		"--dir", filesPath,
		"--bin-dir", binPath,
		"--mode", mode,
	}
	if requireWrapper {
		args = append(args, requireWrapperFlag)
	}
	req := corev1.ResourceList{corev1.ResourceCPU: i.cfg.CPURequest, corev1.ResourceMemory: i.cfg.MemoryRequest}
	lim := corev1.ResourceList{corev1.ResourceCPU: i.cfg.CPULimit, corev1.ResourceMemory: i.cfg.MemoryLimit}
	if !i.cfg.EphemeralStorageRequest.IsZero() {
		req[corev1.ResourceEphemeralStorage] = i.cfg.EphemeralStorageRequest
	}
	if !i.cfg.EphemeralStorageLimit.IsZero() {
		lim[corev1.ResourceEphemeralStorage] = i.cfg.EphemeralStorageLimit
	}
	return corev1.Container{
		Name:            initContainerName,
		Image:           i.cfg.InitImage,
		ImagePullPolicy: i.cfg.ImagePullPolicy,
		Resources:       corev1.ResourceRequirements{Requests: req, Limits: lim},
		Command:         []string{initBinary},
		Args:            args,
		// Set as the API server defaults them, so a reinvocation finds the
		// container unchanged.
		TerminationMessagePath:   corev1.TerminationMessagePathDefault,
		TerminationMessagePolicy: corev1.TerminationMessageReadFile,
		SecurityContext: &corev1.SecurityContext{
			RunAsNonRoot:             ptr.To(true),
			RunAsUser:                ptr.To(int64(initUID)),
			RunAsGroup:               ptr.To(int64(initUID)),
			AllowPrivilegeEscalation: ptr.To(false),
			ReadOnlyRootFilesystem:   ptr.To(true),
			Capabilities:             &corev1.Capabilities{Drop: []corev1.Capability{"ALL"}},
			SeccompProfile:           &corev1.SeccompProfile{Type: corev1.SeccompProfileTypeRuntimeDefault},
		},
		VolumeMounts: []corev1.VolumeMount{
			{Name: volumeToken, MountPath: tokenPath, ReadOnly: true},
			{Name: volumeTrust, MountPath: trustPath, ReadOnly: true},
			{Name: volumeFiles, MountPath: filesPath},
			{Name: volumeBin, MountPath: binPath},
		},
	}
}
