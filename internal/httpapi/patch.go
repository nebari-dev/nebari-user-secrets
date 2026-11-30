package httpapi

import (
	"errors"
	"strconv"

	jsonpatch "gomodules.xyz/jsonpatch/v2"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
)

// errOutsidePaths reports that the mutated pod differs from the original
// somewhere podPatch does not write.
var errOutsidePaths = errors.New("the injector changed a field outside the patched paths")

// podPatch returns the JSON patch that turns o into m, where m is the
// injector's output for o. It compares only the paths the injector writes
// (spec.securityContext, spec.volumes, spec.initContainers, the volume mounts
// of every container and ephemeral container, and the command and args of
// containers) and writes only elements that differ there: new elements are
// appended with "-", a changed element is replaced at its index and a dropped
// one removed at its index. Elements it does not change are never written, so
// fields this binary's API types do not know survive. Anything else differing
// between o and m is errOutsidePaths. An empty result means no change.
func podPatch(o, m *corev1.Pod) ([]jsonpatch.Operation, error) {
	if !sameOutsidePaths(o, m) {
		return nil, errOutsidePaths
	}
	var ops []jsonpatch.Operation
	ops = append(ops, securityContextOps(o.Spec.SecurityContext, m.Spec.SecurityContext)...)

	ops = append(ops, listOps("/spec/volumes", o.Spec.Volumes, m.Spec.Volumes,
		func(a, b corev1.Volume) bool { return a.Name == b.Name }, nil)...)
	ops = append(ops, listOps("/spec/initContainers", o.Spec.InitContainers, m.Spec.InitContainers,
		func(a, b corev1.Container) bool { return a.Name == b.Name }, containerOps)...)

	if len(o.Spec.Containers) != len(m.Spec.Containers) {
		return nil, errOutsidePaths
	}
	for i := range o.Spec.Containers {
		cops, ok := containerOps(elemPath("/spec/containers", i), o.Spec.Containers[i], m.Spec.Containers[i])
		if !ok {
			return nil, errOutsidePaths
		}
		ops = append(ops, cops...)
	}
	if len(o.Spec.EphemeralContainers) != len(m.Spec.EphemeralContainers) {
		return nil, errOutsidePaths
	}
	for i := range o.Spec.EphemeralContainers {
		oc, mc := o.Spec.EphemeralContainers[i], m.Spec.EphemeralContainers[i]
		p := elemPath("/spec/ephemeralContainers", i)
		ops = append(ops, mountOps(p+"/volumeMounts", oc.VolumeMounts, mc.VolumeMounts)...)
		oc.VolumeMounts, mc.VolumeMounts = nil, nil
		if !equality.Semantic.DeepEqual(oc, mc) {
			return nil, errOutsidePaths
		}
	}
	return ops, nil
}

// sameOutsidePaths reports whether o and m are equal apart from the paths
// podPatch writes. It compares shallow copies, so nothing large is copied.
func sameOutsidePaths(o, m *corev1.Pod) bool {
	os, ms := o.Spec, m.Spec
	os.SecurityContext, ms.SecurityContext = nil, nil
	os.Volumes, ms.Volumes = nil, nil
	os.InitContainers, ms.InitContainers = nil, nil
	os.Containers, ms.Containers = nil, nil
	os.EphemeralContainers, ms.EphemeralContainers = nil, nil
	return o.TypeMeta == m.TypeMeta &&
		equality.Semantic.DeepEqual(o.ObjectMeta, m.ObjectMeta) &&
		equality.Semantic.DeepEqual(os, ms) &&
		equality.Semantic.DeepEqual(o.Status, m.Status)
}

func elemPath(list string, i int) string { return list + "/" + strconv.Itoa(i) }

// securityContextOps adds fsGroup, or the whole context when there is none,
// and replaces the context only if something else in it changed.
func securityContextOps(o, m *corev1.PodSecurityContext) []jsonpatch.Operation {
	switch {
	case equality.Semantic.DeepEqual(o, m):
		return nil
	case o == nil:
		return []jsonpatch.Operation{jsonpatch.NewOperation("add", "/spec/securityContext", m)}
	case m == nil:
		return []jsonpatch.Operation{jsonpatch.NewOperation("remove", "/spec/securityContext", nil)}
	}
	oc, mc := *o, *m
	oc.FSGroup, mc.FSGroup = nil, nil
	if !equality.Semantic.DeepEqual(oc, mc) {
		return []jsonpatch.Operation{jsonpatch.NewOperation("replace", "/spec/securityContext", m)}
	}
	switch {
	case m.FSGroup == nil:
		return []jsonpatch.Operation{jsonpatch.NewOperation("remove", "/spec/securityContext/fsGroup", nil)}
	case o.FSGroup == nil:
		return []jsonpatch.Operation{jsonpatch.NewOperation("add", "/spec/securityContext/fsGroup", *m.FSGroup)}
	default:
		return []jsonpatch.Operation{jsonpatch.NewOperation("replace", "/spec/securityContext/fsGroup", *m.FSGroup)}
	}
}

// containerOps patches one container in place: its volume mounts, command
// and args. ok is false when anything else in it changed.
func containerOps(p string, o, m corev1.Container) ([]jsonpatch.Operation, bool) {
	ops := mountOps(p+"/volumeMounts", o.VolumeMounts, m.VolumeMounts)
	ops = append(ops, stringsOps(p+"/command", o.Command, m.Command)...)
	ops = append(ops, stringsOps(p+"/args", o.Args, m.Args)...)
	o.VolumeMounts, m.VolumeMounts = nil, nil
	o.Command, m.Command = nil, nil
	o.Args, m.Args = nil, nil
	return ops, equality.Semantic.DeepEqual(o, m)
}

func stringsOps(p string, o, m []string) []jsonpatch.Operation {
	switch {
	case equality.Semantic.DeepEqual(o, m):
		return nil
	case len(m) == 0:
		return []jsonpatch.Operation{jsonpatch.NewOperation("remove", p, nil)}
	default:
		// add replaces an existing member, and creates a missing one.
		return []jsonpatch.Operation{jsonpatch.NewOperation("add", p, m)}
	}
}

func mountOps(p string, o, m []corev1.VolumeMount) []jsonpatch.Operation {
	return listOps(p, o, m, func(a, b corev1.VolumeMount) bool {
		return a.Name == b.Name || a.MountPath == b.MountPath
	}, nil)
}

// listOps patches list o (at path p) into m, where m keeps o's surviving
// elements in order, changes some of them in place, drops others and appends
// new ones at its end. Walking both lists, an element equal in both is left
// alone; one that differs from m's next element but shares its slot (same
// identity) is patched in place, through inner when given and willing, else
// replaced; any other element of o was dropped. What remains of m is
// appended. The result is m: the elements kept or patched are m's first
// ones in order, and the appended ones are the rest. In-place operations use
// o's indexes and come first, removals follow from the highest index down,
// and appends come last, so every index is valid when its operation is
// applied.
func listOps[T any](p string, o, m []T, slot func(a, b T) bool,
	inner func(p string, a, b T) ([]jsonpatch.Operation, bool)) []jsonpatch.Operation {
	if equality.Semantic.DeepEqual(o, m) {
		return nil
	}
	if len(o) == 0 {
		return []jsonpatch.Operation{jsonpatch.NewOperation("add", p, m)}
	}
	if len(m) == 0 {
		return []jsonpatch.Operation{jsonpatch.NewOperation("remove", p, nil)}
	}
	var inPlace, removes []jsonpatch.Operation
	j := 0
	for i := range o {
		switch {
		case j < len(m) && equality.Semantic.DeepEqual(o[i], m[j]):
			j++
		case j < len(m) && slot(o[i], m[j]):
			var ops []jsonpatch.Operation
			ok := false
			if inner != nil {
				ops, ok = inner(elemPath(p, i), o[i], m[j])
			}
			if !ok {
				ops = []jsonpatch.Operation{jsonpatch.NewOperation("replace", elemPath(p, i), m[j])}
			}
			inPlace = append(inPlace, ops...)
			j++
		default:
			removes = append(removes, jsonpatch.NewOperation("remove", elemPath(p, i), nil))
		}
	}
	ops := inPlace
	for k := len(removes) - 1; k >= 0; k-- {
		ops = append(ops, removes[k])
	}
	for _, e := range m[j:] {
		ops = append(ops, jsonpatch.NewOperation("add", p+"/-", e))
	}
	return ops
}
