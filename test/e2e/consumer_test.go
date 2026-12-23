//go:build e2e

package e2e

import (
	"bytes"
	"context"
	"encoding/json"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	autoscalingv1 "k8s.io/api/autoscaling/v1"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/utils/ptr"

	"github.com/nebari-dev/nebari-user-secrets/internal/model"
)

// Consumer-contract pods (docs/architecture/contracts.md, "Consumer
// contract"): the pack sets only the ServiceAccount, the label and the
// annotations, and the injector adds every delivery piece.
const (
	labelUserSecrets = "nebari.dev/user-secrets"
	labelFailure     = "nebari.dev/user-secrets-failure"
	annotationSub    = "nebari.dev/user-secrets-sub"
	annotationApp    = "nebari.dev/user-secrets-app"
	annotationExport = "nebari.dev/user-secrets-export-env"
	strictEntry      = "strict.injector.user-secrets.nebari.dev"
	reservedPrefix   = "user-secrets-"
	scaleDownTimeout = 3 * time.Minute
	// dirAbsent is contractScript's report for a missing files directory, and
	// mainScript's for a missing .status.
	dirAbsent = "absent"
)

// contractScript reports whether the files directory exists, then runs
// mainScript (names, modes, groups and hashes; never a value).
const contractScript = `echo "DIR:$(test -d ` + filesDir + ` && echo present || echo absent)"` + mainScript

// contract is what a consumer pack sets on its pod. An empty sub is an
// unlabelled pod: no label and no annotations at all (an annotated pod
// without the label is refused by policy A).
type contract struct {
	sub       string
	strict    bool
	exportEnv bool
}

// contractPod is a pod built per the consumer contract: the registered
// workload ServiceAccount (token not automounted), the label and the sub and
// app annotations, the failure label when strict and the export annotation
// when asked. No init container, volume, mount, token or fsGroup: the
// injector adds those. The only other settings are what Pod Security
// "restricted" requires of the namespace, with the workload running as
// 1000:1000 (as a notebook does), so it reads the files only through the
// fsGroup the injector sets.
func contractPod(c contract) *corev1.Pod {
	p := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{GenerateName: "tc-contract-", Namespace: consumerNS},
		Spec: corev1.PodSpec{
			ServiceAccountName:            workloadSA,
			AutomountServiceAccountToken:  ptr.To(false),
			RestartPolicy:                 corev1.RestartPolicyNever,
			TerminationGracePeriodSeconds: ptr.To(int64(0)),
			SecurityContext: &corev1.PodSecurityContext{
				RunAsNonRoot:   ptr.To(true),
				SeccompProfile: &corev1.SeccompProfile{Type: corev1.SeccompProfileTypeRuntimeDefault},
			},
			Containers: []corev1.Container{{
				Name:            mainName,
				Image:           pin("CURL_IMAGE"),
				Command:         []string{"sh", "-c", contractScript},
				SecurityContext: restricted(mainUID, mainGID),
			}},
		},
	}
	if c.sub == "" {
		return p
	}
	p.Labels = map[string]string{labelUserSecrets: "true"}
	if c.strict {
		p.Labels[labelFailure] = "strict"
	}
	p.Annotations = map[string]string{annotationSub: c.sub, annotationApp: consumerApp}
	if c.exportEnv {
		p.Annotations[annotationExport] = "true"
	}
	return p
}

// contractRun is one contract pod: the pod as the API server stored it
// (after the injector), its final state and its main container's report.
type contractRun struct {
	created *corev1.Pod
	done    *corev1.Pod
	dir     string // "present" or "absent"
	report  deliveryReport
}

// runContractPod creates pod with cs, waits for it to finish and reads its
// report.
func runContractPod(t *testing.T, cs *kubernetes.Clientset, pod *corev1.Pod) contractRun {
	t.Helper()
	created := createPodIn(t, cs, pod)
	done := waitPodDone(t, consumerNS, created.Name)
	log := podLog(t, consumerNS, created.Name, mainName)
	r := contractRun{created: created, done: done, report: parseDelivery(log)}
	for line := range strings.SplitSeq(log, "\n") {
		if d, ok := strings.CutPrefix(line, "DIR:"); ok {
			r.dir = d
		}
	}
	t.Logf("pod %s: phase %s, dir %s, status %q, files %v, env %v, wrapper %q", created.Name,
		done.Status.Phase, r.dir, r.report.status, keys(r.report.files), keys(r.report.env), r.report.wrapper)
	return r
}

// checkInjected requires the pieces the injector adds: the init container in
// the pod's failure mode, the four reserved volumes, the files and bin mounts
// in the workload container, an fsGroup, and the wrapper ahead of the
// command when exportEnv. It returns the fsGroup.
func checkInjected(t *testing.T, p *corev1.Pod, strict, exportEnv bool) int64 {
	t.Helper()
	if len(p.Spec.InitContainers) != 1 || p.Spec.InitContainers[0].Name != initName {
		t.Fatalf("init containers %v, want only %s added by the injector", containerNames(p.Spec.InitContainers), initName)
	}
	wantMode := "soft"
	if strict {
		wantMode = "strict"
	}
	if args := p.Spec.InitContainers[0].Args; !slices.Equal(argAfter(args, "--mode"), []string{wantMode}) {
		t.Errorf("init container args %q, want --mode %s", args, wantMode)
	}
	vols := make([]string, 0, len(p.Spec.Volumes))
	for _, v := range p.Spec.Volumes {
		vols = append(vols, v.Name)
	}
	for _, want := range []string{"user-secrets-files", "user-secrets-bin", "user-secrets-token", "user-secrets-trust"} {
		if !slices.Contains(vols, want) {
			t.Errorf("volumes %v lack %s", vols, want)
		}
	}
	main := p.Spec.Containers[0]
	mounts := map[string]string{}
	for _, m := range main.VolumeMounts {
		mounts[m.Name] = m.MountPath
	}
	if mounts["user-secrets-files"] != filesDir || mounts["user-secrets-bin"] != binDir {
		t.Errorf("workload mounts %v, want the files and bin volumes at %s and %s", mounts, filesDir, binDir)
	}
	for _, unwanted := range []string{"user-secrets-token", "user-secrets-trust"} {
		if _, ok := mounts[unwanted]; ok {
			t.Errorf("workload container mounts %s", unwanted)
		}
	}
	wantCmd := []string{"sh", "-c", contractScript}
	if exportEnv {
		wantCmd = append([]string{binDir + "/user-secrets-env", "--"}, wantCmd...)
	}
	if !slices.Equal(main.Command, wantCmd) {
		t.Errorf("workload command %q, want %q", main.Command, wantCmd)
	}
	if p.Spec.SecurityContext == nil || p.Spec.SecurityContext.FSGroup == nil {
		t.Fatal("injected pod has no fsGroup")
	}
	return *p.Spec.SecurityContext.FSGroup
}

// checkUntouched requires that the pod carries none of the injector's
// pieces: no init container, no reserved volume, no fsGroup and the command
// as the pack wrote it.
func checkUntouched(t *testing.T, p *corev1.Pod) {
	t.Helper()
	if len(p.Spec.InitContainers) != 0 {
		t.Errorf("init containers %v, want none", containerNames(p.Spec.InitContainers))
	}
	for _, v := range p.Spec.Volumes {
		if strings.HasPrefix(v.Name, reservedPrefix) {
			t.Errorf("volume %s added", v.Name)
		}
	}
	if p.Spec.SecurityContext != nil && p.Spec.SecurityContext.FSGroup != nil {
		t.Errorf("fsGroup %d added", *p.Spec.SecurityContext.FSGroup)
	}
	if want := []string{"sh", "-c", contractScript}; !slices.Equal(p.Spec.Containers[0].Command, want) {
		t.Errorf("workload command %q, want it unchanged", p.Spec.Containers[0].Command)
	}
}

// checkFiles requires a Succeeded pod whose .status is "ok <len(want)>" and
// whose files are exactly want (name -> value), mode 0440 and group fsGroup,
// with the same bytes as env vars when exportEnv and no env vars otherwise.
func checkFiles(t *testing.T, r contractRun, fsGroup int64, exportEnv bool, want map[string]string) {
	t.Helper()
	if r.done.Status.Phase != corev1.PodSucceeded {
		t.Fatalf("pod phase %s, want Succeeded", r.done.Status.Phase)
	}
	if wantStatus := "ok " + strconv.Itoa(len(want)); r.report.status != wantStatus {
		t.Fatalf(".status %q, want %q", r.report.status, wantStatus)
	}
	if !slices.Equal(keys(r.report.files), keys(want)) {
		t.Fatalf("files %v, want %v", keys(r.report.files), keys(want))
	}
	for name, v := range want {
		if got, wantFile := r.report.files[name], "440:"+strconv.FormatInt(fsGroup, 10)+":"+sha(v); got != wantFile {
			t.Errorf("%s: file mode:gid:sha256 = %q, want 440:%d and the stored bytes' hash", name, got, fsGroup)
		}
	}
	if !exportEnv {
		if len(r.report.env) != 0 {
			t.Errorf("env %v without the export annotation, want none", keys(r.report.env))
		}
		return
	}
	if !slices.Equal(keys(r.report.env), keys(want)) {
		t.Fatalf("env %v, want %v", keys(r.report.env), keys(want))
	}
	for name, v := range want {
		if r.report.env[name] != sha(v) {
			t.Errorf("%s: env var does not hold the stored bytes", name)
		}
	}
	if len(r.report.wrapper) != 0 {
		t.Errorf("wrapper printed %q, want nothing", r.report.wrapper)
	}
}

// wantFiles is wantDelivered keyed for files: delivered name -> raw value.
func wantFiles(secrets ...testSecret) map[string]string {
	out := map[string]string{}
	for _, s := range secrets {
		for _, b := range s.bindings {
			if string(b.App) == consumerApp {
				out[model.DeliveredName(b.Env)] = s.value
			}
		}
	}
	return out
}

// argAfter returns the argument after flag, or nil.
func argAfter(args []string, flag string) []string {
	i := slices.Index(args, flag)
	if i < 0 || i+1 >= len(args) {
		return nil
	}
	return args[i+1 : i+2]
}

func containerNames(cs []corev1.Container) []string {
	out := make([]string, 0, len(cs))
	for _, c := range cs {
		out = append(out, c.Name)
	}
	return out
}

// releaseValues is the part of the release's values that registers apps and
// creators.
type releaseValues struct {
	Registry struct {
		Apps     []registeredApp `json:"apps"`
		Creators []struct {
			Username   string   `json:"username"`
			Namespaces []string `json:"namespaces"`
			Apps       []string `json:"apps"`
		} `json:"creators"`
	} `json:"registry"`
}

type registeredApp struct {
	ID        string `json:"id"`
	Workloads []struct {
		Namespace      string `json:"namespace"`
		ServiceAccount string `json:"serviceAccount"`
	} `json:"workloads"`
}

// TestNewConsumerByValuesOnly (journey 14): app test-consumer exists only in
// test/e2e/fixtures/values-consumer.yaml. A busybox-shell pod (the curl image
// is Alpine, whose sh is busybox) created by the registered creator with
// only the ServiceAccount, the label and the annotations, plus the export
// annotation, gets exactly the user's test-consumer secrets as files and env
// vars. Neither the service nor the cluster bundle knows the app.
func TestNewConsumerByValuesOnly(t *testing.T) {
	t.Run("registered by values only", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		out, err := run(ctx, "helm", "get", "values", releaseName, "--namespace", serviceNS, "-o", "json")
		if err != nil {
			t.Fatalf("helm get values: %v\n%s", err, out)
		}
		var vals releaseValues
		if err := json.Unmarshal([]byte(out), &vals); err != nil {
			t.Fatalf("decode helm values: %v", err)
		}
		app := slices.IndexFunc(vals.Registry.Apps, func(a registeredApp) bool { return a.ID == consumerApp })
		if app < 0 || len(vals.Registry.Apps[app].Workloads) != 1 ||
			vals.Registry.Apps[app].Workloads[0].Namespace != consumerNS ||
			vals.Registry.Apps[app].Workloads[0].ServiceAccount != workloadSA {
			t.Errorf("release values do not register app %s with workload %s/%s", consumerApp, consumerNS, workloadSA)
		}
		creator := false
		for _, c := range vals.Registry.Creators {
			creator = creator || (c.Username == creatorUser && slices.Equal(c.Namespaces, []string{consumerNS}) &&
				slices.Equal(c.Apps, []string{consumerApp}))
		}
		if !creator {
			t.Errorf("release values do not register creator %s for %s/%s", creatorUser, consumerNS, consumerApp)
		}
	})

	t.Run("service, bundle and chart do not name the consumer", func(t *testing.T) {
		for _, dir := range []string{"internal", "cmd", "cluster", "chart"} {
			err := filepath.WalkDir(repoPath(dir), func(path string, d fs.DirEntry, err error) error {
				if err != nil || d.IsDir() {
					return err
				}
				b, err := os.ReadFile(path)
				if err != nil {
					return err
				}
				for _, name := range []string{consumerApp, workloadSA, "tc-creator"} {
					if bytes.Contains(b, []byte(name)) {
						t.Errorf("%s names %s: a consumer must need values only", path, name)
					}
				}
				return nil
			})
			if err != nil {
				t.Fatalf("walk %s: %v", dir, err)
			}
		}
	})

	// On a fresh CI checkout this diff is empty by construction, so it guards
	// only against a CI run on a modified tree; the substance of journey 14 in
	// CI is the two subtests above (registration in values, no service, bundle
	// or chart file naming the consumer).
	t.Run("git diff of the service and bundle is empty", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		root := repoPath(".")
		out, err := run(ctx, "git", "-C", root, "status", "--porcelain=v1", "--untracked-files=all", "--",
			"internal", "cmd", "cluster", "chart")
		if err != nil {
			t.Fatalf("git status: %v\n%s", err, out)
		}
		if dirty := strings.TrimSpace(out); dirty != "" {
			n := strings.Count(dirty, "\n") + 1
			first, _, _ := strings.Cut(dirty, "\n")
			if os.Getenv("CI") != "" {
				t.Fatalf("CI is set and internal, cmd, cluster or chart has %d uncommitted change(s) (first: %s): "+
					"a new consumer must need values only", n, first)
			}
			t.Skipf("internal, cmd, cluster or chart has %d uncommitted change(s) (first: %s); "+
				"this check runs on a clean checkout and never skips in CI", n, first)
		}
		for _, args := range [][]string{
			{"-C", root, "diff", "--exit-code", "--", "internal", "cmd", "cluster"},
			{"-C", root, "diff", "--cached", "--exit-code", "--", "internal", "cmd", "cluster"},
		} {
			if out, err := run(ctx, "git", args...); err != nil {
				t.Errorf("git %s: %v\n%s", strings.Join(args, " "), err, out)
			}
		}
	})

	readyForPods(t)
	api := mgmtClient(t)
	tok, sub := freshUser(t, "alice")
	vendor := newSecret("vendor_key", bind(consumerApp, "VENDOR_KEY"))
	nbOnly := newSecret("nb_only", bind(otherApp, "NB_ONLY"))
	putSecrets(t, api, tok, vendor, nbOnly)

	r := runContractPod(t, creatorKube(t), contractPod(contract{sub: sub, exportEnv: true}))
	fsGroup := checkInjected(t, r.created, false, true)
	checkFiles(t, r, fsGroup, true, wantFiles(vendor, nbOnly))
}

// serviceReplicas returns the Deployment's replica count.
func serviceReplicas(t *testing.T) int32 {
	t.Helper()
	s, err := kube(t).AppsV1().Deployments(serviceNS).GetScale(context.Background(), releaseName, metav1.GetOptions{})
	if err != nil {
		t.Fatalf("scale of deployment %s: %v", releaseName, err)
	}
	return s.Spec.Replicas
}

// scaleService sets the Deployment's replica count.
func scaleService(t *testing.T, n int32) {
	t.Helper()
	ctx := context.Background()
	deps := kube(t).AppsV1().Deployments(serviceNS)
	s, err := deps.GetScale(ctx, releaseName, metav1.GetOptions{})
	if err != nil {
		t.Fatalf("scale of deployment %s: %v", releaseName, err)
	}
	s.Spec.Replicas = n
	if _, err := deps.UpdateScale(ctx, releaseName, &autoscalingv1.Scale{
		ObjectMeta: s.ObjectMeta, Spec: s.Spec,
	}, metav1.UpdateOptions{}); err != nil {
		t.Fatalf("scale deployment %s to %d: %v", releaseName, n, err)
	}
}

// waitServiceGone waits until no service pod exists and the Service has no
// ready endpoint, so the API server cannot reach the injector.
func waitServiceGone(t *testing.T) {
	t.Helper()
	ctx := context.Background()
	deadline := time.Now().Add(scaleDownTimeout)
	for {
		pods, err := kube(t).CoreV1().Pods(serviceNS).List(ctx,
			metav1.ListOptions{LabelSelector: "app.kubernetes.io/name=" + releaseName})
		eps, err2 := kube(t).DiscoveryV1().EndpointSlices(serviceNS).List(ctx,
			metav1.ListOptions{LabelSelector: discoveryv1.LabelServiceName + "=" + releaseName})
		ready := 0
		if err2 == nil {
			for _, s := range eps.Items {
				for _, e := range s.Endpoints {
					if e.Conditions.Ready == nil || *e.Conditions.Ready {
						ready++
					}
				}
			}
		}
		if err == nil && err2 == nil && len(pods.Items) == 0 && ready == 0 {
			return
		}
		if time.Now().After(deadline) {
			n := -1
			if err == nil {
				n = len(pods.Items)
			}
			t.Fatalf("service still present after %s: %d pods, %d ready endpoints (%v, %v)",
				scaleDownTimeout, n, ready, err, err2)
		}
		time.Sleep(time.Second)
	}
}

// waitLandingPath waits until three management requests in a row succeed
// through the landing proxy, the path the next tests use. After a scale-up
// from zero, kube-proxy keeps the Service's "has no endpoints" REJECT rule
// for about a second (its minSyncPeriod) after the EndpointSlice is ready. A
// connection the landing proxy (socat 1.8.1.1) opens in that window has its
// first SYN rejected while connect holds the socket; the kernel queues a soft
// error, the SYN retransmit connects, and the queued error keeps the socket
// readable for select, so socat blocks reading the server socket and never
// forwards the client's next TLS flight; the service drops the connection at
// its handshake read timeout. This is test-only: the production landing path
// is not socat, and a service with no ready endpoints is down anyway.
func waitLandingPath(t *testing.T, tok string) {
	t.Helper()
	api := mgmtClient(t)
	api.client.Timeout = 3 * time.Second
	deadline := time.Now().Add(2 * time.Minute)
	for ok, attempt := 0, 1; ok < 3; attempt++ {
		status, _, err := api.do(http.MethodGet, "/api/v1/secrets", tok, nil)
		if err == nil && status == http.StatusOK {
			ok++
			continue
		}
		ok = 0
		t.Logf("management request %d through the landing proxy: status %d, %v", attempt, status, err)
		if time.Now().After(deadline) {
			t.Fatalf("management API not reachable through the landing proxy within 2m")
		}
		time.Sleep(500 * time.Millisecond)
	}
}

// TestInjectorFailureModes (journey 22): with the service up, a soft and a
// strict pod carrying only the ServiceAccount, the label and the annotations
// start with the init container, the files and .status ok, and an unlabelled
// pod in the same namespace is unchanged. With the service scaled to zero, a
// soft pod starts with no /var/run/nebari/secrets (no .status), a strict pod
// is refused at creation, and an unlabelled pod starts. The replica count is
// restored, and the service ready again, when the test ends, pass or fail.
func TestInjectorFailureModes(t *testing.T) {
	readyForPods(t)
	api := mgmtClient(t)
	tok, sub := freshUser(t, "alice")
	key := newSecret("failure_key", bind(consumerApp, "FAILURE_KEY"))
	putSecrets(t, api, tok, key)
	creator := creatorKube(t)

	tests := []struct {
		name string
		pod  contract
	}{
		{"soft pod", contract{sub: sub}},
		{"strict pod", contract{sub: sub, strict: true}},
		{"unlabelled pod", contract{}},
	}

	t.Run("service up", func(t *testing.T) {
		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				r := runContractPod(t, creator, contractPod(tt.pod))
				if tt.pod.sub == "" {
					checkUntouched(t, r.created)
					if r.done.Status.Phase != corev1.PodSucceeded || r.dir != dirAbsent {
						t.Errorf("unlabelled pod: phase %s, files dir %s; want Succeeded and absent",
							r.done.Status.Phase, r.dir)
					}
					return
				}
				fsGroup := checkInjected(t, r.created, tt.pod.strict, false)
				checkFiles(t, r, fsGroup, false, wantFiles(key))
			})
		}
	})

	replicas := serviceReplicas(t)
	if replicas < 1 {
		t.Fatalf("deployment %s has %d replicas, want at least 1", releaseName, replicas)
	}
	// Registered before the scale-down, so the service comes back even when
	// the scale call or a later step fails.
	t.Cleanup(func() {
		scaleService(t, replicas)
		_, tok := readyForPods(t)
		waitLandingPath(t, tok)
		t.Logf("deployment %s restored to %d ready replicas", releaseName, replicas)
	})
	scaleService(t, 0)
	waitServiceGone(t)

	t.Run("service scaled to zero", func(t *testing.T) {
		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				if tt.pod.strict {
					p, err := creator.CoreV1().Pods(consumerNS).Create(context.Background(), contractPod(tt.pod),
						metav1.CreateOptions{})
					if err == nil {
						_ = kube(t).CoreV1().Pods(consumerNS).Delete(context.Background(), p.Name,
							metav1.DeleteOptions{GracePeriodSeconds: ptr.To(int64(0))})
						t.Fatalf("strict pod %s created while the injector is down, want refused (deleted)", p.Name)
					}
					if !strings.Contains(err.Error(), `failed calling webhook "`+strictEntry+`"`) {
						t.Fatalf("strict pod create: %v, want a failure calling %s", err, strictEntry)
					}
					t.Logf("strict pod refused: %v", err)
					return
				}
				r := runContractPod(t, creator, contractPod(tt.pod))
				checkUntouched(t, r.created)
				if r.done.Status.Phase != corev1.PodSucceeded {
					t.Fatalf("pod phase %s, want Succeeded", r.done.Status.Phase)
				}
				if r.dir != dirAbsent || r.report.status != dirAbsent || len(r.report.files) != 0 {
					t.Errorf("files dir %s, .status %q, files %v; want no %s and no .status",
						r.dir, r.report.status, keys(r.report.files), filesDir)
				}
			})
		}
	})
}
