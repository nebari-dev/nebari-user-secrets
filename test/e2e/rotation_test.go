//go:build e2e

package e2e

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/yaml"

	"github.com/nebari-dev/nebari-user-secrets/internal/store"
)

// Master-key Secret and admin Job values (docs/architecture/contracts.md,
// "Master-key Secret user-secrets-kek" and "Admin commands";
// test/e2e/fixtures/rotate-kek-job.yaml, the example docs/operations.md shows).
const (
	kekSecretName    = "user-secrets-kek"
	kekPrimaryEntry  = "primary"
	rotateJobFixture = "test/e2e/fixtures/rotate-kek-job.yaml"
	adminContainer   = "admin"
	adminActor       = "e2e-admin"
	jobNameLabel     = "batch.kubernetes.io/job-name"
	// jobTimeout bounds an admin Job from creation to Complete or Failed.
	jobTimeout = 3 * time.Minute
	// kekWaitTimeout bounds the start of the replicas without a master key,
	// and their recovery once it is restored (bootstrap retries back off to
	// 30 s, cmd/user-secrets/serve.go retryBootstrap).
	kekWaitTimeout = 2 * time.Minute
	// Log messages of cmd/user-secrets/serve.go while the master key is
	// unavailable.
	kekRetryMsg = "master key bootstrap retry failed"
)

// resolveAtScript is resolveScript sent to one replica: the pod IP in $1
// stands in for the Service address, so the call reaches that replica even
// while it is not Ready, and the certificate is still checked for the
// Service name.
const resolveAtScript = `
tok=$(cat ` + tokenDir + `/token)
curl -sS --http1.1 --max-time 20 --cacert ` + bundleDir + `/` + bundleKey + ` -X POST \
  --resolve "` + serviceHost + `:8443:$1" \
  -H "Authorization: Bearer $tok" -w '\nHTTP_STATUS:%{http_code}\n' \
  https://` + serviceHost + `:8443/api/v1/resolve
echo "CURL_EXIT:$?"
`

// adminJob returns the rotate-kek Job fixture with the image and pull policy
// of the installed Deployment, and args in place of the fixture's when given.
func adminJob(t *testing.T, args ...string) *batchv1.Job {
	t.Helper()
	raw, err := os.ReadFile(repoPath(rotateJobFixture))
	if err != nil {
		t.Fatalf("read %s: %v", rotateJobFixture, err)
	}
	var job batchv1.Job
	if err := yaml.UnmarshalStrict(raw, &job); err != nil {
		t.Fatalf("decode %s: %v", rotateJobFixture, err)
	}
	if job.Namespace != serviceNS || len(job.Spec.Template.Spec.Containers) != 1 ||
		job.Spec.Template.Spec.Containers[0].Name != adminContainer {
		t.Fatalf("%s: want one container %q in namespace %s", rotateJobFixture, adminContainer, serviceNS)
	}
	c := &job.Spec.Template.Spec.Containers[0]
	c.Image, c.ImagePullPolicy = initImage(t)
	if len(args) > 0 {
		c.Args = args
	}
	return &job
}

// createAdminJob creates job and deletes it, with its pod, when the test
// ends.
func createAdminJob(t *testing.T, job *batchv1.Job) *batchv1.Job {
	t.Helper()
	jobs := kube(t).BatchV1().Jobs(serviceNS)
	j, err := jobs.Create(context.Background(), job, metav1.CreateOptions{})
	if err != nil {
		t.Fatalf("create admin Job: %v", err)
	}
	t.Cleanup(func() {
		_ = jobs.Delete(context.Background(), j.Name,
			metav1.DeleteOptions{PropagationPolicy: ptr.To(metav1.DeletePropagationBackground)})
	})
	t.Logf("admin Job %s: %s", j.Name, strings.Join(j.Spec.Template.Spec.Containers[0].Args, " "))
	return j
}

// jobFinished reports whether j has the condition Complete or Failed, and
// whether it is Complete.
func jobFinished(j *batchv1.Job) (finished, complete bool) {
	for _, c := range j.Status.Conditions {
		if c.Status != corev1.ConditionTrue {
			continue
		}
		switch c.Type {
		case batchv1.JobComplete:
			return true, true
		case batchv1.JobFailed:
			return true, false
		}
	}
	return false, false
}

// waitAdminJob waits until the Job finishes and returns it with its pod's
// log.
func waitAdminJob(t *testing.T, name string) (*batchv1.Job, string) {
	t.Helper()
	ctx := context.Background()
	deadline := time.Now().Add(jobTimeout)
	var j *batchv1.Job
	for {
		var err error
		j, err = kube(t).BatchV1().Jobs(serviceNS).Get(ctx, name, metav1.GetOptions{})
		if err == nil {
			if done, _ := jobFinished(j); done {
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("admin Job %s did not finish within %s (%v)", name, jobTimeout, err)
		}
		time.Sleep(time.Second)
	}
	pods, err := kube(t).CoreV1().Pods(serviceNS).List(ctx, metav1.ListOptions{LabelSelector: jobNameLabel + "=" + name})
	if err != nil || len(pods.Items) != 1 {
		t.Fatalf("pods of admin Job %s: %d, %v; want 1", name, len(pods.Items), err)
	}
	return j, podLog(t, serviceNS, pods.Items[0].Name, adminContainer)
}

// runAdminJob creates job, waits for it and fails the test unless it
// completed. It returns the Job's log.
func runAdminJob(t *testing.T, job *batchv1.Job) string {
	t.Helper()
	j := createAdminJob(t, job)
	done, log := waitAdminJob(t, j.Name)
	if _, ok := jobFinished(done); !ok {
		t.Fatalf("admin Job %s failed; log:\n%s", j.Name, log)
	}
	return log
}

// keyEventLine is a key_event audit line.
type keyEventLine struct {
	Audit    bool   `json:"audit"`
	Event    string `json:"event"`
	KeyEvent string `json:"key_event"`
	Actor    string `json:"actor"`
	Detail   string `json:"detail"`
}

// keyEvents returns the key_event audit lines in log.
func keyEvents(log string) []keyEventLine {
	var out []keyEventLine
	for line := range strings.SplitSeq(log, "\n") {
		var e keyEventLine
		if json.Unmarshal([]byte(line), &e) == nil && e.Audit && e.Event == "key_event" {
			out = append(out, e)
		}
	}
	return out
}

// wantKeyEvent requires a key_event line of kind event by adminActor whose
// detail starts with detailPrefix.
func wantKeyEvent(t *testing.T, events []keyEventLine, event, detailPrefix string) {
	t.Helper()
	for _, e := range events {
		if e.KeyEvent == event && e.Actor == adminActor && strings.HasPrefix(e.Detail, detailPrefix) {
			return
		}
	}
	t.Errorf("no key_event %s by %s with detail %q...: %+v", event, adminActor, detailPrefix, events)
}

// kekState returns the primary id and every master key id in
// user-secrets-kek (ids only, never the keys).
func kekState(t *testing.T) (primary string, ids []string) {
	t.Helper()
	s, err := kube(t).CoreV1().Secrets(serviceNS).Get(context.Background(), kekSecretName, metav1.GetOptions{})
	if err != nil {
		t.Fatalf("get %s: %v", kekSecretName, err)
	}
	for id := range s.Data {
		if id != kekPrimaryEntry {
			ids = append(ids, id)
		}
	}
	slices.Sort(ids)
	return string(s.Data[kekPrimaryEntry]), ids
}

// finishContractPod waits for a created contract pod and reads its report,
// as runContractPod does after its create.
func finishContractPod(t *testing.T, created *corev1.Pod) contractRun {
	t.Helper()
	done := waitPodDone(t, consumerNS, created.Name)
	log := podLog(t, consumerNS, created.Name, mainName)
	r := contractRun{created: created, done: done, report: parseDelivery(log)}
	for line := range strings.SplitSeq(log, "\n") {
		if d, ok := strings.CutPrefix(line, "DIR:"); ok {
			r.dir = d
		}
	}
	return r
}

// initWindow returns when the pod's injected init container ran, for the log.
func initWindow(p *corev1.Pod) string {
	for _, s := range p.Status.InitContainerStatuses {
		if s.Name == initName && s.State.Terminated != nil {
			return s.State.Terminated.StartedAt.Format(time.TimeOnly) + "-" +
				s.State.Terminated.FinishedAt.Format(time.TimeOnly)
		}
	}
	return "not run"
}

// secretReadEvent is the audit event of each secret resolve returns.
const secretReadEvent = "secret_read"

// secretReadLine is the part of a secret_read audit line that times a
// resolve.
type secretReadLine struct {
	Audit     bool      `json:"audit"`
	Event     string    `json:"event"`
	ReaderSub string    `json:"reader_sub"`
	Pod       string    `json:"pod"`
	TS        time.Time `json:"ts"`
}

// checkResolvedDuringJob requires that the service answered at least one of
// pods' resolve calls (its secret_read audit line, timed by the replica) at
// or after the Job's start and at or before its completion. The Job's times
// have whole-second precision, so the window is the one the API server
// records: from the Job's first sync to its completion.
func checkResolvedDuringJob(t *testing.T, since time.Time, job *batchv1.Job, pods []*corev1.Pod, sub string) {
	t.Helper()
	if job.Status.StartTime == nil || job.Status.CompletionTime == nil {
		t.Fatalf("Job %s has no start or completion time", job.Name)
	}
	from, to := job.Status.StartTime.Time, job.Status.CompletionTime.Time
	first := map[string]time.Time{}
	for _, l := range serviceLogs(t, since) {
		var a secretReadLine
		if json.Unmarshal([]byte(l), &a) != nil || !a.Audit || a.Event != secretReadEvent || a.ReaderSub != sub {
			continue
		}
		if ts, ok := first[a.Pod]; !ok || a.TS.Before(ts) {
			first[a.Pod] = a.TS
		}
	}
	during := 0
	for i, p := range pods {
		ts, ok := first[consumerNS+"/"+p.Name]
		in := ok && !ts.Before(from) && !ts.After(to)
		if in {
			during++
		}
		t.Logf("pod %d %s: resolved at %s, during the Job: %v", i+1, p.Name, ts.Format(time.RFC3339Nano), in)
	}
	t.Logf("rotate-kek Job window %s to %s: %d of %d pods resolved inside it",
		from.Format(time.RFC3339), to.Format(time.RFC3339), during, len(pods))
	if during == 0 {
		t.Fatalf("no pod resolved while the rotate-kek Job ran (%s to %s)",
			from.Format(time.RFC3339), to.Format(time.RFC3339))
	}
}

// TestKEKRotationDuringStarts (journey 21, delivery half): while five
// contract pods start one after another, the rotate-kek Job of
// test/e2e/fixtures/rotate-kek-job.yaml runs. Pods 1 and 2 are created before
// the Job, 3 and 4 while it runs, and 5 after it completed; every one gets
// .status ok with the stored bytes, and at least one was answered between the
// Job's start and its completion. Afterwards user-secrets-kek has a new
// primary, every owner record names it, the Job's audit lines name the actor,
// and a retire-kek Job for the old primary succeeds and removes it.
func TestKEKRotationDuringStarts(t *testing.T) {
	readyForPods(t)
	api := mgmtClient(t)
	tok, sub := freshUser(t, "alice")
	key := newSecret("rotation_key", bind(consumerApp, "ROTATION_KEY"))
	putSecrets(t, api, tok, key)
	oldPrimary, oldIDs := kekState(t)
	t.Logf("master key before: primary %s, ids %v", oldPrimary, oldIDs)

	creator := creatorKube(t)
	since := time.Now()
	var pods []*corev1.Pod
	start := func() {
		pods = append(pods, createPodIn(t, creator, contractPod(contract{sub: sub})))
		time.Sleep(time.Second)
	}
	start()
	start()
	job := createAdminJob(t, adminJob(t))
	start()
	start()
	done, jobLog := waitAdminJob(t, job.Name)
	start()
	if _, ok := jobFinished(done); !ok {
		t.Fatalf("rotate-kek Job %s failed; log:\n%s", job.Name, jobLog)
	}
	t.Logf("rotate-kek Job ran %s-%s", done.Status.StartTime.Format(time.TimeOnly),
		done.Status.CompletionTime.Format(time.TimeOnly))

	t.Run("every start gets its secrets", func(t *testing.T) {
		for i, p := range pods {
			r := finishContractPod(t, p)
			t.Logf("pod %d %s: created %s, init container %s, .status %q", i+1, p.Name,
				p.CreationTimestamp.Format(time.TimeOnly), initWindow(r.done), r.report.status)
			fsGroup := checkInjected(t, r.created, false, false)
			checkFiles(t, r, fsGroup, false, wantFiles(key))
		}
	})

	t.Run("a start resolved while the Job ran", func(t *testing.T) {
		checkResolvedDuringJob(t, since, done, pods, sub)
	})

	newPrimary, ids := kekState(t)
	t.Logf("master key after rotate-kek: primary %s, ids %v", newPrimary, ids)
	if newPrimary == oldPrimary || !slices.Contains(ids, oldPrimary) || !slices.Contains(ids, newPrimary) {
		t.Fatalf("after rotate-kek: primary %s, ids %v; want a new primary and %s still held", newPrimary, ids, oldPrimary)
	}

	t.Run("audit lines name the actor and no value", func(t *testing.T) {
		events := keyEvents(jobLog)
		wantKeyEvent(t, events, "kek_created", newPrimary)
		wantKeyEvent(t, events, "kek_rotated", newPrimary+" rewrapped=")
		if !strings.Contains(jobLog, `"msg":"rotate-kek done"`) {
			t.Errorf("rotate-kek log has no done line:\n%s", jobLog)
		}
		if strings.Contains(jobLog, key.value) {
			t.Error("rotate-kek log carries a value")
		}
	})

	t.Run("every record names the new id", func(t *testing.T) {
		ctx := context.Background()
		st := store.NewKubernetesSecretStore(kube(t), serviceNS, time.Now)
		owners, err := st.ListOwners(ctx)
		if err != nil || len(owners) == 0 {
			t.Fatalf("list owners: %d, %v", len(owners), err)
		}
		for _, o := range owners {
			rec, _, err := st.Get(ctx, o)
			if err != nil {
				t.Fatalf("get record: %v", err)
			}
			if rec.DataKey.KEKID != newPrimary {
				t.Errorf("record of an owner names master key %s, want %s", rec.DataKey.KEKID, newPrimary)
			}
		}
		t.Logf("%d owner records, all under %s", len(owners), newPrimary)
	})

	t.Run("retire-kek of the old primary succeeds", func(t *testing.T) {
		log := runAdminJob(t, adminJob(t, "admin", "retire-kek", oldPrimary, "--actor", adminActor))
		wantKeyEvent(t, keyEvents(log), "kek_retired", oldPrimary)
		primary, ids := kekState(t)
		t.Logf("master key after retire-kek: primary %s, ids %v", primary, ids)
		if primary != newPrimary || slices.Contains(ids, oldPrimary) {
			t.Fatalf("after retire-kek %s: primary %s, ids %v; want primary %s and %s gone",
				oldPrimary, primary, ids, newPrimary, oldPrimary)
		}
	})
}

// restoreKEK writes backup back as user-secrets-kek: created when absent,
// its data replaced when present.
func restoreKEK(t *testing.T, backup *corev1.Secret) {
	t.Helper()
	ctx := context.Background()
	secrets := kube(t).CoreV1().Secrets(serviceNS)
	live, err := secrets.Get(ctx, kekSecretName, metav1.GetOptions{})
	switch {
	case apierrors.IsNotFound(err):
		_, err = secrets.Create(ctx, &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Name: kekSecretName, Namespace: serviceNS, Labels: backup.Labels},
			Type:       backup.Type,
			Data:       backup.Data,
		}, metav1.CreateOptions{})
	case err == nil:
		live.Data = backup.Data
		_, err = secrets.Update(ctx, live, metav1.UpdateOptions{})
	}
	if err != nil {
		t.Fatalf("restore %s: %v", kekSecretName, err)
	}
}

// servicePod is one running service replica.
type servicePod struct {
	name, ip string
	ready    bool
	restarts int32
}

// servicePods lists the running service pods that are not being deleted.
func servicePods(t *testing.T) []servicePod {
	t.Helper()
	pods, err := kube(t).CoreV1().Pods(serviceNS).List(context.Background(),
		metav1.ListOptions{LabelSelector: "app.kubernetes.io/name=" + releaseName})
	if err != nil {
		t.Fatalf("service pods: %v", err)
	}
	out := make([]servicePod, 0, len(pods.Items))
	for _, p := range pods.Items {
		if p.DeletionTimestamp != nil || p.Status.Phase != corev1.PodRunning || p.Status.PodIP == "" {
			continue
		}
		sp := servicePod{name: p.Name, ip: p.Status.PodIP}
		for _, c := range p.Status.Conditions {
			sp.ready = sp.ready || (c.Type == corev1.PodReady && c.Status == corev1.ConditionTrue)
		}
		for _, c := range p.Status.ContainerStatuses {
			sp.restarts += c.RestartCount
		}
		out = append(out, sp)
	}
	slices.SortFunc(out, func(a, b servicePod) int { return strings.Compare(a.name, b.name) })
	return out
}

// waitKEKUnavailable waits until want service pods run and each has logged
// at least one failed bootstrap retry, and returns them.
func waitKEKUnavailable(t *testing.T, want int) []servicePod {
	t.Helper()
	deadline := time.Now().Add(kekWaitTimeout)
	for {
		pods := servicePods(t)
		retried := 0
		if len(pods) == want {
			for _, p := range pods {
				if strings.Contains(podLog(t, serviceNS, p.name, releaseName), kekRetryMsg) {
					retried++
				}
			}
			if retried == want {
				return pods
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("within %s: %d running service pods (want %d), %d logged %q", kekWaitTimeout,
				len(pods), want, retried, kekRetryMsg)
		}
		time.Sleep(time.Second)
	}
}

// TestKEKMissingFailsClosedE2E (journey 21, fail-closed half): with owner
// records present, user-secrets-kek is deleted and the service restarted
// (scaled to zero and back, since a rolling restart keeps the old replicas
// while the new ones never become Ready). Every new replica stays not Ready,
// logs key_event kek_unavailable, and answers 503 kek_unavailable on the
// management API and on resolve; no new user-secrets-kek appears. Restoring
// the Secret from the backup (docs/operations.md, "Recover from 503
// kek_unavailable") brings the same replicas to Ready without a restart, and
// a new pod resolves the stored value. The Secret and the replica count are
// restored when the test ends, pass or fail.
func TestKEKMissingFailsClosedE2E(t *testing.T) {
	readyForPods(t)
	api := mgmtClient(t)
	tok, sub := freshUser(t, "alice")
	key := newSecret("kek_missing_key", bind(consumerApp, "KEK_MISSING_KEY"))
	putSecrets(t, api, tok, key)
	creator := creatorKube(t)
	// The resolve caller is created while the service is healthy; it sleeps,
	// and the test calls resolve from it on each replica's pod IP.
	caller := startWaitingPod(t, creator, consumerPod(sub, consumerApp, true, modeWait))

	ctx := context.Background()
	secrets := kube(t).CoreV1().Secrets(serviceNS)
	backup, err := secrets.Get(ctx, kekSecretName, metav1.GetOptions{})
	if err != nil {
		t.Fatalf("back up %s: %v", kekSecretName, err)
	}
	replicas := serviceReplicas(t)
	if replicas < 1 {
		t.Fatalf("deployment %s has %d replicas, want at least 1", releaseName, replicas)
	}
	// Registered before the delete, so the master key and the replicas come
	// back even when a later step fails.
	t.Cleanup(func() {
		restoreKEK(t, backup)
		if serviceReplicas(t) != replicas {
			scaleService(t, replicas)
		}
		_, tok := readyForPods(t)
		waitLandingPath(t, tok)
		t.Logf("%s restored and deployment %s at %d ready replicas", kekSecretName, releaseName, replicas)
	})

	if err := secrets.Delete(ctx, kekSecretName, metav1.DeleteOptions{}); err != nil {
		t.Fatalf("delete %s: %v", kekSecretName, err)
	}
	scaleService(t, 0)
	waitServiceGone(t)
	scaleService(t, replicas)
	pods := waitKEKUnavailable(t, int(replicas))

	for _, p := range pods {
		t.Run("replica "+p.name, func(t *testing.T) {
			if p.ready {
				t.Errorf("replica is Ready without a master key")
			}
			kekLines := 0
			for _, e := range keyEvents(podLog(t, serviceNS, p.name, releaseName)) {
				if e.KeyEvent == "kek_unavailable" && e.Detail == "records_exist" {
					kekLines++
				}
			}
			if kekLines == 0 {
				t.Errorf("no key_event kek_unavailable (records_exist) line")
			}
			mgmt := portForwardMgmt(t, serviceNS, "pod/"+p.name, true)
			status, body := mgmt.mustDo(t, http.MethodGet, "/api/v1/secrets", tok, nil)
			if status != http.StatusServiceUnavailable || strings.TrimSpace(string(body)) != `{"error":"kek_unavailable"}` {
				t.Errorf("management GET: status %d body %s, want 503 kek_unavailable", status, body)
			}
			ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
			defer cancel()
			out, err := run(ctx, "kubectl", "-n", consumerNS, "exec", caller.Name, "-c", "curl", "--",
				"sh", "-c", resolveAtScript, "sh", p.ip)
			if err != nil {
				t.Fatalf("kubectl exec in %s: %v", caller.Name, err)
			}
			checkError(t, parseResolveOutput(t, out), http.StatusServiceUnavailable, "kek_unavailable")
			t.Logf("replica %s: not Ready, %d kek_unavailable lines, management and resolve 503 kek_unavailable",
				p.name, kekLines)
		})
	}

	if _, err := secrets.Get(ctx, kekSecretName, metav1.GetOptions{}); !apierrors.IsNotFound(err) {
		t.Fatalf("%s after the replicas retried: %v, want NotFound (no new master key)", kekSecretName, err)
	}

	t.Run("restoring the Secret recovers without a restart", func(t *testing.T) {
		restoreKEK(t, backup)
		deadline := time.Now().Add(kekWaitTimeout)
		for {
			now := servicePods(t)
			ready := 0
			for _, p := range now {
				if p.ready {
					ready++
				}
			}
			if ready == len(pods) && len(now) == len(pods) {
				for i, p := range now {
					if p.name != pods[i].name || p.restarts != pods[i].restarts {
						t.Fatalf("replica %s (restarts %d) replaced or restarted, want %s with %d restarts",
							p.name, p.restarts, pods[i].name, pods[i].restarts)
					}
				}
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("%d of %d replicas Ready within %s of the restore", ready, len(pods), kekWaitTimeout)
			}
			time.Sleep(time.Second)
		}
		readyForPods(t)
		_, r := resolveOnce(t, creator, consumerPod(sub, consumerApp, true, modeOnce))
		checkSecrets(t, r, wantDelivered(key))
	})
}
