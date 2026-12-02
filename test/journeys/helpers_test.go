//go:build journeys

// Package journeys drives the chart installed through Argo CD on a real
// Nebari: the Tier 3 deployment of .github/workflows/journeys.yml. It reads
// KUBECONFIG, NEBARI_DOMAIN, KEYCLOAK_ISSUER (the nebari realm's issuer, the
// value of the chart's keycloak.issuers) and JOURNEY_USER/JOURNEY_PASSWORD
// (written by test/journeys/seed-keycloak.sh) from the environment.
package journeys

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	admissionv1 "k8s.io/api/admission/v1"
	authenticationv1 "k8s.io/api/authentication/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
	"k8s.io/utils/ptr"

	"github.com/nebari-dev/nebari-user-secrets/internal/model"
	"github.com/nebari-dev/nebari-user-secrets/test/journeys/catalog"
)

// Values shared with test/journeys/gitops, seed-keycloak.sh and NIC.
const (
	// serviceNS is the namespace cluster/ is built for and the chart's
	// Application deploys to.
	serviceNS   = "us-system"
	releaseName = "user-secrets"
	serviceHost = "user-secrets." + serviceNS + ".svc"
	tlsSecret   = "user-secrets-tls"
	guardState  = "user-secrets-guard-state"

	// NIC's trust bundle, projected into every namespace.
	bundleName = "nebari-trust-bundle"
	bundleKey  = "ca-certificates.crt"
	caIssuer   = "nebari-ca-issuer"

	// NIC's landing namespace, and the landing frontend's selector labels
	// that values-nebari.yaml admits to the management port. The proxy pod
	// leaves out app.kubernetes.io/instance so the landing frontend's own
	// Service does not select it.
	landingNS    = "nebari-system"
	landingProxy = "journeys-landing-proxy"
	socatImage   = "alpine/socat:1.8.1.1"

	// NIC's Keycloak Service (pkg/argocd/writer.go KeycloakServiceURL) and the
	// client and app the journeys use.
	keycloakNS   = "keycloak"
	keycloakSvc  = "svc/keycloak-keycloakx-http"
	keycloakPort = "8080"
	realm        = "nebari"
	clientID     = "user-secrets-journeys"
	consumerApp  = "test-consumer"

	argoNS = "argocd"
)

var landingLabels = map[string]string{
	"app.kubernetes.io/name":      "nebari-landing",
	"app.kubernetes.io/component": "frontend",
}

// mustEnv returns the environment variable key, failing the test when it is
// unset: every value comes from the Tier 3 workflow.
func mustEnv(t *testing.T, key string) string {
	t.Helper()
	v := os.Getenv(key)
	if v == "" {
		t.Fatalf("%s is not set (the Tier 3 workflow sets it)", key)
	}
	return v
}

var restConfig = sync.OnceValues(func() (*rest.Config, error) {
	return clientcmd.BuildConfigFromFlags("", os.Getenv("KUBECONFIG"))
})

// kube returns a client for the Tier 3 cluster.
func kube(t *testing.T) *kubernetes.Clientset {
	t.Helper()
	rc, err := restConfig()
	if err != nil {
		t.Fatalf("kubeconfig: %v", err)
	}
	cs, err := kubernetes.NewForConfig(rc)
	if err != nil {
		t.Fatalf("kube client: %v", err)
	}
	return cs
}

// dyn returns a dynamic client, for Argo CD and cert-manager resources.
func dyn(t *testing.T) *dynamic.DynamicClient {
	t.Helper()
	rc, err := restConfig()
	if err != nil {
		t.Fatalf("kubeconfig: %v", err)
	}
	d, err := dynamic.NewForConfig(rc)
	if err != nil {
		t.Fatalf("dynamic client: %v", err)
	}
	return d
}

// eventually calls check every 2 s until it returns nil or timeout passes,
// then fails with its last error.
func eventually(t *testing.T, timeout time.Duration, what string, check func() error) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		err := check()
		if err == nil {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s not within %s: %v", what, timeout, err)
		}
		time.Sleep(2 * time.Second)
	}
}

var forwardRE = regexp.MustCompile(`Forwarding from 127\.0\.0\.1:(\d+)`)

// portForward runs kubectl port-forward to port of target in ns for the rest
// of the test and returns the local port.
func portForward(t *testing.T, ns, target, port string) string {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	cmd := exec.CommandContext(ctx, "kubectl", "-n", ns, "port-forward", target, ":"+port)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		cancel()
		t.Fatalf("port-forward pipe: %v", err)
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		cancel()
		t.Fatalf("port-forward: %v", err)
	}
	t.Cleanup(func() {
		cancel()
		_ = cmd.Wait()
	})
	portc := make(chan string, 1)
	go func() {
		defer close(portc)
		sc := bufio.NewScanner(stdout)
		for sc.Scan() {
			if m := forwardRE.FindStringSubmatch(sc.Text()); m != nil {
				portc <- m[1]
				break
			}
		}
		_, _ = io.Copy(io.Discard, stdout)
	}()
	select {
	case p, ok := <-portc:
		if !ok {
			_ = cmd.Wait()
			t.Fatalf("port-forward to %s/%s exited: %s", ns, target, stderr.String())
		}
		return p
	case <-time.After(30 * time.Second):
		t.Fatalf("port-forward to %s/%s did not start: %s", ns, target, stderr.String())
	}
	return ""
}

// userToken returns an access token for the journey user from the password
// grant of clientID, requested from Keycloak's in-cluster Service. Keycloak
// puts its configured external hostname in iss whichever address it is
// reached on.
func userToken(t *testing.T) string {
	t.Helper()
	port := portForward(t, keycloakNS, keycloakSvc, keycloakPort)
	form := url.Values{
		"grant_type": {"password"},
		"client_id":  {clientID},
		"username":   {mustEnv(t, "JOURNEY_USER")},
		"password":   {mustEnv(t, "JOURNEY_PASSWORD")},
	}
	client := &http.Client{Timeout: 20 * time.Second}
	resp, err := client.PostForm("http://127.0.0.1:"+port+"/realms/"+realm+"/protocol/openid-connect/token", form)
	if err != nil {
		t.Fatalf("token request: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	var body struct {
		AccessToken string `json:"access_token"`
		Error       string `json:"error"`
		Description string `json:"error_description"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatalf("token response (HTTP %d): %v", resp.StatusCode, err)
	}
	if body.AccessToken == "" {
		t.Fatalf("no token for the journey user (HTTP %d): %s %s", resp.StatusCode, body.Error, body.Description)
	}
	return body.AccessToken
}

// tokenClaims are the claims the journeys read from their own token
// (unverified: the test only reads what Keycloak just issued it).
type tokenClaims struct {
	Iss string `json:"iss"`
	Azp string `json:"azp"`
	Sub string `json:"sub"`
}

func claims(t *testing.T, tok string) tokenClaims {
	t.Helper()
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		t.Fatalf("token has %d parts, want 3", len(parts))
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatalf("decode token payload: %v", err)
	}
	var c tokenClaims
	if err := json.Unmarshal(payload, &c); err != nil {
		t.Fatalf("token payload: %v", err)
	}
	return c
}

// trustBundle returns a pool holding only nebari-trust-bundle's certificates
// as projected into ns (never the system pool), and the parsed certificates.
func trustBundle(t *testing.T, ns string) (*x509.CertPool, []*x509.Certificate) {
	t.Helper()
	cm, err := kube(t).CoreV1().ConfigMaps(ns).Get(context.Background(), bundleName, metav1.GetOptions{})
	if err != nil {
		t.Fatalf("get %s/%s: %v", ns, bundleName, err)
	}
	certs := parseCerts(t, []byte(cm.Data[bundleKey]))
	pool := x509.NewCertPool()
	for _, c := range certs {
		pool.AddCert(c)
	}
	return pool, certs
}

// parseCerts decodes every CERTIFICATE block in pemData.
func parseCerts(t *testing.T, pemData []byte) []*x509.Certificate {
	t.Helper()
	var out []*x509.Certificate
	for {
		var block *pem.Block
		block, pemData = pem.Decode(pemData)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			t.Fatalf("parse certificate: %v", err)
		}
		out = append(out, c)
	}
	if len(out) == 0 {
		t.Fatal("no certificate in PEM data")
	}
	return out
}

// ensureLandingProxy starts (once per cluster) a pod in the landing
// namespace with the landing frontend's labels that forwards its :8444 to the
// service, the reach method of test/e2e: the chart's NetworkPolicy admits it
// to the management port.
func ensureLandingProxy(t *testing.T) {
	t.Helper()
	pods := kube(t).CoreV1().Pods(landingNS)
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: landingProxy, Labels: landingLabels},
		Spec: corev1.PodSpec{
			Containers: []corev1.Container{{
				Name:  "socat",
				Image: socatImage,
				Args:  []string{"TCP-LISTEN:8444,fork,reuseaddr", "TCP:" + serviceHost + ":8444"},
				Ports: []corev1.ContainerPort{{ContainerPort: 8444}},
			}},
		},
	}
	_, err := pods.Create(context.Background(), pod, metav1.CreateOptions{})
	if err != nil && !apierrors.IsAlreadyExists(err) {
		t.Fatalf("create %s/%s: %v", landingNS, landingProxy, err)
	}
	eventually(t, 3*time.Minute, landingProxy+" ready", func() error {
		p, err := pods.Get(context.Background(), landingProxy, metav1.GetOptions{})
		if err != nil {
			return err
		}
		for _, c := range p.Status.Conditions {
			if c.Type == corev1.PodReady && c.Status == corev1.ConditionTrue {
				return nil
			}
		}
		return fmt.Errorf("phase %s", p.Status.Phase)
	})
}

// mgmtAPI calls the management API through a port-forward to the landing
// proxy, trusting only the trust bundle and checking the certificate for
// user-secrets.<ns>.svc, since the dial target is localhost.
type mgmtAPI struct {
	base   string
	client *http.Client
}

func mgmtClient(t *testing.T) *mgmtAPI {
	t.Helper()
	ensureLandingProxy(t)
	port := portForward(t, landingNS, "pod/"+landingProxy, "8444")
	pool, _ := trustBundle(t, landingNS)
	tr := &http.Transport{
		TLSClientConfig:   &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool, ServerName: serviceHost},
		DisableKeepAlives: true,
	}
	return &mgmtAPI{base: "https://127.0.0.1:" + port, client: &http.Client{Transport: tr, Timeout: 10 * time.Second}}
}

// do sends a request with the bearer token and a JSON body (when body is
// non-nil), failing the test on a transport error, and returns the status
// and response body.
func (m *mgmtAPI) do(t *testing.T, method, path, token string, body any) (int, []byte) {
	t.Helper()
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, m.base+path, rd)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := m.client.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("%s %s: read body: %v", method, path, err)
	}
	return resp.StatusCode, b
}

// Consumer-contract values shared with gitops/values-nebari.yaml, which
// registers app test-consumer with workload test-consumer/tc-workload and
// the creator tc-creator (docs/architecture/contracts.md, "Consumer
// contract").
const (
	consumerNS       = "test-consumer"
	workloadSA       = "tc-workload"
	creatorSA        = "tc-creator"
	creatorUser      = "system:serviceaccount:" + consumerNS + ":" + creatorSA
	labelUserSecrets = "nebari.dev/user-secrets"
	annotationSub    = "nebari.dev/user-secrets-sub"
	annotationApp    = "nebari.dev/user-secrets-app"
	pssEnforce       = "pod-security.kubernetes.io/enforce"
	pssRestricted    = "restricted"
	filesDir         = "/var/run/nebari/secrets"
	initName         = "user-secrets-init"
	mainName         = "main"
	injectorName     = "user-secrets-injector"
	injectorPort     = "9443"
	podTimeout       = 4 * time.Minute
)

// repoPath resolves a path relative to the repository root (tests run in
// test/journeys).
func repoPath(rel string) string {
	p, err := filepath.Abs(filepath.Join("..", "..", rel))
	if err != nil {
		panic(err)
	}
	return p
}

var pins = sync.OnceValues(func() (catalog.Pins, error) {
	f, err := os.Open(repoPath("ci/pins.env"))
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	return catalog.LoadPins(f)
})

// pin returns key's value from ci/pins.env, failing the test when it is
// missing.
func pin(t *testing.T, key string) string {
	t.Helper()
	p, err := pins()
	if err != nil {
		t.Fatalf("ci/pins.env: %v", err)
	}
	if p[key] == "" {
		t.Fatalf("ci/pins.env has no %s", key)
	}
	return p[key]
}

// ensureConsumer makes the registered workload namespace ready for contract
// pods, idempotently: Pod Security "restricted" enforced, the workload and
// creator ServiceAccounts (no automounted token), and the creator allowed to
// create pods there. The workflow creates the namespace before the chart
// syncs; the chart values register the app and the creator.
func ensureConsumer(t *testing.T) {
	t.Helper()
	ctx := context.Background()
	cs := kube(t)
	ns, err := cs.CoreV1().Namespaces().Get(ctx, consumerNS, metav1.GetOptions{})
	if err != nil {
		t.Fatalf("namespace %s (the Tier 3 workflow creates it): %v", consumerNS, err)
	}
	if ns.Labels[pssEnforce] != pssRestricted {
		if ns.Labels == nil {
			ns.Labels = map[string]string{}
		}
		ns.Labels[pssEnforce] = pssRestricted
		if _, err := cs.CoreV1().Namespaces().Update(ctx, ns, metav1.UpdateOptions{}); err != nil {
			t.Fatalf("label namespace %s %s=restricted: %v", consumerNS, pssEnforce, err)
		}
	}
	for _, name := range []string{workloadSA, creatorSA} {
		_, err := cs.CoreV1().ServiceAccounts(consumerNS).Create(ctx, &corev1.ServiceAccount{
			ObjectMeta:                   metav1.ObjectMeta{Name: name},
			AutomountServiceAccountToken: ptr.To(false),
		}, metav1.CreateOptions{})
		if err != nil && !apierrors.IsAlreadyExists(err) {
			t.Fatalf("create ServiceAccount %s/%s: %v", consumerNS, name, err)
		}
	}
	_, err = cs.RbacV1().RoleBindings(consumerNS).Create(ctx, &rbacv1.RoleBinding{
		ObjectMeta: metav1.ObjectMeta{Name: creatorSA + "-edit"},
		RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: "edit"},
		Subjects:   []rbacv1.Subject{{Kind: rbacv1.ServiceAccountKind, Name: creatorSA, Namespace: consumerNS}},
	}, metav1.CreateOptions{})
	if err != nil && !apierrors.IsAlreadyExists(err) {
		t.Fatalf("create RoleBinding %s/%s-edit: %v", consumerNS, creatorSA, err)
	}
}

// creatorKube returns a client that impersonates the registered creator, so
// policy B sees its username on the pod create.
func creatorKube(t *testing.T) *kubernetes.Clientset {
	t.Helper()
	rc, err := restConfig()
	if err != nil {
		t.Fatalf("kubeconfig: %v", err)
	}
	rc = rest.CopyConfig(rc)
	rc.Impersonate = rest.ImpersonationConfig{UserName: creatorUser}
	cs, err := kubernetes.NewForConfig(rc)
	if err != nil {
		t.Fatalf("creator client: %v", err)
	}
	return cs
}

// waitPastVerifiedSince waits for a verified guard, then until the stored
// verifiedSince is more than a second in the past, so a pod created now is
// not refused pod_predates_guard (creationTimestamp and verifiedSince are
// compared at whole seconds; the kind API server shares the runner's clock).
func waitPastVerifiedSince(t *testing.T) {
	t.Helper()
	guardVerified(t)
	cm, err := kube(t).CoreV1().ConfigMaps(serviceNS).Get(context.Background(), guardState, metav1.GetOptions{})
	if err != nil {
		t.Fatalf("get %s/%s: %v", serviceNS, guardState, err)
	}
	vs, err := time.Parse(time.RFC3339, cm.Data["verifiedSince"])
	if err != nil {
		t.Fatalf("verifiedSince %q: %v", cm.Data["verifiedSince"], err)
	}
	wait := time.Until(vs.Add(1500 * time.Millisecond))
	if wait > time.Minute {
		t.Fatalf("verifiedSince %s is more than a minute ahead", vs.Format(time.RFC3339))
	}
	if wait > 0 {
		t.Logf("waiting %s for verifiedSince %s to pass", wait.Round(time.Second), vs.Format(time.RFC3339))
		time.Sleep(wait)
	}
}

// resetRecord deletes sub's owner record and status Secrets, so a journey
// starts from an empty record as a new user would, also on a rerun against a
// kept cluster.
func resetRecord(t *testing.T, sub string) {
	t.Helper()
	secrets := kube(t).CoreV1().Secrets(serviceNS)
	for _, name := range []string{model.SecretName(sub), model.StatusSecretName(sub)} {
		err := secrets.Delete(context.Background(), name, metav1.DeleteOptions{})
		if err != nil && !apierrors.IsNotFound(err) {
			t.Fatalf("delete %s/%s: %v", serviceNS, name, err)
		}
	}
}

// putSecret stores value under name with bindings and requires wantStatus
// (201 created, 200 updated). The value never appears in a message.
func putSecret(t *testing.T, api *mgmtAPI, tok, name, value string, wantStatus int, bindings ...model.Binding) {
	t.Helper()
	if bindings == nil {
		bindings = []model.Binding{}
	}
	status, body := api.do(t, http.MethodPut, "/api/v1/secrets/"+name, tok, putBody{
		ValueB64: base64.StdEncoding.EncodeToString([]byte(value)),
		Bindings: bindings,
	})
	if status != wantStatus {
		t.Fatalf("PUT %s: status %d, want %d; body %s", name, status, wantStatus, body)
	}
}

// contractScript prints, without any value, whether the files directory
// exists, the .status line and each secret file's name and SHA-256.
const contractScript = `echo "DIR:$(test -d ` + filesDir + ` && echo present || echo absent)"
cd ` + filesDir + ` 2>/dev/null || { echo "STATUS:absent"; exit 0; }
echo "STATUS:$(cat .status 2>/dev/null || echo absent)"
for f in NEBARI_SECRET_*; do
  [ -e "$f" ] || continue
  echo "FILE:$f:$(sha256sum < "$f" | cut -d' ' -f1)"
done
`

// contractPod is a pod built per the consumer contract and nothing else: the
// registered workload ServiceAccount (token not automounted), the label and
// the sub and app annotations. No init container, volume, mount, token or
// fsGroup: the injector adds those. The only other settings are what Pod
// Security "restricted" requires, with the workload running as 1000:1000 as
// a notebook does.
func contractPod(t *testing.T, sub string) *corev1.Pod {
	t.Helper()
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			GenerateName: "tc-contract-",
			Namespace:    consumerNS,
			Labels:       map[string]string{labelUserSecrets: "true"},
			Annotations:  map[string]string{annotationSub: sub, annotationApp: consumerApp},
		},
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
				Name:    mainName,
				Image:   pin(t, "CURL_IMAGE"),
				Command: []string{"sh", "-c", contractScript},
				SecurityContext: &corev1.SecurityContext{
					RunAsUser:                ptr.To(int64(1000)),
					RunAsGroup:               ptr.To(int64(1000)),
					AllowPrivilegeEscalation: ptr.To(false),
					ReadOnlyRootFilesystem:   ptr.To(true),
					Capabilities:             &corev1.Capabilities{Drop: []corev1.Capability{"ALL"}},
				},
			}},
		},
	}
}

// contractRun is one contract pod: as the API server stored it (after every
// mutating webhook), its final state and its report.
type contractRun struct {
	created *corev1.Pod
	done    *corev1.Pod
	dir     string
	status  string
	files   map[string]string // name -> sha256
}

// runContractPod creates a contract pod for sub as the registered creator,
// waits for it to finish, reads its report and deletes it when the test
// ends.
func runContractPod(t *testing.T, sub string) contractRun {
	t.Helper()
	ctx := context.Background()
	created, err := creatorKube(t).CoreV1().Pods(consumerNS).Create(ctx, contractPod(t, sub), metav1.CreateOptions{})
	if err != nil {
		t.Fatalf("create contract pod as %s: %v", creatorUser, err)
	}
	t.Cleanup(func() {
		_ = kube(t).CoreV1().Pods(consumerNS).Delete(context.Background(), created.Name,
			metav1.DeleteOptions{GracePeriodSeconds: ptr.To(int64(0))})
	})
	r := contractRun{created: created, files: map[string]string{}}
	eventually(t, podTimeout, "pod "+created.Name+" finished", func() error {
		p, err := kube(t).CoreV1().Pods(consumerNS).Get(ctx, created.Name, metav1.GetOptions{})
		if err != nil {
			return err
		}
		r.done = p
		if p.Status.Phase != corev1.PodSucceeded && p.Status.Phase != corev1.PodFailed {
			return fmt.Errorf("phase %s; init %+v", p.Status.Phase, p.Status.InitContainerStatuses)
		}
		return nil
	})
	raw, err := kube(t).CoreV1().Pods(consumerNS).GetLogs(created.Name, &corev1.PodLogOptions{Container: mainName}).
		DoRaw(ctx)
	if err != nil {
		t.Fatalf("logs of %s: %v", created.Name, err)
	}
	for line := range strings.SplitSeq(string(raw), "\n") {
		switch {
		case strings.HasPrefix(line, "DIR:"):
			r.dir = strings.TrimPrefix(line, "DIR:")
		case strings.HasPrefix(line, "STATUS:"):
			r.status = strings.TrimPrefix(line, "STATUS:")
		case strings.HasPrefix(line, "FILE:"):
			if name, hash, ok := strings.Cut(strings.TrimPrefix(line, "FILE:"), ":"); ok {
				r.files[name] = hash
			}
		}
	}
	t.Logf("pod %s: phase %s, dir %s, .status %q, files %v", created.Name, r.done.Status.Phase, r.dir, r.status,
		slices.Sorted(maps.Keys(r.files)))
	return r
}

// sha returns the hex SHA-256 of s, as the contract script prints it.
func sha(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

// checkDelivered requires a Succeeded pod whose .status is "ok <len(want)>"
// and whose files are exactly want (delivered name -> value), compared by
// hash. Messages name files, never values.
func checkDelivered(t *testing.T, r contractRun, want map[string]string) {
	t.Helper()
	if r.done.Status.Phase != corev1.PodSucceeded {
		t.Fatalf("pod phase %s, want Succeeded", r.done.Status.Phase)
	}
	if ws := "ok " + strconv.Itoa(len(want)); r.status != ws {
		t.Fatalf(".status %q, want %q", r.status, ws)
	}
	if got, w := slices.Sorted(maps.Keys(r.files)), slices.Sorted(maps.Keys(want)); !slices.Equal(got, w) {
		t.Fatalf("files %v, want %v", got, w)
	}
	for name, v := range want {
		if r.files[name] != sha(v) {
			t.Errorf("%s does not hold the stored bytes", name)
		}
	}
}

// checkInjected requires the injector's pieces on the stored pod: its init
// container and the files volume mounted in the workload container.
func checkInjected(t *testing.T, p *corev1.Pod) {
	t.Helper()
	if len(p.Spec.InitContainers) != 1 || p.Spec.InitContainers[0].Name != initName {
		names := make([]string, 0, len(p.Spec.InitContainers))
		for _, c := range p.Spec.InitContainers {
			names = append(names, c.Name)
		}
		t.Fatalf("init containers %v, want only %s added by the injector", names, initName)
	}
	for _, m := range p.Spec.Containers[0].VolumeMounts {
		if m.MountPath == filesDir {
			return
		}
	}
	t.Fatalf("workload container does not mount %s", filesDir)
}

// reinvoke sends the stored pod to one service replica's injector as the API
// server's reinvocation would (AdmissionReview v1, CREATE, by the creator)
// and returns the response. The replica is reached by port-forward; the
// certificate is checked for the Service name against the trust bundle.
func reinvoke(t *testing.T, pod *corev1.Pod) *admissionv1.AdmissionResponse {
	t.Helper()
	pods, err := kube(t).CoreV1().Pods(serviceNS).List(context.Background(),
		metav1.ListOptions{LabelSelector: "app.kubernetes.io/name=" + releaseName})
	if err != nil || len(pods.Items) == 0 {
		t.Fatalf("service pods: %d, %v", len(pods.Items), err)
	}
	port := portForward(t, serviceNS, "pod/"+pods.Items[0].Name, injectorPort)
	raw, err := json.Marshal(pod)
	if err != nil {
		t.Fatal(err)
	}
	review := admissionv1.AdmissionReview{
		TypeMeta: metav1.TypeMeta{APIVersion: "admission.k8s.io/v1", Kind: "AdmissionReview"},
		Request: &admissionv1.AdmissionRequest{
			UID:       types.UID(rand.Text()),
			Kind:      metav1.GroupVersionKind{Version: "v1", Kind: "Pod"},
			Resource:  metav1.GroupVersionResource{Version: "v1", Resource: "pods"},
			Namespace: pod.Namespace,
			Operation: admissionv1.Create,
			UserInfo:  authenticationv1.UserInfo{Username: creatorUser},
			Object:    runtime.RawExtension{Raw: raw},
		},
	}
	body, err := json.Marshal(review)
	if err != nil {
		t.Fatal(err)
	}
	pool, _ := trustBundle(t, serviceNS)
	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool, ServerName: serviceHost},
	}}
	resp, err := client.Post("https://127.0.0.1:"+port+"/inject?timeout=5s", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatalf("POST /inject: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(resp.Body)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /inject: HTTP %d, %v: %s", resp.StatusCode, err, b)
	}
	var out admissionv1.AdmissionReview
	if err := json.Unmarshal(b, &out); err != nil || out.Response == nil {
		t.Fatalf("decode AdmissionReview response: %v: %s", err, b)
	}
	if out.Response.UID != review.Request.UID {
		t.Fatalf("response uid %q, want %q", out.Response.UID, review.Request.UID)
	}
	return out.Response
}
