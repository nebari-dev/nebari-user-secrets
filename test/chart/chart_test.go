package chart_test

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/yaml"
	"k8s.io/pod-security-admission/api"
	"k8s.io/pod-security-admission/policy"
	sigsyaml "sigs.k8s.io/yaml"

	"github.com/nebari-dev/nebari-user-secrets/internal/config"
	"github.com/nebari-dev/nebari-user-secrets/internal/registry"
)

const (
	chartDir   = "../../chart"
	valuesFile = "../../chart/ci/lint-values.yaml"
	releaseNS  = "us-system"
	// serviceName names the Role and the ServiceAccount.
	serviceName = "user-secrets"
	kindRole    = "Role"
	kindCM      = "ConfigMap"
)

// object is the part of a manifest these tests inspect.
type object struct {
	Kind     string `json:"kind"`
	Metadata struct {
		Name string `json:"name"`
	} `json:"metadata"`
	Spec map[string]any    `json:"spec"`
	Data map[string]string `json:"data"`
	Raw  []byte            `json:"-"`
}

// helmTemplate renders the chart with the test values plus extra --set args.
func helmTemplate(t *testing.T, sets ...string) (string, error) {
	t.Helper()
	args := []string{"template", "user-secrets", chartDir, "--namespace", releaseNS, "-f", valuesFile}
	for _, s := range sets {
		args = append(args, "--set", s)
	}
	return runHelm(args...)
}

func runHelm(args ...string) (string, error) {
	var out, errb bytes.Buffer
	cmd := exec.Command("helm", args...)
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("helm template: %w: %s", err, errb.String())
	}
	return out.String(), nil
}

// helmTemplateDefaults renders the chart with its own values only.
func helmTemplateDefaults() error {
	cmd := exec.Command("helm", "template", "user-secrets", chartDir, "--namespace", releaseNS)
	var errb bytes.Buffer
	cmd.Stderr = &errb
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("helm template: %w: %s", err, errb.String())
	}
	return nil
}

func render(t *testing.T) []object {
	t.Helper()
	out, err := helmTemplate(t)
	if err != nil {
		t.Fatal(err)
	}
	return parse(t, out)
}

func parse(t *testing.T, manifest string) []object {
	t.Helper()
	dec := yaml.NewYAMLOrJSONDecoder(strings.NewReader(manifest), 4096)
	var objs []object
	for {
		var raw map[string]any
		if err := dec.Decode(&raw); err != nil {
			if err.Error() == "EOF" {
				break
			}
			t.Fatalf("decode: %v", err)
		}
		if len(raw) == 0 {
			continue
		}
		b, err := sigsyaml.Marshal(raw)
		if err != nil {
			t.Fatal(err)
		}
		var o object
		if err := sigsyaml.Unmarshal(b, &o); err != nil {
			t.Fatal(err)
		}
		o.Raw = b
		objs = append(objs, o)
	}
	return objs
}

func find(t *testing.T, objs []object, kind string) object {
	t.Helper()
	for _, o := range objs {
		if o.Kind == kind {
			return o
		}
	}
	t.Fatalf("no %s rendered", kind)
	return object{}
}

func TestNoExternalSurface(t *testing.T) {
	objs := render(t)
	forbidden := map[string]bool{"NebariApp": true, "HTTPRoute": true, "Ingress": true}
	for _, o := range objs {
		if forbidden[o.Kind] {
			t.Errorf("forbidden kind %s/%s rendered", o.Kind, o.Metadata.Name)
		}
		if o.Kind == "Service" {
			if typ, _ := o.Spec["type"].(string); typ == "LoadBalancer" || typ == "NodePort" {
				t.Errorf("service %s has type %s", o.Metadata.Name, typ)
			}
		}
	}
}

func TestNetworkPolicyPorts(t *testing.T) {
	tests := []struct {
		name          string
		sets          []string
		wantResolveNS []string // nil: no 8443 rule
	}{
		{name: "registered workload namespaces, unique and sorted", wantResolveNS: []string{"dask-gateway", "jupyterhub"}},
		{name: "one workload namespace", sets: []string{"registry.apps[1].workloads=null"},
			wantResolveNS: []string{"jupyterhub"}},
		{name: "no workloads, no resolve rule", sets: []string{"registry.apps=null", "registry.creators=null"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			out, err := helmTemplate(t, tt.sets...)
			if err != nil {
				t.Fatal(err)
			}
			objs := parse(t, out)
			nps := 0
			for _, o := range objs {
				if o.Kind == "NetworkPolicy" {
					nps++
				}
			}
			if nps != 1 {
				t.Fatalf("want exactly one NetworkPolicy, got %d", nps)
			}
			np := find(t, objs, "NetworkPolicy")
			var whole struct {
				Spec struct {
					PolicyTypes []string `json:"policyTypes"`
					Ingress     []npRule `json:"ingress"`
				} `json:"spec"`
			}
			if err := sigsyaml.Unmarshal(np.Raw, &whole); err != nil {
				t.Fatal(err)
			}
			spec := whole.Spec
			if len(spec.PolicyTypes) != 1 || spec.PolicyTypes[0] != "Ingress" {
				t.Fatalf("policyTypes = %v, want [Ingress]", spec.PolicyTypes)
			}
			wantRules := 2 // management and injector
			if tt.wantResolveNS != nil {
				wantRules = 3
			}
			if len(spec.Ingress) != wantRules {
				t.Fatalf("want %d ingress rules, got %d", wantRules, len(spec.Ingress))
			}
			byPort := map[int]npRule{}
			for _, r := range spec.Ingress {
				if len(r.Ports) != 1 || r.Ports[0].Protocol != "TCP" {
					t.Fatalf("rule ports = %+v, want one TCP port per rule", r.Ports)
				}
				byPort[r.Ports[0].Port] = r
			}

			checkManagementRule(t, byPort)
			checkResolveRule(t, byPort, tt.wantResolveNS)
			checkInjectorRule(t, byPort)
		})
	}
}

// npRule is the part of a NetworkPolicy ingress rule the tests inspect.
type npRule struct {
	From []struct {
		NamespaceSelector *struct {
			MatchLabels      map[string]string `json:"matchLabels"`
			MatchExpressions []struct {
				Key      string   `json:"key"`
				Operator string   `json:"operator"`
				Values   []string `json:"values"`
			} `json:"matchExpressions"`
		} `json:"namespaceSelector"`
		PodSelector *struct {
			MatchLabels map[string]string `json:"matchLabels"`
		} `json:"podSelector"`
	} `json:"from"`
	Ports []struct {
		Port     int    `json:"port"`
		Protocol string `json:"protocol"`
	} `json:"ports"`
}

// checkManagementRule: 8444 from the landing pods only, unchanged.
func checkManagementRule(t *testing.T, byPort map[int]npRule) {
	t.Helper()
	m, ok := byPort[8444]
	if !ok || len(m.From) != 1 {
		t.Fatalf("8444 rule = %+v, want one from entry", m)
	}
	f := m.From[0]
	if f.NamespaceSelector == nil || f.PodSelector == nil {
		t.Fatalf("8444 from = %+v, want namespace and pod selectors", f)
	}
	nsSel := f.NamespaceSelector
	if nsSel.MatchLabels["kubernetes.io/metadata.name"] != "nebari-system" || len(nsSel.MatchExpressions) != 0 {
		t.Errorf("namespace selector = %+v, want nebari-system", nsSel)
	}
	if got := f.PodSelector.MatchLabels["app.kubernetes.io/name"]; got != "nebari-landing" {
		t.Errorf("pod selector = %v, want the landing selector", f.PodSelector.MatchLabels)
	}
}

// checkInjectorRule: 9443 from any source (the API server's address depends
// on the cluster), as a rule with no from entries.
func checkInjectorRule(t *testing.T, byPort map[int]npRule) {
	t.Helper()
	r, ok := byPort[9443]
	if !ok {
		t.Fatal("no 9443 rule")
	}
	if len(r.From) != 0 {
		t.Errorf("9443 from = %+v, want none (any source)", r.From)
	}
}

// checkResolveRule: 8443 from any pod in the registered workload namespaces,
// and no rule at all when there are none.
func checkResolveRule(t *testing.T, byPort map[int]npRule, wantNS []string) {
	t.Helper()
	res, ok := byPort[8443]
	if wantNS == nil {
		if ok {
			t.Fatalf("unexpected 8443 rule %+v", res)
		}
		return
	}
	if !ok || len(res.From) != 1 {
		t.Fatalf("8443 rule = %+v, want one from entry", res)
	}
	rf := res.From[0]
	if rf.PodSelector != nil || rf.NamespaceSelector == nil || len(rf.NamespaceSelector.MatchLabels) != 0 ||
		len(rf.NamespaceSelector.MatchExpressions) != 1 {
		t.Fatalf("8443 from = %+v, want one namespace match expression only", rf)
	}
	e := rf.NamespaceSelector.MatchExpressions[0]
	if e.Key != "kubernetes.io/metadata.name" || e.Operator != "In" || !slices.Equal(e.Values, wantNS) {
		t.Errorf("8443 namespace expression = %+v, want In %v", e, wantNS)
	}
}

func TestPodReaderRoles(t *testing.T) {
	type meta struct {
		Name      string `json:"name"`
		Namespace string `json:"namespace"`
	}
	type rule struct {
		APIGroups     []string `json:"apiGroups"`
		Resources     []string `json:"resources"`
		ResourceNames []string `json:"resourceNames"`
		Verbs         []string `json:"verbs"`
	}
	type rbacObj struct {
		Metadata meta   `json:"metadata"`
		Rules    []rule `json:"rules"`
		RoleRef  struct {
			Kind string `json:"kind"`
			Name string `json:"name"`
		} `json:"roleRef"`
		Subjects []struct {
			Kind      string `json:"kind"`
			Name      string `json:"name"`
			Namespace string `json:"namespace"`
		} `json:"subjects"`
	}
	tests := []struct {
		name   string
		sets   []string
		wantNS []string
	}{
		{name: "one per unique registered workload namespace", wantNS: []string{"dask-gateway", "jupyterhub"}},
		{name: "one workload namespace", sets: []string{"registry.apps[1].workloads=null"}, wantNS: []string{"jupyterhub"}},
		{name: "none without workloads", sets: []string{"registry.apps=null", "registry.creators=null"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			out, err := helmTemplate(t, tt.sets...)
			if err != nil {
				t.Fatal(err)
			}
			var roles, bindings []string
			for _, o := range parse(t, out) {
				if o.Metadata.Name != "user-secrets-pod-reader" {
					continue
				}
				var r rbacObj
				if err := sigsyaml.Unmarshal(o.Raw, &r); err != nil {
					t.Fatal(err)
				}
				switch o.Kind {
				case kindRole:
					roles = append(roles, r.Metadata.Namespace)
					want := rule{APIGroups: []string{""}, Resources: []string{"pods"}, Verbs: []string{"get"}}
					if len(r.Rules) != 1 || !slices.Equal(r.Rules[0].APIGroups, want.APIGroups) ||
						!slices.Equal(r.Rules[0].Resources, want.Resources) || !slices.Equal(r.Rules[0].Verbs, want.Verbs) ||
						len(r.Rules[0].ResourceNames) != 0 {
						t.Errorf("role %s rules = %+v, want only pods get", r.Metadata.Namespace, r.Rules)
					}
				case "RoleBinding":
					bindings = append(bindings, r.Metadata.Namespace)
					sub := r.Subjects
					if r.RoleRef.Kind != kindRole || r.RoleRef.Name != "user-secrets-pod-reader" || len(sub) != 1 ||
						sub[0].Kind != "ServiceAccount" || sub[0].Name != serviceName || sub[0].Namespace != releaseNS {
						t.Errorf("binding %s = %+v, want the service ServiceAccount", r.Metadata.Namespace, r)
					}
				default:
					t.Errorf("unexpected %s named user-secrets-pod-reader", o.Kind)
				}
			}
			if !slices.Equal(roles, tt.wantNS) || !slices.Equal(bindings, tt.wantNS) {
				t.Fatalf("roles in %v, bindings in %v, want %v", roles, bindings, tt.wantNS)
			}
		})
	}
}

func TestCreatorsConfigMapMatchesGo(t *testing.T) {
	var vals struct {
		Registry registry.Config `json:"registry"`
	}
	raw, err := os.ReadFile(valuesFile)
	if err != nil {
		t.Fatal(err)
	}
	if err := sigsyaml.Unmarshal(raw, &vals); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	b, _ := sigsyaml.Marshal(vals.Registry)
	buf.Write(b)
	reg, err := registry.Load(&buf)
	if err != nil {
		t.Fatal(err)
	}
	want := reg.CreatorsConfigMapData()

	var got map[string]string
	for _, o := range render(t) {
		if o.Kind == "ConfigMap" && o.Metadata.Name == "user-secrets-creators" {
			got = o.Data
		}
	}
	if got == nil {
		t.Fatal("user-secrets-creators ConfigMap not rendered")
	}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("key %q: got %q, want %q", k, got[k], v)
		}
	}
}

func TestValidateFails(t *testing.T) {
	wlNS := "registry.apps[0].workloads[0].namespace=" + releaseNS
	crUser := "registry.creators[0].username=system:serviceaccount:" + releaseNS + ":hub"
	allowShared, unverified := "guard.allowSharedNamespace=true", "guard.mode=unverified"
	badUser := "must be exactly system:serviceaccount"
	crNS := "registry.creators[0].namespaces[0]=" + releaseNS
	badQPS := "kubernetes.qps must be a number greater than 0"
	badBurst := "kubernetes.burst must be a whole number of at least 1"
	burstBelowQPS := "kubernetes.burst must be at least kubernetes.qps"
	tests := []struct {
		name     string
		sets     []string
		wantErr  string // empty means the render must succeed
		defaults bool   // render with the chart defaults only
	}{
		{"baseline renders", nil, "", false},
		{"chart defaults alone fail on the first required value", nil, "clientID", true},
		{"service ns is a workload namespace", []string{wlNS}, "allowSharedNamespace", false},
		{"service ns is a creator namespace", []string{crNS}, "allowSharedNamespace", false},
		{"shared ns allowed with unverified", []string{wlNS, allowShared, unverified}, "", false},
		{"allowSharedNamespace without unverified", []string{"guard.allowSharedNamespace=true"}, "unverified", false},
		{"creator username in service ns", []string{crUser}, "allowSharedNamespace", false},
		{"empty clientID", []string{"keycloak.clientID="}, "clientID", false},
		{"empty jwksURL", []string{"keycloak.jwksURL="}, "keycloak.jwksURL is required", false},
		{"plaintext jwksURL", []string{"keycloak.jwksURL=http://kc.svc/certs"}, "must be an https:// URL", false},
		{"plaintext jwksURL allowed", []string{"keycloak.jwksURL=http://kc.svc/certs", "keycloak.allowPlaintextJWKS=true"},
			"", false},
		{"other scheme never allowed", []string{"keycloak.jwksURL=file:///x", "keycloak.allowPlaintextJWKS=true"},
			"must be an https:// URL", false},
		{"mistyped guard mode", []string{"guard.mode=Enforced"}, "guard.mode must be", false},
		{"unknown exporter", []string{"telemetry.exporter=jaeger"}, "telemetry.exporter must be", false},
		{"two namespaces in one entry", []string{`registry.creators[0].namespaces[0]=x\,kube-system`},
			"is not a DNS label", false},
		{"apps smuggled into a namespace", []string{"registry.creators[0].namespaces[0]=x;apps=dask"},
			"is not a DNS label", false},
		{"creator name with a dot", []string{"registry.creators[0].username=system:serviceaccount:a.b:c"},
			"is not a DNS label", false},
		{"duplicate creator", []string{"registry.creators[1].username=system:serviceaccount:jupyterhub:hub"}, "twice", false},
		{"creator with an undefined app", []string{"registry.creators[0].apps[0]=nope"}, "undefined app", false},
		{"creator without apps", []string{"registry.creators[0].apps=null"}, "at least one namespace and one app", false},
		{"creator without namespaces", []string{"registry.creators[0].namespaces=null"},
			"at least one namespace and one app", false},
		{"unknown registry field", []string{"registry.app=x"}, "registry has unknown fields: app", false},
		{"unknown app field", []string{"registry.apps[0].workload=x"}, "unknown fields: workload", false},
		{"unknown workload field", []string{"registry.apps[0].workloads[0].sa=x"}, "unknown fields: sa", false},
		{"unknown creator field", []string{"registry.creators[0].extra=1"}, "unknown fields: extra", false},
		{"negative limit", []string{"limits.maxSecrets=-1"}, "limits.maxSecrets must not be negative", false},
		{"duplicate app", []string{"registry.apps[1].id=jupyter"}, "twice", false},
		{"bad app id", []string{"registry.apps[0].id=Jupyter"}, "not a valid app id", false},
		{"bad workload", []string{"registry.apps[0].workloads[0].serviceAccount=a.b"}, "is not a DNS label", false},
		{"no issuers", []string{"keycloak.issuers=null"}, "keycloak.issuers needs", false},
		{"empty landing namespace", []string{"landing.namespace="}, "landing.namespace is required", false},
		{"empty landing podSelector", []string{"landing.podSelector=null"}, "landing.podSelector is required", false},
		{"malformed creator username", []string{"registry.creators[0].username=bad"}, badUser, false},
		{"five-part creator username", []string{"registry.creators[0].username=system:serviceaccount:a:b:c"}, badUser, false},
		{"kubernetes client override renders", []string{"kubernetes.qps=7.5", "kubernetes.burst=8"}, "", false},
		{"kubernetes qps zero", []string{"kubernetes.qps=0"}, badQPS, false},
		{"kubernetes qps negative", []string{"kubernetes.qps=-1"}, badQPS, false},
		{"kubernetes qps not a number", []string{"kubernetes.qps=fast"}, badQPS, false},
		{"kubernetes section removed", []string{"kubernetes=null"}, badQPS, false},
		{"kubernetes burst zero", []string{"kubernetes.burst=0"}, badBurst, false},
		{"kubernetes burst fractional", []string{"kubernetes.burst=60.5"}, badBurst, false},
		{"memory goal as a Kubernetes quantity", []string{"goMemLimit=400Mi"}, "must look like 400MiB", false},
		{"no memory goal", []string{"goMemLimit="}, "", false},
		{"kubernetes burst below qps", []string{"kubernetes.burst=40"}, burstBelowQPS, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var err error
			if tc.defaults {
				err = helmTemplateDefaults()
			} else {
				_, err = helmTemplate(t, tc.sets...)
			}
			switch {
			case tc.wantErr == "" && err != nil:
				t.Fatalf("unexpected failure: %v", err)
			case tc.wantErr != "" && err == nil:
				t.Fatal("render succeeded, want failure")
			case tc.wantErr != "" && !strings.Contains(err.Error(), tc.wantErr):
				t.Fatalf("error %q does not mention %q", err, tc.wantErr)
			}
		})
	}
}

// A map where a list belongs renders into the creators ConfigMap, which takes
// effect at once, while the pods refuse the config.
func TestValidateRefusesMapsForLists(t *testing.T) {
	const hub = `"username":"system:serviceaccount:jupyterhub:hub"`
	tests := []struct {
		name, value, wantErr string
	}{
		{"apps", `registry.apps={"x":{"id":"jupyter"}}`, "registry.apps must be a list"},
		{"creators", `registry.creators={"x":{` + hub + `}}`, "registry.creators must be a list"},
		{"workloads", `registry.apps=[{"id":"jupyter","workloads":{"x":{}}}]`, "workloads must be a list"},
		{"creator apps", `registry.creators=[{` + hub + `,"namespaces":["x"],"apps":{"x":"jupyter"}}]`, "must be lists"},
		{"creator namespaces", `registry.creators=[{` + hub + `,"namespaces":{"x":"y"},"apps":["jupyter"]}]`,
			"must be lists"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := runHelm("template", "user-secrets", chartDir, "--namespace", releaseNS,
				"-f", valuesFile, "--set-json", tc.value)
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("err = %v, want %q", err, tc.wantErr)
			}
		})
	}
}

// The policy's name is fixed, so a selector that names the release would drop
// the running pods from it when the release is renamed.
func TestNetworkPolicySelectsPodsOfAnyRelease(t *testing.T) {
	spec := find(t, render(t), "NetworkPolicy").Spec
	want := map[string]any{"matchLabels": map[string]any{"app.kubernetes.io/name": "user-secrets"}}
	if got := spec["podSelector"]; !reflect.DeepEqual(got, want) {
		t.Errorf("podSelector = %v, want %v", got, want)
	}
}

func TestPDBOnlyWithSpareReplica(t *testing.T) {
	for replicas, want := range map[string]bool{"1": false, "2": true} {
		out, err := helmTemplate(t, "replicas="+replicas)
		if err != nil {
			t.Fatal(err)
		}
		if got := strings.Contains(out, "kind: PodDisruptionBudget"); got != want {
			t.Errorf("replicas %s: PodDisruptionBudget rendered = %v, want %v", replicas, got, want)
		}
	}
}

func TestCertificateWithinNICConstraints(t *testing.T) {
	cert := find(t, render(t), "Certificate")
	var spec struct {
		SecretName string   `json:"secretName"`
		DNSNames   []string `json:"dnsNames"`
		IPs        []string `json:"ipAddresses"`
		IssuerRef  struct {
			Kind string `json:"kind"`
			Name string `json:"name"`
		} `json:"issuerRef"`
	}
	b, _ := sigsyaml.Marshal(cert.Spec)
	if err := sigsyaml.Unmarshal(b, &spec); err != nil {
		t.Fatal(err)
	}
	if spec.IssuerRef.Kind != "ClusterIssuer" || spec.IssuerRef.Name != "nebari-ca-issuer" {
		t.Errorf("issuerRef = %+v, want ClusterIssuer nebari-ca-issuer", spec.IssuerRef)
	}
	if spec.SecretName != "user-secrets-tls" {
		t.Errorf("secretName = %q", spec.SecretName)
	}
	wantNames := []string{"user-secrets." + releaseNS + ".svc", "user-secrets." + releaseNS + ".svc.cluster.local"}
	if strings.Join(spec.DNSNames, ",") != strings.Join(wantNames, ",") {
		t.Errorf("dnsNames = %v, want %v", spec.DNSNames, wantNames)
	}
	for _, n := range spec.DNSNames {
		if !strings.HasSuffix(n, ".svc") && !strings.HasSuffix(n, ".svc.cluster.local") {
			t.Errorf("dnsName %q is outside .svc / .svc.cluster.local", n)
		}
	}
	if len(spec.IPs) != 0 {
		t.Errorf("ipAddresses = %v, the root CA excludes every IP", spec.IPs)
	}
}

func TestPodSecurityRestricted(t *testing.T) {
	dep := find(t, render(t), "Deployment")
	var d struct {
		Spec struct {
			Template struct {
				Metadata metav1.ObjectMeta `json:"metadata"`
				Spec     corev1.PodSpec    `json:"spec"`
			} `json:"template"`
		} `json:"spec"`
	}
	if err := sigsyaml.Unmarshal(dep.Raw, &d); err != nil {
		t.Fatal(err)
	}
	ev, err := policy.NewEvaluator(policy.DefaultChecks(), nil)
	if err != nil {
		t.Fatal(err)
	}
	lv := api.LevelVersion{Level: api.LevelRestricted, Version: api.LatestVersion()}
	results := ev.EvaluatePod(lv, &d.Spec.Template.Metadata, &d.Spec.Template.Spec)
	for _, r := range results {
		if !r.Allowed {
			t.Errorf("restricted check failed: %s: %s", r.ForbiddenReason, r.ForbiddenDetail)
		}
	}
}

func TestConfigMapLoads(t *testing.T) {
	var cfgYAML string
	for _, o := range render(t) {
		if o.Kind == "ConfigMap" && o.Metadata.Name == "user-secrets-config" {
			cfgYAML = o.Data["config.yaml"]
		}
	}
	if cfgYAML == "" {
		t.Fatal("user-secrets-config ConfigMap has no config.yaml")
	}
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(cfgYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatalf("config.Load: %v\n%s", err, cfgYAML)
	}
	if cfg.Namespace != releaseNS {
		t.Errorf("namespace = %q, want %q", cfg.Namespace, releaseNS)
	}
	if cfg.Keycloak.ClientID != "landing-spa" {
		t.Errorf("clientID = %q", cfg.Keycloak.ClientID)
	}
	if cfg.Kubernetes != (config.Kubernetes{QPS: 50, Burst: 100}) {
		t.Errorf("kubernetes = %+v, want the chart defaults qps 50 burst 100", cfg.Kubernetes)
	}
	if _, err := cfg.BuildRegistry(); err != nil {
		t.Errorf("BuildRegistry: %v", err)
	}
}

// TestUnverifiedRoleRules: without the guard there are no probes, and nothing
// may limit this ServiceAccount to dry-run pod creates.
func TestUnverifiedRoleRules(t *testing.T) {
	out, err := helmTemplate(t, "guard.mode=unverified")
	if err != nil {
		t.Fatalf("helm template: %v\n%s", err, out)
	}
	for _, o := range parse(t, out) {
		if o.Kind != "Role" || o.Metadata.Name != serviceName {
			continue
		}
		for _, r := range []string{"pods", "configmaps"} {
			if strings.Contains(string(o.Raw), r) {
				t.Errorf("the Role grants %s:\n%s", r, o.Raw)
			}
		}
		return
	}
	t.Fatal("Role user-secrets not rendered")
}

// TestInjectorPorts: the Service and the Deployment both expose the
// injector's port 9443 alongside resolve and management.
func TestInjectorPorts(t *testing.T) {
	objs := render(t)
	var svc struct {
		Spec struct {
			Ports []struct {
				Name       string `json:"name"`
				Port       int    `json:"port"`
				TargetPort int    `json:"targetPort"`
			} `json:"ports"`
		} `json:"spec"`
	}
	if err := sigsyaml.Unmarshal(find(t, objs, "Service").Raw, &svc); err != nil {
		t.Fatal(err)
	}
	var dep struct {
		Spec struct {
			Template struct {
				Spec corev1.PodSpec `json:"spec"`
			} `json:"template"`
		} `json:"spec"`
	}
	if err := sigsyaml.Unmarshal(find(t, objs, "Deployment").Raw, &dep); err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name string
		port int
	}{
		{name: "resolve", port: 8443},
		{name: "management", port: 8444},
		{name: "injector", port: 9443},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			found := false
			for _, p := range svc.Spec.Ports {
				if p.Name == tt.name {
					found = p.Port == tt.port && p.TargetPort == tt.port
				}
			}
			if !found {
				t.Errorf("Service has no port %s %d -> %d: %+v", tt.name, tt.port, tt.port, svc.Spec.Ports)
			}
			found = false
			for _, p := range dep.Spec.Template.Spec.Containers[0].Ports {
				if p.Name == tt.name {
					found = int(p.ContainerPort) == tt.port
				}
			}
			if !found {
				t.Errorf("container has no port %s %d", tt.name, tt.port)
			}
		})
	}
}

// TestConfigMapInjector: the rendered config gives the injector the service
// image as the init image, the release's in-cluster resolve URL and a
// 600-second token unless the values override them, and config.Load
// accepts it.
func TestConfigMapInjector(t *testing.T) {
	const image = "ghcr.io/nebari-dev/nebari-user-secrets:dev"
	tests := []struct {
		name      string
		sets      []string
		wantImage string
		wantURL   string
		wantSecs  int64
	}{
		{name: "defaults", wantImage: image,
			wantURL: "https://user-secrets." + releaseNS + ".svc:8443/api/v1/resolve", wantSecs: 600},
		{name: "overrides", sets: []string{"initImage=mirror.example/user-secrets@sha256:abc",
			"resolveURL=https://us.example.svc:8443/api/v1/resolve", "initTokenSeconds=3600"},
			wantImage: "mirror.example/user-secrets@sha256:abc",
			wantURL:   "https://us.example.svc:8443/api/v1/resolve", wantSecs: 3600},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			out, err := helmTemplate(t, tt.sets...)
			if err != nil {
				t.Fatal(err)
			}
			var cfgYAML string
			for _, o := range parse(t, out) {
				if o.Kind == kindCM && o.Metadata.Name == "user-secrets-config" {
					cfgYAML = o.Data["config.yaml"]
				}
			}
			path := filepath.Join(t.TempDir(), "config.yaml")
			if err := os.WriteFile(path, []byte(cfgYAML), 0o600); err != nil {
				t.Fatal(err)
			}
			cfg, err := config.Load(path)
			if err != nil {
				t.Fatalf("config.Load: %v\n%s", err, cfgYAML)
			}
			if cfg.InitImage != tt.wantImage || cfg.ResolveURL != tt.wantURL || cfg.InitTokenSeconds != tt.wantSecs {
				t.Errorf("initImage, resolveURL, initTokenSeconds = %q, %q, %d; want %q, %q, %d",
					cfg.InitImage, cfg.ResolveURL, cfg.InitTokenSeconds, tt.wantImage, tt.wantURL, tt.wantSecs)
			}
			for _, key := range []string{"resolveURL:", "initTokenSeconds:"} {
				if !strings.Contains(cfgYAML, "\n"+key) {
					t.Errorf("rendered config does not set %s itself:\n%s", key, cfgYAML)
				}
			}
		})
	}
}

// TestWebhookSources: 9443 admits any source by default; webhookSources
// narrows it to the given peers.
func TestWebhookSources(t *testing.T) {
	tests := []struct {
		name     string
		sets     []string
		wantFrom []networkingv1.NetworkPolicyPeer
	}{
		{name: "default: any source"},
		{name: "control-plane CIDR", sets: []string{"webhookSources[0].ipBlock.cidr=10.0.0.0/24"},
			wantFrom: []networkingv1.NetworkPolicyPeer{{IPBlock: &networkingv1.IPBlock{CIDR: "10.0.0.0/24"}}}},
		{name: "two CIDRs",
			sets: []string{"webhookSources[0].ipBlock.cidr=10.0.0.0/24", "webhookSources[1].ipBlock.cidr=172.16.0.0/16"},
			wantFrom: []networkingv1.NetworkPolicyPeer{
				{IPBlock: &networkingv1.IPBlock{CIDR: "10.0.0.0/24"}}, {IPBlock: &networkingv1.IPBlock{CIDR: "172.16.0.0/16"}}}},
		{name: "namespace and pod selector, CIDR with except",
			sets: []string{
				"webhookSources[0].namespaceSelector.matchLabels.tier=control-plane",
				"webhookSources[0].podSelector.matchLabels.component=kube-apiserver",
				"webhookSources[1].ipBlock.cidr=10.0.0.0/8",
				"webhookSources[1].ipBlock.except[0]=10.1.0.0/16",
			},
			wantFrom: []networkingv1.NetworkPolicyPeer{
				{
					NamespaceSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"tier": "control-plane"}},
					PodSelector:       &metav1.LabelSelector{MatchLabels: map[string]string{"component": "kube-apiserver"}},
				},
				{IPBlock: &networkingv1.IPBlock{CIDR: "10.0.0.0/8", Except: []string{"10.1.0.0/16"}}},
			}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			out, err := helmTemplate(t, tt.sets...)
			if err != nil {
				t.Fatal(err)
			}
			var np struct {
				Spec struct {
					Ingress []struct {
						From  []networkingv1.NetworkPolicyPeer `json:"from"`
						Ports []struct {
							Port int `json:"port"`
						} `json:"ports"`
					} `json:"ingress"`
				} `json:"spec"`
			}
			if err := sigsyaml.Unmarshal(find(t, parse(t, out), "NetworkPolicy").Raw, &np); err != nil {
				t.Fatal(err)
			}
			found := false
			for _, r := range np.Spec.Ingress {
				if len(r.Ports) == 1 && r.Ports[0].Port == 9443 {
					found = true
					if !reflect.DeepEqual(r.From, tt.wantFrom) {
						t.Errorf("9443 from = %+v, want %+v", r.From, tt.wantFrom)
					}
				}
			}
			if !found {
				t.Fatal("no 9443 rule")
			}
		})
	}
}

// TestGoMemLimit: the service container gets GOMEMLIMIT from goMemLimit,
// below the container memory limit, and none when goMemLimit is empty.
func TestGoMemLimit(t *testing.T) {
	tests := []struct {
		name string
		sets []string
		want string // "" means no GOMEMLIMIT
	}{
		{name: "default", want: "400MiB"},
		{name: "set", sets: []string{"goMemLimit=900MiB"}, want: "900MiB"},
		{name: "disabled", sets: []string{"goMemLimit="}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			out, err := helmTemplate(t, tt.sets...)
			if err != nil {
				t.Fatal(err)
			}
			var dep struct {
				Spec struct {
					Template struct {
						Spec corev1.PodSpec `json:"spec"`
					} `json:"template"`
				} `json:"spec"`
			}
			if err := sigsyaml.Unmarshal(find(t, parse(t, out), "Deployment").Raw, &dep); err != nil {
				t.Fatal(err)
			}
			got, n := "", 0
			for _, e := range dep.Spec.Template.Spec.Containers[0].Env {
				if e.Name == "GOMEMLIMIT" {
					got, n = e.Value, n+1
				}
			}
			if got != tt.want || n > 1 {
				t.Errorf("GOMEMLIMIT = %q (%d entries), want %q", got, n, tt.want)
			}
		})
	}
}

// TestRoleRules: the namespaced Role grants the secrets store its verbs and
// the guard exactly what it needs, ConfigMap reads and updates by name.
func TestRoleRules(t *testing.T) {
	type rule struct {
		APIGroups     []string `json:"apiGroups"`
		Resources     []string `json:"resources"`
		ResourceNames []string `json:"resourceNames"`
		Verbs         []string `json:"verbs"`
	}
	var role struct {
		Rules []rule `json:"rules"`
	}
	var found bool
	for _, o := range render(t) {
		if o.Kind == "Role" && o.Metadata.Name == serviceName {
			if err := sigsyaml.Unmarshal(o.Raw, &role); err != nil {
				t.Fatal(err)
			}
			found = true
		}
	}
	if !found {
		t.Fatal("Role user-secrets not rendered")
	}
	want := []rule{
		{APIGroups: []string{""}, Resources: []string{"secrets"},
			Verbs: []string{"get", "list", "create", "update", "delete"}},
		{APIGroups: []string{""}, Resources: []string{"configmaps"},
			ResourceNames: []string{"user-secrets-creators", "user-secrets-guard-state"},
			Verbs:         []string{"get", "list", "watch"}},
		{APIGroups: []string{""}, Resources: []string{"configmaps"},
			ResourceNames: []string{"user-secrets-guard-state"}, Verbs: []string{"update"}},
		{APIGroups: []string{""}, Resources: []string{"configmaps"}, Verbs: []string{"create"}},
		{APIGroups: []string{""}, Resources: []string{"pods"}, Verbs: []string{"create"}},
	}
	if len(role.Rules) != len(want) {
		t.Fatalf("%d rules, want %d: %+v", len(role.Rules), len(want), role.Rules)
	}
	for i, w := range want {
		t.Run(fmt.Sprintf("rule %d %v %v", i, w.Resources, w.Verbs), func(t *testing.T) {
			g := role.Rules[i]
			if !slices.Equal(g.APIGroups, w.APIGroups) || !slices.Equal(g.Resources, w.Resources) ||
				!slices.Equal(g.ResourceNames, w.ResourceNames) || !slices.Equal(g.Verbs, w.Verbs) {
				t.Errorf("got %+v, want %+v", g, w)
			}
		})
	}
}
