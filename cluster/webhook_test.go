package cluster_test

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	admissionregistrationv1 "k8s.io/api/admissionregistration/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/yaml"
)

// render runs kubectl kustomize on a copy of this directory with the install
// namespace set to ns.
func render(t *testing.T, ns string) []byte {
	t.Helper()
	kubectl, err := exec.LookPath("kubectl")
	if err != nil {
		t.Fatalf("kubectl is required on PATH: %v", err)
	}
	dst := t.TempDir()
	files, err := filepath.Glob("*.yaml")
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if f == "install-config.yaml" {
			if !strings.Contains(string(data), "namespace: us-system") {
				t.Fatal("install-config.yaml no longer sets namespace: us-system")
			}
			data = []byte(strings.ReplaceAll(string(data), "namespace: us-system", "namespace: "+ns))
		}
		if err := os.WriteFile(filepath.Join(dst, f), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var stderr bytes.Buffer
	cmd := exec.Command(kubectl, "kustomize", dst)
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("kubectl kustomize: %v\n%s", err, stderr.String())
	}
	return out
}

// TestWebhookNamespaceSubstituted: the kustomization ships the injector and
// writes the install namespace into its inject-ca-from annotation and into
// every entry's service reference, and changes nothing else in it.
func TestWebhookNamespaceSubstituted(t *testing.T) {
	var shipped admissionregistrationv1.MutatingWebhookConfiguration
	if err := yaml.UnmarshalStrict(mustRead(t, "webhook.yaml"), &shipped); err != nil {
		t.Fatal(err)
	}
	for _, ns := range []string{"us-system", "us-test"} {
		t.Run(ns, func(t *testing.T) {
			var found []admissionregistrationv1.MutatingWebhookConfiguration
			for _, doc := range strings.Split(string(render(t, ns)), "\n---\n") {
				var tm metav1.TypeMeta
				if err := yaml.Unmarshal([]byte(doc), &tm); err != nil {
					t.Fatal(err)
				}
				if tm.Kind != "MutatingWebhookConfiguration" {
					continue
				}
				var w admissionregistrationv1.MutatingWebhookConfiguration
				if err := yaml.UnmarshalStrict([]byte(doc), &w); err != nil {
					t.Fatal(err)
				}
				found = append(found, w)
			}
			if len(found) != 1 {
				t.Fatalf("rendered %d MutatingWebhookConfigurations, want 1", len(found))
			}
			got := found[0]
			if a := got.Annotations["cert-manager.io/inject-ca-from"]; a != ns+"/user-secrets-tls" {
				t.Errorf("inject-ca-from = %q, want %s/user-secrets-tls", a, ns)
			}
			if len(got.Webhooks) != len(shipped.Webhooks) {
				t.Fatalf("webhooks = %d, want %d", len(got.Webhooks), len(shipped.Webhooks))
			}
			for i := range got.Webhooks {
				if s := got.Webhooks[i].ClientConfig.Service; s == nil || s.Namespace != ns {
					t.Errorf("webhooks[%d] service = %+v, want namespace %s", i, s, ns)
				}
			}
			// Everything but the substituted fields is as shipped.
			want := shipped.DeepCopy()
			want.Annotations["cert-manager.io/inject-ca-from"] = ns + "/user-secrets-tls"
			for i := range want.Webhooks {
				want.Webhooks[i].ClientConfig.Service.Namespace = ns
			}
			wb, _ := yaml.Marshal(want)
			gb, _ := yaml.Marshal(&got)
			if !bytes.Equal(wb, gb) {
				t.Errorf("rendered webhook differs from webhook.yaml beyond the namespace\n got: %s\nwant: %s", gb, wb)
			}
		})
	}
}

func mustRead(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
