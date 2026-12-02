// Package cluster embeds the cluster-scoped bundle's policy YAML so the
// service can compare the live admission guard against what this binary
// expects, and the injector's webhook YAML so tests can check it.
package cluster

import _ "embed"

// Policies is cluster/policies.yaml: both ValidatingAdmissionPolicies and both
// bindings, with the default install namespace.
//
//go:embed policies.yaml
var Policies []byte

// Webhook is cluster/webhook.yaml: the injector's MutatingWebhookConfiguration,
// with the default install namespace. The guard does not compare it; tests
// check it against the handler's path and the spec's configuration table.
//
//go:embed webhook.yaml
var Webhook []byte
