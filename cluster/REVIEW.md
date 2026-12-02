# Reviewing the cluster-scoped objects

This directory holds everything nebari-user-secrets needs at cluster scope. Under the proposed NIC ADR-0022, NIC applies it as part of the foundational install; teams that review cluster-scoped objects before they are installed review this directory. The design is in [`docs/design/user-secrets.md`](../docs/design/user-secrets.md).

## Objects

Everything below ships in this directory: both policies, both bindings (at `validationActions: [Deny]`), the `system:auth-delegator` binding, the guard-reader role and binding, and the injector's `MutatingWebhookConfiguration` ([`webhook.yaml`](webhook.yaml)). The end-to-end harness applies it after the chart (`test/e2e/setup.sh`).

| Object | Evaluated on | Designed to deny only |
|---|---|---|
| `ValidatingAdmissionPolicy` and binding `user-secrets-pod-guard` (policy A, no parameters) | Every pod create and update, every pod subresource write and every ServiceAccount token request in the cluster, with `failurePolicy: Fail` | Pods carrying or gaining the `nebari.dev/user-secrets` label or `nebari.dev/user-secrets-*` annotations in a way the rules forbid; Bindings carrying that metadata; `user-secrets` audience tokens requested by anything but a kubelet; real (non-dry-run) pod creates by the service's ServiceAccount |
| `ValidatingAdmissionPolicy` and binding `user-secrets-creators` (policy B, parameters from the `user-secrets-creators` ConfigMap) | Creation of pods labelled `nebari.dev/user-secrets: "true"` | Labelled pods from a requester not registered for that namespace and app; every labelled pod while the ConfigMap is missing |

The service also needs cluster-scoped RBAC, in [`rbac.yaml`](rbac.yaml). Both bindings name the service's ServiceAccount (`user-secrets`) in the namespace set in `install-config.yaml`.

| Object | Does | Can affect |
|---|---|---|
| `ClusterRoleBinding` `user-secrets-auth-delegator` to `system:auth-delegator` | lets the service create TokenReviews | the service's ServiceAccount only |
| `ClusterRole` and `ClusterRoleBinding` `user-secrets-guard-reader` | `get`, `list`, `watch` on the two policies and two bindings, by `resourceNames` | read-only, four named objects |

The same goes for the injector, a `MutatingWebhookConfiguration` named `user-secrets-injector` in [`webhook.yaml`](webhook.yaml) that names the service's `Service` (port 9443, path `/inject`):

| Object | Evaluated on | Effect |
|---|---|---|
| `MutatingWebhookConfiguration` `user-secrets-injector`, entries `strict` and `soft` | Only pod creates labelled `nebari.dev/user-secrets: "true"` (`objectSelector`); no other request is sent to it | Adds the init container, its volumes, the projected token and the trust-bundle mount; never denies (a pod it cannot handle is admitted unchanged with a warning), never sets values, `sideEffects: None`, `reinvocationPolicy: IfNeeded`, `timeoutSeconds: 5`, no `namespaceSelector`. While the service is unreachable, labelled pods also labelled `nebari.dev/user-secrets-failure: strict` are refused (`failurePolicy: Fail`) and other labelled pods start without secrets (`Ignore`). Its `caBundle` is filled by cert-manager (`cert-manager.io/inject-ca-from`) |

The policies run after every mutating webhook, so they decide on the pod as the injector left it.

The injector listens on port 9443 of the service, which the chart's NetworkPolicy opens to any source by default, because the API server's source address varies by cluster (control-plane nodes, or a managed control plane outside the pod network); the chart value `webhookSources` (a list of NetworkPolicy peers, for example the control plane's `ipBlock`) narrows it where that address is known. A caller who can reach that port can make the injector answer `503`: at most 16 requests are in progress at once (from the start of the body read until the response; at most 3 MiB of body each, read within 4 s), at most 4 of them are mutating, and a request beyond those limits, or that is beyond the injector's shape bounds (more than 32768 JSON elements in the whole review, a pod resource quantity longer than 64 bytes or not of a form `resource.ParseQuantity` accepts with an exponent of at most 2 digits, or more than 4096 quantities, all checked before anything decodes the review; or a pod with more than 64 containers, 256 volumes, or 4096 env, envFrom, volume mount, command and args entries in all, counted on the pod as it will be after injection, so the injector's own init container, 4 volumes and entries count toward them; because the API server reinvokes the injector on the patched pod (`reinvocationPolicy: IfNeeded`), a review the injector patches must also leave room for what reaches the reinvocation, so it is refused above 31744 JSON elements, 4088 quantities or 4095 entries; that headroom covers the injector's own additions and the ServiceAccount plugin's usual single mount, so the reinvocation, which gets no patch, normally gives the same answer, but a pod to which other admission plugins or webhooks add more between the calls can be refused on the reinvocation, where the entry's `failurePolicy` applies; the element bound usually refuses first, since an env entry with a `valueFrom` is about 5 elements), gets `503` at once, or after at most 5 s when it waits for a mutation. The API server then applies the entry's `failurePolicy`, as for an unreachable injector: `strict` pods are refused and other labelled pods start without secrets. Any pod creator can reach the same limits without network access, by creating labelled pods. The patch names only the paths the injector changes, so a review's cost is the decode plus a copy of the pod. Upper bounds, measured with Go 1.26 (`GOGC=100`, 3 runs of each shape: annotations, extended-resource maps, 4096 64-byte decimal quantities with annotations up to the bounds, env and volume mounts, each grown to just under 3 MiB), plus 64-byte quantities with 2-digit negative exponents and 4096 quantities of `1e-99`, each at the largest size a first call patches, at the element and quantity ceilings (refused after the mutation), and as an injected pod at those ceilings (the reinvocation), with at least 15% over the worst value measured: one review within the bounds allocates under 45 MiB and takes under 150 ms, and 4 at once peak under 125 MiB of heap; a review refused before decoding (for example 242,000 tiny env entries, a small pod with a million empty `userInfo` groups, a 2.9-million-digit CPU limit, a `1e-49999999` CPU limit, or 4097 quantities) allocates under 8 MiB. With all 16 requests in progress on the worst shape, the live heap stays under 145 MiB, and the Go runtime's memory (each shape in its own test process) under 240 MiB without a limit and under 235 MiB with `GOMEMLIMIT=230MiB`. A body that is not a JSON object, such as a YAML or protobuf review, gets `400` before any decoding. The chart sets that `GOMEMLIMIT` (value `goMemLimit`) below the 256Mi container limit, so request handling does not exhaust the service's memory and resolve and the management API keep working; an empty `goMemLimit` removes that bound. Idle TLS connections are bounded too: the service accepts at most 128 connections at once on each of its TLS ports (9443, 8443 and 8444), and further connections wait in the kernel's listen backlog until one closes (the 10 s header timeout closes a connection that never finishes a request header, and the 120 s idle timeout one kept alive after a request). A connection held open with an unfinished request header of up to 16 KiB costs the service at most about 93 KiB (measured with Go 1.26, the client in a separate process), so 128 cost under 12 MiB per port. A connection flood on 9443 therefore delays the API server's calls, which then get the entry's `failurePolicy` as above, but does not grow the service's memory. The port serves only patches and carries no values.

Unrelated pods, scheduler bindings, kubelet status updates and kubelet token minting all pass in the test matrix on every tested version. A CEL evaluation error in policy A would deny the requests it matches, which is why the service runs a canary probe and CI runs the matrix (`.github/workflows/ci.yml`, job `tier2-policy`, on every pull request, against each Kubernetes version in `ci/pins.env` `POLICY_K8S_VERSIONS`).

## Preconditions

- Kubernetes 1.30 or later.
- The NodeRestriction admission plugin, which keeps each kubelet to its own node's pods; the token rule relies on it.
- NIC's cluster CA and trust bundle: the `ClusterIssuer` `nebari-ca-issuer` and the `nebari-trust-bundle` ConfigMap in every namespace ([nebari-dev/nebari-infrastructure-core#787](https://github.com/nebari-dev/nebari-infrastructure-core/pull/787)). The service's certificate comes from that issuer, so principals that can create cert-manager `Certificate` or `CertificateRequest` objects, and can also redirect traffic for the service's in-cluster name, could intercept resolve calls. Grant `Certificate` creation only to principals you would trust to serve any in-cluster Service name, as #787's internal-certificates guide advises.
- Only admins may impersonate, or create tokens for, the creator ServiceAccounts (the JupyterHub hub and the dask-gateway controller). Check with `kubectl auth can-i impersonate serviceaccounts --as=<user> -n <namespace>` and `kubectl auth can-i create serviceaccounts/token --as=<user> -n <namespace>` for each non-admin principal with access to those namespaces.

## Namespace

The service namespace appears in policy B's binding (`paramRef.namespace`), in policy A's `serviceAccount` variable, in the subjects of the two RBAC bindings, and in the injector's `cert-manager.io/inject-ca-from` annotation and both of its `clientConfig.service.namespace` fields. Set it once in `install-config.yaml`; the kustomization substitutes all of them. `install-config.yaml` is local to kustomize and is never applied.

```bash
kubectl kustomize cluster/            # inspect the rendered objects
kubectl apply --dry-run=server -k cluster/
```

## Rollout and removal

1. Install the chart first. It creates the `user-secrets-creators` ConfigMap. Installing in the other order only denies labelled pods until the chart is in.
2. Apply this directory with both bindings at `validationActions: [Warn, Audit]` to observe.
3. Switch both bindings to `[Deny]`. The service starts delivering for pods created after the switch; pods admitted earlier are never trusted.
4. To remove, delete the bindings before uninstalling the chart. Packs that opted in stop receiving secrets; nothing else changes. Delete the injector's `MutatingWebhookConfiguration` before the chart too: while it names a service that is gone, labelled pods marked `strict` are refused at creation and other labelled pods start without secrets.

## Evidence

[`test/policy/run.sh`](../test/policy/run.sh) runs the case matrix against a throwaway kind cluster, and [`run-all.sh`](../test/policy/run-all.sh) repeats it for Kubernetes 1.30.13, 1.32.11 and 1.34.3. The transcripts are in [`test/policy/results/`](../test/policy/results/). The injector's failure policies are exercised on kind by `TestInjectorFailureModes` in [`test/e2e/consumer_test.go`](../test/e2e/consumer_test.go): with the service scaled to zero, a `strict` pod create is refused, a `soft` pod starts without `/var/run/nebari/secrets`, and an unlabelled pod starts unchanged.

## Guard limitations

Each service replica verifies the two policies, the two bindings and the creators ConfigMap (watch, compare, dry-run probes; the injector and the RBAC objects are not compared) and stops delivering when they are not in force. Known limits of that check:

- A webhook installed by a cluster admin could return a denial that carries the same status cause as a policy denial, so a probe would read as denied by the policy. Cluster admins are trusted.
- A replica that stays bad after its last marking, whose marker another replica clears, and that restarts after the flaw heals and before its next evaluation, does not move `verifiedSince`. The window is bounded by the retry backoff plus one evaluation: while a replica is not verified it starts its next evaluation at most 30 seconds after the last one ended, and an evaluation takes up to 60 seconds of probes (three dry-run creates with a 20-second timeout each) plus the server-time read and the guard-state write.
- The guard reads the API-server time with a dry-run ConfigMap create in the service namespace. A `count/configmaps` ResourceQuota at its limit, or a ConfigMap-create webhook without `sideEffects: None`, makes that read fail; whenever `verifiedSince` has to move, the guard then fails closed (it stays `unknown` and does not deliver).
