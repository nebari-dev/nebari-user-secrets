# Reviewing the cluster-scoped objects

This directory holds everything nebari-user-secrets needs at cluster scope. Under the proposed NIC ADR-0022, NIC applies it as part of the foundational install; teams that review cluster-scoped objects before they are installed review this directory. The design is in [`docs/design/user-secrets.md`](../docs/design/user-secrets.md).

## Objects

Everything below ships in this directory: both policies, both bindings (at `validationActions: [Deny]`), the token-reviewer role and binding, the guard-reader role and binding, and the injector's `MutatingWebhookConfiguration` ([`webhook.yaml`](webhook.yaml)). The end-to-end harness applies it after the chart (`test/e2e/setup.sh`).

| Object | Evaluated on | Designed to deny only |
|---|---|---|
| `ValidatingAdmissionPolicy` and binding `user-secrets-pod-guard` (policy A, no parameters) | Every pod create and update, every pod subresource write, every Binding and every ServiceAccount token request in the cluster, with `failurePolicy: Fail` | Pods carrying or gaining the `nebari.dev/user-secrets` label or `nebari.dev/user-secrets-*` annotations in a way the rules forbid; Bindings carrying that metadata; `user-secrets` audience tokens requested by anything but a kubelet; real (non-dry-run) pod creates by the service's ServiceAccount |
| `ValidatingAdmissionPolicy` and binding `user-secrets-creators` (policy B, parameters from the `user-secrets-creators` ConfigMap) | Creation of pods labelled `nebari.dev/user-secrets: "true"` | Labelled pods from a requester not registered for that namespace and app; every labelled pod while the ConfigMap is missing |

The service also needs cluster-scoped RBAC, in [`rbac.yaml`](rbac.yaml). Both bindings name the service's ServiceAccount (`user-secrets`) in the namespace set in `install-config.yaml`.

| Object | Does | Can affect |
|---|---|---|
| `ClusterRole` and `ClusterRoleBinding` `user-secrets-token-reviewer` | lets the service create TokenReviews, nothing else | the service's ServiceAccount only |
| `ClusterRole` and `ClusterRoleBinding` `user-secrets-guard-reader` | `get`, `list`, `watch` on the two policies and two bindings, by `resourceNames` | read-only, four named objects |

The same goes for the injector, a `MutatingWebhookConfiguration` named `user-secrets-injector` in [`webhook.yaml`](webhook.yaml) that names the service's `Service` (port 9443, path `/inject`):

| Object | Evaluated on | Effect |
|---|---|---|
| `MutatingWebhookConfiguration` `user-secrets-injector`, entries `strict` and `soft` | Only pod creates labelled `nebari.dev/user-secrets: "true"` (`objectSelector`); no other request is sent to it | Adds the init container, its volumes, the projected token and the trust-bundle mount; never denies (a pod it cannot handle is admitted unchanged with a warning), never sets values, `sideEffects: None`, `reinvocationPolicy: IfNeeded`, `timeoutSeconds: 5`, no `namespaceSelector`. While the service is unreachable, labelled pods also labelled `nebari.dev/user-secrets-failure: strict` are refused (`failurePolicy: Fail`) and other labelled pods start without secrets (`Ignore`). Its `caBundle` is filled by cert-manager (`cert-manager.io/inject-ca-from`) |

The policies run after every mutating webhook, so they decide on the pod as the injector left it.

The injector listens on port 9443 of the service, which the chart's NetworkPolicy opens to any source by default, because the API server's source address varies by cluster (control-plane nodes, or a managed control plane outside the pod network); the chart value `webhookSources` (a list of NetworkPolicy peers, for example the control plane's `ipBlock`) narrows it where that address is known. A caller who can reach that port can make the injector answer `503`: at most 16 requests are in progress at once (from the start of the body read until the response; at most 3 MiB of body each, read within 4 s), at most 4 of them are mutating, and a request beyond those limits, or that is beyond the injector's shape bounds (more than 32768 JSON elements in the whole review, a pod resource quantity longer than 64 bytes or not of a form `resource.ParseQuantity` accepts with an exponent of at most 2 digits, or more than 4096 quantities, all checked before anything decodes the review; or a pod with more than 64 containers, 256 volumes, or 4096 env, envFrom, volume mount, command and args entries in all, counted on the pod as it will be after injection, so the injector's own init container, 4 volumes and entries count toward them; because the API server reinvokes the injector on the patched pod (`reinvocationPolicy: IfNeeded`), a review the injector patches must also leave room for what reaches the reinvocation, so it is refused above 31744 JSON elements, 4088 quantities or 4095 entries, and the reinvocation, which gets no patch, gives the same answer; the element bound usually refuses first, since an env entry with a `valueFrom` is about 5 elements), gets `503` at once, or after at most 5 s when it waits for a mutation. The API server then applies the entry's `failurePolicy`, as for an unreachable injector: `strict` pods are refused and other labelled pods start without secrets. Any pod creator can reach the same limits without network access, by creating labelled pods. The patch names only the paths the injector changes, so a review's cost is the decode plus a copy of the pod. Upper bounds, measured with Go 1.26 (`GOGC=100`, 3 runs of each shape: annotations, extended-resource maps, 4096 64-byte decimal quantities with annotations up to the bounds, env and volume mounts, each grown to just under 3 MiB), plus 64-byte quantities with 2-digit negative exponents and 4096 quantities of `1e-99`, each at the largest size a first call patches, at the element and quantity ceilings (refused after the mutation), and as an injected pod at those ceilings (the reinvocation), with at least 15% over the worst value measured: one review within the bounds allocates under 45 MiB and takes under 150 ms, and 4 at once peak under 125 MiB of heap; a review refused before decoding (for example 242,000 tiny env entries, a small pod with a million empty `userInfo` groups, a 2.9-million-digit CPU limit, a `1e-49999999` CPU limit, or 4097 quantities) allocates under 8 MiB. With all 16 requests in progress on the worst shape, the live heap stays under 145 MiB, and the Go runtime's memory (each shape in its own test process) under 240 MiB without a limit and under 235 MiB with `GOMEMLIMIT=230MiB`. A body that is not a JSON object, such as a YAML or protobuf review, gets `400` before any decoding. The chart sets that `GOMEMLIMIT` (value `goMemLimit`) below the 256Mi container limit, so request handling does not exhaust the service's memory and resolve and the management API keep working; an empty `goMemLimit` removes that bound. A flood of idle TLS connections below the handler (on any of the service's ports) is bounded only by the 10 s header timeout, with no connection limit yet. The port serves only patches and carries no values.

Unrelated pods, scheduler bindings, kubelet status updates and kubelet token minting all pass in the test matrix on every tested version. A CEL evaluation error in policy A would deny the requests it matches, which is why the service runs a canary probe and the matrix runs in CI on every pull request.

## Preconditions

- Kubernetes 1.30 or later.
- The NodeRestriction admission plugin, which keeps each kubelet to its own node's pods; the token rule relies on it.
- NIC's cluster CA and trust bundle: the `ClusterIssuer` `nebari-ca-issuer` and the `nebari-trust-bundle` ConfigMap in every namespace ([nebari-dev/nebari-infrastructure-core#787](https://github.com/nebari-dev/nebari-infrastructure-core/pull/787)). The service's certificate comes from that issuer, so principals that can create cert-manager `Certificate` or `CertificateRequest` objects, and can also redirect traffic for the service's in-cluster name, could intercept resolve calls. Grant `Certificate` creation only to principals you would trust to serve any in-cluster Service name, as #787's internal-certificates guide advises.
- Pod Security `restricted` enforced on the service namespace (label `pod-security.kubernetes.io/enforce: restricted`). The service's ServiceAccount may create pods there. Policy A limits it to dry-run, but only once this directory is applied; until then this label is what keeps a compromised service pod from starting a privileged one.
- Only admins may write Secrets or ConfigMaps in the service namespace, apart from the service's own access to Secrets. `user-secrets-creators` is this policy's allowlist, and `user-secrets-config` names the server whose keys sign users' tokens.
- Only admins, and the creators themselves, may obtain the credentials of a creator ServiceAccount (the JupyterHub hub and the dask-gateway controller). Whoever holds them can create a pod naming any user. The policies cannot tell such a request from the creator's own, so RBAC in the creator's namespace has to prevent it. Every one of these grants is enough:
  - `impersonate` on ServiceAccounts, or `create` on `serviceaccounts/token`;
  - creating pods, or any object whose controller creates pods (Deployments, StatefulSets, DaemonSets, ReplicaSets, ReplicationControllers, Jobs, CronJobs, or a custom resource such as `DaskCluster`): the pod can set `serviceAccountName` to the creator and read its token;
  - `create` or `get` on `pods/exec` or `pods/attach`, or `pods/ephemeralcontainers`, on the creator's own pod;
  - reading Secrets, where a ServiceAccount token Secret exists for the creator, or creating them, which makes one;
  - changing something that already runs as the creator: `patch` or `update` on its pod or workload object (Policy A does not cover it, since the creator's own pod is unlabelled), or on a ConfigMap or Secret it loads configuration or code from.

  The built-in `edit` role grants nearly all of these, so nobody but admins should hold it in a creator's namespace. Check each non-admin principal with access to that namespace. Every line should say `no`:

  ```bash
  can() { echo "$*: $(kubectl auth can-i "$@" --as=<user> -n <creator namespace>)"; }
  can impersonate serviceaccounts
  can create serviceaccounts --subresource=token
  for verb in create patch update; do
    for resource in pods secrets configmaps replicationcontrollers deployments.apps statefulsets.apps \
        daemonsets.apps replicasets.apps jobs.batch cronjobs.batch daskclusters.gateway.dask.org; do
      can $verb $resource
    done
  done
  for verb in get list watch; do can $verb secrets; done
  for sub in exec attach; do can create pods --subresource=$sub; can get pods --subresource=$sub; done
  for verb in patch update; do can $verb pods --subresource=ephemeralcontainers; done
  ```

  Write subresources with `--subresource`: `can-i create pods/exec` asks about a pod named `exec`, and answers `no` for someone who can exec into every pod. Add any other custom resource whose controller creates pods in that namespace. The script also misses rules limited by `resourceNames`, such as `patch` on only the hub's Deployment: look for those with `kubectl auth can-i --list --as=<user> -n <creator namespace>`.
- Only admins may hold `pods/exec` or `pods/attach` in a namespace whose pods receive secrets. Either one lets its holder read the delivered files in any user's pod there, and the policies do not cover them. The built-in `edit` role grants both. Check each non-admin principal with access to those namespaces with the `exec` and `attach` line above, using the consumer namespace.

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
- A replica that sees the policies not enforced tells the others through the `user-secrets-guard-state` ConfigMap, and refreshes that at least every 150 seconds while its writes succeed. If it cannot write the ConfigMap for 3 minutes the others count it as gone and resume, even if it still sees the problem. It does not deliver itself.
- Each replica probes the API server it is connected to. If one API server stops enforcing the policies and no replica is connected to it, the guard cannot see that. If one is, every replica stops delivering, for as long as that replica runs and up to 3 minutes after it is gone.
- A change is noticed at once through a watch, or by the live check that follows when a watch fails. If a watch hangs without failing, it is noticed by the next periodic check, up to 5 minutes later.
- A `count/pods` or compute ResourceQuota at its limit in the service namespace refuses the dry-run probes too. The guard is then `unknown` and stops delivering after 2 minutes.
- The guard reads the API-server time with a dry-run ConfigMap create in the service namespace. A `count/configmaps` ResourceQuota at its limit, or a ConfigMap-create webhook without `sideEffects: None`, makes that read fail; whenever `verifiedSince` has to move, the guard then fails closed (it stays `unknown` and does not deliver).
