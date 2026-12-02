# Operations

How to install, run and remove nebari-user-secrets, and how to look after its master key. The examples use the service namespace `us-system`; use the one set in [`cluster/install-config.yaml`](../cluster/install-config.yaml). The interfaces named here are specified in [`docs/architecture/contracts.md`](architecture/contracts.md).

## Install

Install in this order. The reasons are in [`cluster/REVIEW.md`](../cluster/REVIEW.md), "Rollout and removal".

1. **The chart.** It creates the service, its namespaced RBAC, its NetworkPolicy and the `user-secrets-creators` ConfigMap that admission policy B reads. Applying `cluster/` first only denies every labelled pod until the chart is in, because policy B's binding denies while that ConfigMap is missing.

   ```bash
   helm upgrade --install user-secrets ./chart --namespace us-system --create-namespace -f my-values.yaml
   ```

   On first start a replica creates the master-key Secret `user-secrets-kek`, but only when it is absent and no owner record exists. Back it up now (see "Back up the master key").

2. **`cluster/` with both bindings at `[Warn, Audit]`**, to observe what the policies would deny without denying it. The bundle ships at `[Deny]`, so render it and change the two bindings:

   ```bash
   kubectl kustomize cluster/ \
     | sed '/^  validationActions:$/{n;s/^  - Deny$/  - Warn\n  - Audit/}' \
     | kubectl apply -f -
   ```

   In this phase the guard is not verified (`guard_state` audit lines report `confirmed_bad` with the reason `binding <name>: validationActions lacks Deny`), so resolve answers `503 guard_not_verified` and nothing is delivered. Pods created now are never trusted later.

3. **`cluster/` as shipped, at `[Deny]`:**

   ```bash
   kubectl apply -k cluster/
   ```

   Once every replica's probes pass, the guard stores `verifiedSince`: an API-server time plus 30 seconds. Only pods created after it receive secrets; an older pod gets `.status` `error pod_predates_guard ...` and resolves after it is recreated.

## Back up the master key

`user-secrets-kek` holds every master key. Each owner record holds its data key wrapped by one of them and names that key's id, so losing the Secret loses every stored secret, and a backup of the records alone holds no readable value. The chart does not template the Secret, so Argo CD and Helm neither track, prune nor revert it.

Keep the backup apart from any copy of the records, with access limited as for the records themselves: the backup and the records together are every user's secrets. Take a new backup:

- after the first install (when the service created the Secret),
- after every `rotate-kek`: records are rewrapped under the new key, which an older backup does not hold.

A backup taken before a `retire-kek` is still good; it only holds one more key.

```bash
kubectl -n us-system get secret user-secrets-kek -o json \
  | jq '{apiVersion, kind, type, data, metadata: {name: .metadata.name, labels: .metadata.labels}}' \
  > user-secrets-kek.json
```

The file holds the keys themselves (base64), so treat it as a secret.

## Admin commands as Jobs

`user-secrets admin rotate-kek`, `retire-kek <id>` and `rotate-dek [--owner <sub>]` are subcommands of the service binary. Run each as a one-off Job with the service image, as the service's ServiceAccount, in the service namespace. That ServiceAccount's Role already allows what the commands do (get, list, create, update and delete Secrets in that namespace). [`test/e2e/fixtures/rotate-kek-job.yaml`](../test/e2e/fixtures/rotate-kek-job.yaml) is the Job; the end-to-end suite runs it as written, with only the image and the arguments replaced:

```yaml
apiVersion: batch/v1
kind: Job
metadata:
  generateName: user-secrets-rotate-kek-
  namespace: us-system
spec:
  backoffLimit: 0
  template:
    spec:
      serviceAccountName: user-secrets
      restartPolicy: Never
      securityContext:
        runAsNonRoot: true
        runAsUser: 65532
        runAsGroup: 65532
        seccompProfile:
          type: RuntimeDefault
      containers:
        - name: admin
          image: ghcr.io/nebari-dev/nebari-user-secrets:dev
          args: [admin, rotate-kek, --actor, e2e-admin]
          env:
            - name: POD_NAMESPACE
              valueFrom:
                fieldRef:
                  fieldPath: metadata.namespace
          securityContext:
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            capabilities:
              drop: [ALL]
```

Before you create it, set:

- `metadata.namespace` to the service namespace,
- `image` to the image the service runs: `kubectl -n us-system get deployment user-secrets -o jsonpath='{.spec.template.spec.containers[0].image}'`,
- the value after `--actor` to your name. It is required, and every `key_event` audit line of the run records it.

Every command:

- refuses to start when it cannot load `user-secrets-kek`. Admin commands never create a master key.
- writes JSON lines to its log: `key_event` audit lines and a final `<command> done` line, or `admin command failed` with the error. No line holds a value, a data key or a master key.
- exits non-zero on any failure, so the Job is marked `Failed`. `backoffLimit: 0` keeps Kubernetes from re-running it, so you read the log first.

Whoever can create pods that run as `user-secrets` in the service namespace can read `user-secrets-kek` and every record, so keep pod creation in that namespace to the admins who may run these commands.

### Rotate the master key

1. Create the Job and wait for it:

   ```bash
   kubectl create -f rotate-kek-job.yaml          # prints job.batch/user-secrets-rotate-kek-<suffix> created
   kubectl -n us-system wait --for=condition=complete --timeout=5m job/user-secrets-rotate-kek-<suffix>
   kubectl -n us-system logs job/user-secrets-rotate-kek-<suffix>
   ```

   `rotate-kek` adds a master key with a new id (`k` plus a UTC timestamp), makes it `primary`, and rewraps every record's data key under it, one record at a time with optimistic concurrency. Values are not re-encrypted. Reads (delivery and the management API) keep working throughout, because each record names the master key that wrapped it. The log shows `key_event` `kek_created` (detail: the new id), then `kek_rotated` (detail: `<new id> rewrapped=<n>`, only at the end of a fully successful pass), then `rotate-kek done` with `rewrapped` and `records_by_kek`, the number of records under each id that still has any. After a successful run every record is under the new id, so `records_by_kek` names only that id.

2. **Back up `user-secrets-kek` again** (see "Back up the master key").

3. Retire the old id. List the ids the Secret holds; the old one is the one that is not the new id from `kek_created`:

   ```bash
   kubectl -n us-system get secret user-secrets-kek -o json | jq -r '.data | keys[] | select(. != "primary")'
   ```

   Change the Job's `args` to `[admin, retire-kek, <old id>, --actor, <your name>]` (and `generateName`, if you like, to `user-secrets-retire-kek-`), then create it, wait and read the log as above. The log shows `key_event` `kek_retired` and `retire-kek done`. `retire-kek` refuses, and changes nothing, when the id is the primary, is not in the Secret, or is still named by any record.

If `rotate-kek` fails, its log names how many owners were done (`rewrap failed after <i> of <n> owners`). Records already rewrapped stay readable under the new key, which is now primary, and the rest stay readable under the old one, so delivery is not affected. A failed run has already added its key and rewrapped some records under it, so back up the Secret after any run, failed or not. Fix the cause and run it again: each run adds another key and rewraps every record not yet under it, so the result is that of one clean run, with one more id to retire.

### Rotate data keys

For a suspected data-key exposure, `rotate-dek` replaces an owner's data key and re-encrypts every value under it. A record is written only when every value re-sealed. Use the Job with `args: [admin, rotate-dek, --actor, <your name>]` for every owner, or add `--owner <sub>` (the user's Keycloak `sub`) for one. The log shows one `key_event` `dek_rotated` line per owner and `rotate-dek done`. It does not change the master key, so no new backup is needed.

## `503 kek_unavailable`

The service never generates a master key while owner records exist. If `user-secrets-kek` is missing or invalid (an entry that is not 32 bytes, or `primary` naming an id the Secret does not hold) when a replica starts, or the replica cannot read it:

- the replica stays not Ready (`/readyz` answers `503`) and retries every few seconds, backing off to 30 seconds,
- the management API and resolve answer `503 {"error": "kek_unavailable"}` on every route of that replica,
- while no replica is Ready the Service has no endpoints, so the injector is unreachable as well: labelled pods marked `strict` are refused at creation, and other labelled pods start without secrets and without `.status`,
- the replica logs `master key unavailable, serving 503 and retrying` once, then `master key bootstrap retry failed` on each retry; the `error` field of both names the reason: `kek_unavailable: records_exist` or `record_list_failed` when the Secret is missing, `read_failed` when it cannot be read, `invalid_key_entry` or `primary_missing` when it is invalid,
- only when the Secret is missing (records exist, or the record list failed) does each attempt also write a `key_event` `kek_unavailable` audit line, with detail `records_exist` or `record_list_failed`. An unreadable or invalid Secret writes no `key_event` line, so look for the log lines above.

A replica that was already running when the Secret was deleted or damaged keeps opening records under the keys it loaded, but anything that needs the current primary key (a new user's first secret, `rotate-kek`, `rotate-dek`) fails with `kek_unavailable`, and when it restarts it fails closed as above. Restore the Secret before restarting anything.

**Recover by giving the replicas a valid Secret again, without losing any key the cluster still holds.** Owner records are never deleted or edited in this procedure. The live Secret, even a damaged one, can hold the only copy of a key (for example after a `rotate-kek` whose follow-up backup was skipped), and a backup can hold a damaged copy of a key the live Secret holds intact. So when a live Secret exists, never replace it with the backup: merge the backup into it (step 3), which keeps every valid live key. `user-secrets-kek.json` below is your latest backup.

You need bash (the commands are written and tested for it), `kubectl`, jq 1.6 or later (for `@base64d` and `--slurpfile`), and `comm`, `sort` and `grep` (coreutils and grep). Step 1 checks jq and stops when it is missing or too old. Run every step in one bash shell, in one directory that holds the backup. Each command below starts with the checks it depends on, so copy each one whole: when a check fails, the command does nothing, and you go back to step 1.

1. **Check jq, save what is there, and find out which case you are in.** This removes the files of any earlier attempt, stops at once if jq is missing or older than 1.6, saves the live Secret, and prints exactly one of `SAVED`, `MISSING` or `STOP`:

   ```bash
   rm -f user-secrets-kek.live.json get-kek.err live-ids.txt backup-ids.txt \
     user-secrets-kek.repaired.json
   if ! command -v jq > /dev/null || ! jq -n -e '"YQ==" | @base64d == "a"' > /dev/null 2>&1; then
     echo "STOP: jq 1.6 or later is required; install it and run step 1 again"
   elif kubectl -n us-system get secret user-secrets-kek -o json > user-secrets-kek.live.json 2> get-kek.err; then
     if test -s user-secrets-kek.live.json; then echo "SAVED: go to step 3"; else echo "STOP: empty copy"; fi
   elif grep -q '(NotFound)' get-kek.err; then
     rm -f user-secrets-kek.live.json; echo "MISSING: go to step 2"
   else
     rm -f user-secrets-kek.live.json; cat get-kek.err; echo "STOP: could not read the Secret"
   fi
   ```

   On `STOP`, change nothing: install jq, or fix whatever kept `kubectl` from reading the Secret (context, credentials, the API server), and run step 1 again. On `SAVED`, keep `user-secrets-kek.live.json` until the service is healthy again.

2. **`MISSING`: create the Secret from the backup**, then go to step 4. The command runs only when step 1 reported `NotFound`, and `create` never overwrites an existing Secret:

   ```bash
   grep -q '(NotFound)' get-kek.err && test ! -e user-secrets-kek.live.json && test -s user-secrets-kek.json && \
     kubectl -n us-system create -f user-secrets-kek.json
   ```

3. **`SAVED`: merge the backup into the live Secret.** This always runs on `SAVED`, even when the backup holds every live id, because the backup can hold a damaged value under an id whose live value is intact.

   The first command writes the live ids and the backup's ids to their own files. Each must hold at least one id (a saved live Secret always has one; an empty list means jq failed or the backup is unusable, and the command stops with `STOP`). Then it prints every id the live Secret holds and the backup does not: the merge keeps those, and the backup is out of date, so take a new one in step 4.

   ```bash
   if test -s user-secrets-kek.live.json && test -s user-secrets-kek.json && \
      jq -r '.data | keys[]' user-secrets-kek.live.json | sort > live-ids.txt && test -s live-ids.txt && \
      jq -r '.data | keys[]' user-secrets-kek.json | sort > backup-ids.txt && test -s backup-ids.txt; then
     comm -23 live-ids.txt backup-ids.txt
   else
     rm -f live-ids.txt backup-ids.txt; echo "STOP: could not list the ids; go back to step 1"
   fi
   ```

   Then repair the live Secret in place. This keeps every valid live entry, fills in from the backup each id that is missing or not a 32-byte key in the live Secret, and, when `primary` does not name a valid key, points it at the newest valid id (which key is primary only decides which key wraps new data keys; records always name their own). It runs only when both id lists were written, and `replace` runs only when jq succeeded and wrote a non-empty file:

   ```bash
   test -s user-secrets-kek.live.json && test -s live-ids.txt && test -s backup-ids.txt && \
   jq --slurpfile b user-secrets-kek.json '
     def valid: type == "string" and test("^[A-Za-z0-9+/]{43}=$");
     .data as $live
     | .data += ($b[0].data | with_entries(select(.key != "primary" and (.value | valid)
         and (($live[.key] // null) | valid | not))))
     | ([.data | to_entries[] | select(.key != "primary" and (.value | valid)) | .key] | sort) as $ids
     | ((.data.primary // "") | @base64d) as $primary
     | if any($ids[]; . == $primary) then .
       else .data.primary = ($ids | last | @base64) end
   ' user-secrets-kek.live.json > user-secrets-kek.repaired.json && \
   test -s user-secrets-kek.repaired.json && \
   kubectl -n us-system replace -f user-secrets-kek.repaired.json
   ```

   The file keeps the live Secret's `resourceVersion`, so `replace` fails instead of overwriting a change made in between; if it does, start again at step 1. A valid entry is 32 bytes, which is 44 base64 characters ending in exactly one `=`. If an entry is still invalid after the merge (a damaged key that no backup holds), the replicas stay unavailable: list it with `jq -r '.data | to_entries[] | select(.key != "primary" and (.value | test("^[A-Za-z0-9+/]{43}=$") | not)) | .key' user-secrets-kek.repaired.json`, and look for another backup that holds it before you decide anything else. The saved copies from step 1 keep it either way.

4. The replicas pick the Secret up on their next retry, within 30 seconds, and become Ready without a restart. Take a new backup of the result (see "Back up the master key").

A record wrapped under an id that no copy holds cannot be opened, and its owner's pods get `error kek_unavailable`; the record stays as it is, in case the key is found later.

**Never delete owner records (`us-*` Secrets) to get past this.** With no record left, the next replica to start creates a new, empty master key, and every stored secret is then gone for good, even if the backup turns up later. Without a backup, the stored secrets are lost: users have to store them again.

## Guard override

The service delivers only while it can confirm that both admission policies and bindings are in force as shipped (see "Guard limitations" in [`cluster/REVIEW.md`](../cluster/REVIEW.md)). The chart value `guard.mode: unverified` turns that check off. It is a last resort, for a cluster where the guard cannot verify the policies.

Setting it is a statement by the deployer: in the consumer namespaces, only the registered creators can create or patch pods, impersonate the creator ServiceAccounts, or create tokens for them. The service then trusts a pod's label and annotations by that statement alone. It does not stand in for a missing TokenReview binding (`cluster/rbac.yaml`); resolve still verifies every token.

With the override:

- the service delivers without watching or probing the policies, and skips the `pod_predates_guard` age check,
- it logs a warning, `guard overridden: secrets are delivered without a verified policy guard`, at start and every 5 minutes,
- `GET /api/v1/status` reports `state` and `mode` `overridden`, which the landing page's admin notice reads,
- every `secret_read` audit line carries `"guard": "overridden"`.

`guard.allowSharedNamespace: true`, which lets the service namespace also hold registered workloads or creators, is accepted only together with the override: every principal that can create pods in that namespace is then trusted with every user's secrets.

## Upgrade and rollback

Each release has two parts: the chart (the service image and its namespaced objects) and the cluster bundle `cluster/`, attached to the GitHub release as `nebari-user-secrets-cluster-<tag>.tar.gz`. The service carries its own copy of `cluster/policies.yaml` and compares both admission policies in the cluster with it (`internal/guard/expect.go`). A replica whose copy differs from the cluster's reports `confirmed_bad` and answers every resolve `503 guard_not_verified` until the two match again.

**Does the release change `cluster/`?** Compare the bundles of the two tags:

```bash
git diff v0.1.0 v0.2.0 -- cluster/
```

or unpack both release tarballs and `diff -r` them. A change to `policies.yaml` causes the window described below. The guard compares only the policies, their bindings and the `user-secrets-creators` ConfigMap, so a change to `webhook.yaml` or `rbac.yaml` alone does not.

**Order.** Upgrade the chart first, as at install, then apply the new bundle as soon as the rollout has finished:

```bash
helm upgrade user-secrets ./chart --namespace us-system -f my-values.yaml
kubectl rollout status deployment/user-secrets --namespace us-system
kubectl apply -k cluster/   # the new release's bundle
```

If the release changes `policies.yaml`, no order avoids a gap, because during a rolling update one of the two versions always disagrees with the cluster. With the chart first, each new replica reports `confirmed_bad` from its start until the bundle is applied, while the old replicas keep delivering until they are replaced or until their next periodic check (every 5 minutes while verified) sees the new replicas' bad marker and stops them too. With the bundle first, every old replica reports `confirmed_bad` at once, until the rollout has replaced it. Readiness does not wait for the guard (`/readyz` reports only the master key), so the rollout is not held up. Expect resolve to answer `503 guard_not_verified` from about the start of the rollout until a few seconds after the bundle is applied (a 2 second settle delay, then the probes). During that window an init container retries for 30 seconds and then gives up: a `soft` pod starts without secrets and its `.status` reads `error guard_not_verified ...`; a `strict` pod's init container exits 1. The kubelet retries it (unless the pod's `restartPolicy` is `Never`), but the window ends with a `verifiedSince` move (below), and a pod created before the new `verifiedSince` is refused `pod_predates_guard` on every later attempt. So a `strict` pod created during the window does not start until it is recreated, and a `soft` pod created then runs without secrets until it is recreated. A release that does not change `policies.yaml` has no such window.

**`verifiedSince` moves.** The guard fingerprints both policies and both bindings by `uid` and `generation`, and the creators ConfigMap by `uid` and `resourceVersion`. When that fingerprint changes, a replica stops delivering (`503 guard_not_verified`, with no grace period) until its probes pass again, then moves `verifiedSince` to an API-server time plus 30 seconds. A replica that saw `confirmed_bad` also leaves a marker in `user-secrets-guard-state` that makes the next verified evaluation move it. Most upgrades do one or both: applying a bundle with changed policies raises their `generation`, and the chart labels the creators ConfigMap with the chart version (`helm.sh/chart`), so upgrading to a new chart version rewrites that ConfigMap. After a move:

- pods already running keep the files and environment they received; nothing is taken from them,
- a pod that has not received its secrets and was created before the new `verifiedSince` (any time before the move plus 30 seconds, so including the whole window above) is refused `pod_predates_guard` for its whole life and must be recreated,
- a running pod whose init container runs again (for example after its node restarts) gets `.status` `error pod_predates_guard ...`, because its `creationTimestamp` is older than the new `verifiedSince`. Recreating the pod (stopping and starting the server, or deleting the pod so its controller makes a new one) fixes it.

**Rollback.** Do the same in reverse: roll the chart back, then apply the bundle of the release you are returning to, if it differs:

```bash
helm rollback user-secrets --namespace us-system
kubectl rollout status deployment/user-secrets --namespace us-system
kubectl apply -k cluster/   # the earlier release's bundle
```

The same window applies, and `verifiedSince` moves forward again; it never moves backwards. An upgrade or rollback does not change the owner records or the master key.

## Remove

Remove the cluster-scoped objects before the chart. Delete the bindings first, then the injector, then the rest of the bundle, then the chart:

```bash
kubectl delete validatingadmissionpolicybinding user-secrets-pod-guard user-secrets-creators
kubectl delete mutatingwebhookconfiguration user-secrets-injector
kubectl delete -k cluster/ --ignore-not-found
helm uninstall user-secrets --namespace us-system
```

Packs that opted in stop receiving secrets; nothing else changes. If the chart went first, labelled pods marked `strict` would be refused at creation while the injector still names a service that is gone, and other labelled pods would start without secrets.

`helm uninstall` leaves what the service created at run time in the namespace: `user-secrets-kek`, the owner records (`us-<hash>` and `us-<hash>-status` Secrets) and the `user-secrets-guard-state` ConfigMap. A reinstall in the same namespace picks them up. Deleting the namespace deletes them all, so back up `user-secrets-kek` and the records first if you may want them back.
