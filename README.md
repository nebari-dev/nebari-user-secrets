# nebari-user-secrets

Per-user secrets for Nebari workloads. Users store their own API keys and similar secrets once, tied to their Keycloak identity, and the secrets they enable for an app arrive as files in that app's pods: notebook servers, jhub-apps apps and Dask clusters first.

The proposal ([NIC ADR-0022](https://github.com/nebari-dev/nebari-infrastructure-core/pull/764), tracked in [nebari-dev/nebari-infrastructure-core#763](https://github.com/nebari-dev/nebari-infrastructure-core/issues/763)) is for NIC to deploy this component as foundational software, alongside `nebari-operator` and the landing page. Software packs consume it through a written contract; nothing changes for a pack until it opts in.

## Status

Implemented and under review, not yet released. The service (management API, resolve API and pod injector), the init container and its `user-secrets-env` wrapper, the Helm chart, the cluster bundle and the master-key admin commands are in this repo and pass the unit, chart and kind suites. CI also runs journeys against a real Nebari (Tier 3) in the merge queue, on `v*` tags and on manual dispatch, not on pull requests; once the latest NIC release contains nebari-infrastructure-core#787, a Tier 3 failure blocks. Until then a merge queue run skips Tier 3 after the NIC check and passes, and tag and dispatch runs report failures as warnings. [`docs/ci/coverage.md`](docs/ci/coverage.md) shows which journeys are covered today.

- [Design](docs/design/user-secrets.md): the architecture, the threat model and the alternatives considered. Start here.
- [Detailed spec](docs/design/user-secrets-spec.md): types, method signatures, program layout, test seams and the journeys that define done.
- [Contracts](docs/architecture/contracts.md): every interface this component offers or relies on.
- [Operations](docs/operations.md): install order, backing up and rotating the master key, recovering from `kek_unavailable`, the guard override and removal.
- [`chart/`](chart/): the Helm chart for the service.
- [`cluster/`](cluster/): the cluster-scoped objects (the two ValidatingAdmissionPolicies that guard pod identity and their bindings, the injector's webhook configuration and the service's cluster RBAC) and the kustomization that sets the service namespace. [`cluster/REVIEW.md`](cluster/REVIEW.md) is written for the teams that review them.
- [`test/policy/`](test/policy/): the admission test matrix and its transcripts on Kubernetes 1.30, 1.32 and 1.34.

## License

Apache-2.0. See [LICENSE](LICENSE).
