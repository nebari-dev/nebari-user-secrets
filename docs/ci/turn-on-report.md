# Turning on the merge queue and required checks: report

Written 2026-11-26 and brought up to date 2026-12-23, for the decision to change the `main` ruleset. Nothing proposed here has been turned on: the ruleset in the appendix is unchanged. Every number below is labelled with the run it came from.

**Tier 3 always blocks.** NIC v0.19.0 (2026-11-30) was the first release with nebari-infrastructure-core#787, which the chart needs. The runs of November below were made before that, while Tier 3 could still report a failure as a warning.

**Until the queue is on, nothing runs Tier 3 before a merge.** It is skipped on pull requests and runs in the merge queue, on `v*` tags and by hand.

## Merge queue

**Available:** yes. The repository is public, and a merge queue is a ruleset rule on `main`.

**Proposed ruleset** (an update to ruleset `main`, id 27031502). It keeps the existing rules (no deletion, no force push, one approval, squash only), makes the approval rule stricter, and adds required checks and a merge queue:

```json
{
  "bypass_actors": [{"actor_id": null, "actor_type": "OrganizationAdmin", "bypass_mode": "always"}],
  "rules": [
    {"type": "deletion"},
    {"type": "non_fast_forward"},
    {"type": "pull_request", "parameters": {"required_approving_review_count": 1, "dismiss_stale_reviews_on_push": true, "required_reviewers": [], "require_code_owner_review": false, "dismissal_restriction": {"enabled": false, "allowed_actors": []}, "require_last_push_approval": true, "required_review_thread_resolution": false, "require_extra_approval_for_unattributed_changes": true, "allowed_merge_methods": ["squash"]}},
    {"type": "required_status_checks", "parameters": {"strict_required_status_checks_policy": false, "required_status_checks": [
      {"context": "tier1", "integration_id": 15368},
      {"context": "tier2-e2e", "integration_id": 15368},
      {"context": "tier2-policy (v1.30.13)", "integration_id": 15368},
      {"context": "tier2-policy (v1.32.11)", "integration_id": 15368},
      {"context": "tier2-policy (v1.34.3)", "integration_id": 15368},
      {"context": "tier3", "integration_id": 15368}
    ]}},
    {"type": "merge_queue", "parameters": {"merge_method": "SQUASH", "max_entries_to_build": 2, "min_entries_to_merge": 1, "max_entries_to_merge": 5, "min_entries_to_merge_wait_minutes": 5, "grouping_strategy": "ALLGREEN", "check_response_timeout_minutes": 100}}
  ]
}
```

- **Checks:** the five Tier 1 and Tier 2 checks, which run on `pull_request` and `merge_group`, and `tier3`, which reports skipped on pull requests and does a full run in the queue. GitHub requires `merge_group` triggers for every required check, or the queue waits for a check that never reports ([managing a merge queue](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/configuring-pull-request-merges/managing-a-merge-queue#triggering-merge-group-checks-with-github-actions)); `ci.yml` and `journeys.yml` both have it.
- **`integration_id` 15368** is the GitHub Actions app, so a status of the same name from anything else does not count. It does not say which workflow reported it: a pull request can change a workflow, or add one with a job called `tier3`. The control for that is the review of `.github/workflows`. `TestRequiredChecksAreNotSwitchedOff` in Tier 1 notices a change to what the checks run, but the same pull request could change that test, or switch Tier 1 itself off. A stronger control is a `CODEOWNERS` file for `.github/workflows/`, `ci/`, `Makefile` and `test/journeys/`, with `require_code_owner_review` set to `true`. The proposal does not include it, because the owners have to be chosen first.
- **Approvals:** `dismiss_stale_reviews_on_push` and `require_last_push_approval` change to `true`. Today an approval stays valid when more commits are pushed after it, so an approved PR could still gain a change to the checks. With both on, someone other than the last pusher has to approve what is merged.
- **Bypass:** organization admins can merge past every rule here, the checks and the queue included. The proposal keeps that as it is. With `bypass_mode` `pull_request` they could still do it on a pull request but not push to `main` directly; with an empty list nobody could.
- **Build concurrency 2, merge size 1 to 5:** from the throughput section below. The 5-minute wait has no effect while the minimum is 1.
- **`ALLGREEN`** ("only merge non-failing pull requests"): every PR in a group must pass, so one bad PR does not ride in on a passing group.
- **Check timeout 100 minutes:** above Tier 3's 90-minute job limit, so the queue never gives up on a run that can still pass. The slowest measured Tier 3 job was 29 min 6 s, the failed NIC deploy below.

## Stacking

The work is a chain of plain PRs, each based on the branch of the one before it. #1 to #8 merged by 2026-12-23, squashed one at a time without a queue; #9, #11, #12 and #13 are open.

- `main` allows squash only. After a PR is squashed, the next branch still carries its original commits, so it has to be rebased (`git rebase --onto main <old tip of the merged branch> <next branch>`) and force-pushed, and its base changed to `main`. That was done by hand for every PR so far.
- GitHub changes the base itself when the merged branch is deleted ([merging a pull request](https://docs.github.com/en/pull-requests/how-tos/merge-and-close-pull-requests/merging-a-pull-request#about-pull-request-merges)). `delete_branch_on_merge` is `false` here, so this has not been observed. Turning it on saves that step, not the rebase.
- With a merge queue, each PR enters the queue only after its rebase, so a stack still merges one PR at a time, in order. The proposed approval settings dismiss an approval when that rebase is pushed, so each PR of a stack also needs a new one, from someone other than whoever pushed it.

## Tier 3 time and size

**Release run on NIC `v0.20.0`, blocking, both journeys passed.** Run [51421669862](https://github.com/nebari-dev/nebari-user-secrets/actions/runs/51421669862), 2026-12-23, whole job about 9 min 7 s: deploy 366 s, image 64, seed 2, register 18 and 25, converge 10, journeys 37. It used deploy-nebari-action v0.3.0. Run [51424670269](https://github.com/nebari-dev/nebari-user-secrets/actions/runs/51424670269) the same day used v0.4.0, as Tier 3 does now, and passed in 11 min 55 s, with 478 s for the deploy. Plan with 9 to 12 minutes.

All runs in this section ran on short-lived scratch branches that were deleted afterwards. A `workflow_dispatch` run needs the workflow on the default branch, and `journeys.yml` is not there yet, so each scratch branch added a `push` trigger for itself. The release runs' branches changed nothing else. The proof run's branch also replaced the gate step with fixed outputs: NIC `de81b11`, blocking.

Tier 3 runs on `ubuntu-latest`. The deploy step is `nebari-dev/deploy-nebari-action` (v0.4.0 in run 51424670269, v0.3.0 in the others), which replaced `action-nebari-sandbox` v3.0.0 during this slice (the sandbox cannot deploy NIC v0.15.0 or later: it waits for a MetalLB namespace NIC no longer creates).

**Proof run on the #787 merge commit (`de81b11`), full run with the journeys.** Run [45651421474](https://github.com/nebari-dev/nebari-user-secrets/actions/runs/45651421474), attempt 2, 2026-11-25. Step durations from the jobs API:

| Phase | Seconds |
|---|---|
| Deploy Nebari (fetch and build NIC at the sha, `nic deploy`, the action's convergence wait) | 489 |
| Build the image and load it into the cluster | 73 |
| Seed Keycloak | 1 |
| Prepare the install | 0 |
| Register the chart | 19 |
| Register the cluster bundle | 24 |
| Platform convergence | 11 |
| Journeys (`TestChartConvergesOnNebari`, `TestManagementOnNebari`) | 37 |
| Whole job | 686 (11 min 26 s) |

**Release run in November (`v0.18.0`, then the latest), platform bring-up up to our install.** Run [45796258597](https://github.com/nebari-dev/nebari-user-secrets/actions/runs/45796258597), 2026-11-26, job 20 min 39 s. The gate chose `v0.18.0` (`dfae9f2`) and decided `NON-BLOCKING`. NIC deployed and our chart registered and synced, then `user-secrets` stayed `Synced`/`Degraded`: `v0.18.0` has no `nebari-ca-issuer`, so the serving certificate is never issued. The job ended with the warning "Tier 3 failed (NON-BLOCKING until a NIC release contains #787): converge journeys" and exited 0, as designed. Phase times from the workflow's own timing step:

| Phase | Seconds |
|---|---|
| deploy (download NIC `v0.18.0`, `nic deploy`, the action's convergence wait) | 296 |
| image | 85 |
| seed | 1 |
| prepare | 0 |
| register-chart | 22 |
| register-cluster | 22 |
| converge (ran to its 10-minute limit: our chart cannot become Healthy on `v0.18.0`) | 605 |
| journeys (failing against the unready service) | 168 |

Platform bring-up up to our install is the first six rows: 426 s, about 7 minutes. A release download is faster than the proof run's source build (296 s against 489 s for the deploy step).

**Other Tier 3 runs on the deploy action, for variance:**

| Run | NIC | Result | Job time |
|---|---|---|---|
| [45643916686](https://github.com/nebari-dev/nebari-user-secrets/actions/runs/45643916686) | `de81b11` | convergence check failed (required NIC's own Applications to be Synced; fixed) | 21 min 7 s |
| [45649868264](https://github.com/nebari-dev/nebari-user-secrets/actions/runs/45649868264) | `de81b11` | both journeys passed; job failed on a Tier 1 test the step should not have run (fixed) | 11 min 12 s |
| [45651421474](https://github.com/nebari-dev/nebari-user-secrets/actions/runs/45651421474) attempt 1 | `de81b11` | NIC's own deploy failed: "Failed to install Argo CD: context deadline exceeded" | 29 min 6 s |
| [45651421474](https://github.com/nebari-dev/nebari-user-secrets/actions/runs/45651421474) attempt 2 | `de81b11` | green | 11 min 26 s |

One of seven NIC deploys on the deploy action (the four runs above and the three release runs) failed inside NIC's Argo CD install, before any of our steps. That is a small sample, but it is the main risk of requiring `tier3`: a platform failure would remove a good PR from the queue.

The second risk is the step that finds the NIC release. If the GitHub API cannot say which release is latest, or that release does not contain #787, `tier3` fails: it never passes by skipping. The step retries for about two minutes (6 attempts, 5 to 25 s apart), so a short API outage is unlikely to remove a PR.

## Queue throughput

Measured job times (PR #8, run [45629281918](https://github.com/nebari-dev/nebari-user-secrets/actions/runs/45629281918)): `tier1` 3 min 25 s, `tier2-e2e` 8 min 3 s, `tier2-policy` 1 min 28 s to 1 min 46 s. Tier 3: 9 to 12 minutes (the two v0.20.0 runs above).

The queue checks every PR separately, on top of the ones ahead of it. The merge size only limits how many checked PRs reach `main` together ("Merge limits do not combine `merge_group` builds", same GitHub page), so it saves no runs. The checks of one PR run in parallel, so it takes as long as Tier 3: 9 to 12 minutes.

- **Rate:** with build concurrency 2, about 10 to 13 PRs an hour.
- **A busy day here** is a stack or a handful of PRs. Five independent PRs take three rounds, about half an hour. A stack takes one round per PR, plus the rebase between them.
- **A failing PR** is removed, and the PRs behind it are checked again without it ([failing CI](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/configuring-pull-request-merges/managing-a-merge-queue#failing-ci)), so it costs them one more round. A Tier 3 platform failure costs the same.

## Runner fit

`ubuntu-latest` for public repositories: 4 vCPU and 16 GB memory. The CI spec assumed 14 GB of free disk; the runner measured below had far more.

From the November release run's resource step (run 45796258597; the v0.20.0 run was close, with 4753 MB of memory used and CPU requests at 57%), a snapshot after the journeys, not a peak:

```
               total        used        free      shared  buff/cache   available
Mem:           15983        4080        1051          94       11291       11903
Filesystem      Size  Used Avail Use% Mounted on
/dev/root       145G   68G   78G  47% /
```

Node `us-journeys-control-plane` (the single kind node, on the runner): allocatable 4 CPU and 16366628Ki memory; pod requests 2390m CPU (59%) and 4194Mi memory (26%); limits 6050m CPU (151%) and 10246Mi memory (64%).

- **Memory fits:** about 4 GB used and 11.9 GB available of 16 GB at the snapshot. Limits are below the node's memory, so even every pod at its limit (10 GB) fits.
- **CPU is overcommitted on limits** (151%), as is normal for kind; requests are at 59%, so scheduling fits. CPU contention is the likely cause of slow phases, and possibly of the one failed Argo CD install above.
- **Disk fits with room:** the runner's root filesystem reported 145 GB with 78 GB free, more than the 14 GB the CI spec assumed. GitHub's runner image determines this; the 14 GB figure in the spec is out of date for this runner.
- **Not measured:** the peak during the deploy. The step records one snapshot at the end. If the queue later shows memory trouble, sampling during the deploy is the next measurement.

Tier 3 fits the standard runner; no larger runner is needed.

## Appendix: the ruleset, unchanged

Read with `gh api repos/nebari-dev/nebari-user-secrets/rulesets` and `gh api repos/nebari-dev/nebari-user-secrets/rulesets/27031502` before Slice 8's work started (2026-11-25) and again on 2026-11-26 and 2026-12-23; the rules are identical.

```json
{
  "id": 27031502,
  "name": "main",
  "target": "branch",
  "enforcement": "active",
  "conditions": {
    "ref_name": {
      "exclude": [],
      "include": [
        "~DEFAULT_BRANCH"
      ]
    }
  },
  "rules": [
    {
      "type": "deletion"
    },
    {
      "type": "non_fast_forward"
    },
    {
      "type": "pull_request",
      "parameters": {
        "required_approving_review_count": 1,
        "dismiss_stale_reviews_on_push": false,
        "required_reviewers": [],
        "require_code_owner_review": false,
        "dismissal_restriction": {
          "enabled": false,
          "allowed_actors": []
        },
        "require_last_push_approval": false,
        "required_review_thread_resolution": false,
        "require_extra_approval_for_unattributed_changes": true,
        "allowed_merge_methods": [
          "squash"
        ]
      }
    }
  ],
  "bypass_actors": [
    {
      "actor_id": null,
      "actor_type": "OrganizationAdmin",
      "bypass_mode": "always"
    }
  ]
}
```
