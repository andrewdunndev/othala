# CI policy

Local zone resources come first. CI is a replay of a run that already passed here, never the place a problem is found. An exhausted CI quota once blocked every merge; this file is the standing rule that keeps it from happening again.

- **Preflight first.** `just preflight` runs everything an MR pipeline runs: purity and the CI parity check, `just check`, the portal build, the rust `just gate` (when rust, primitives or the CI files changed), the ownership check on `item/*` branches, `just mutants <crate>` for each crate whose src changed (one at a time under the zone semaphore `flock ~/.cache/othala-mutants.lock`; `mutants=0` skips it), and `just e2e` when portal, e2e, deploy, kratos or hydra changed. `just preflight full=1` forces the lot, `mutants=0` skips the mutation tier. Caps default to `CARGO_BUILD_JOBS=4 MUTANTS_JOBS=2 RUST_TEST_THREADS=2`; set them in the environment to change them.
- **The log is the evidence.** `~/log/preflight-<shortsha>.log` begins with the HEAD sha and ends with `PREFLIGHT PASS <sha>`, written only when every step passed on a clean tree. No such line for the head commit, no push for review.
- **An MR body cites its `PREFLIGHT PASS <sha>` line**, and says which steps were skipped for lack of a matching change.
- **CI runs once per MR, as a replay.** Checkpoint pushes use `git push -o ci.skip`; only the final push runs a pipeline.
- **Never poll, retry or rerun a pipeline.** A red pipeline is reproduced locally with the same recipe, or reported as infra (runner, quota, registry). A rerun spends quota to learn nothing.
- **Every job is tagged to an estate runner through a variable** (`E2E_RUNNER_TAG`, a project variable, in `default:`); no job runs on the shared SaaS runners, and no file here names a machine.
- **The heavy tiers are schedule-only:** the image builds, e2e-upgrade, and the mutation and fuzz shards (`just gate-slow`). On a merge request they run only through the local `mutants-changed` and `e2e` steps of preflight.
- **Gate logic lives in recipes, never in CI.** Each job that runs on a merge request or push calls `just <recipe>` (plus allowlisted setup lines), and each recipe it calls is reachable from `just preflight`. `scripts/check-ci-parity.sh`, run by `just purity`, fails otherwise; a job that only runs on a release, schedule or tag is exempt.

Limits: jobs from the pipeline components (secret, osv, pin-audit, reference-check, node-build) are not in this repo and run only in CI; preflight's `just build` stands in for verify-othala.
