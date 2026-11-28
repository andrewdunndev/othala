# CI policy

Local zone resources come first. CI is a replay of a run that already passed here, never the place a problem is found. An exhausted CI quota once blocked every merge; this file is the standing rule that keeps it from happening again.

- **Preflight first.** `just preflight` runs what an MR pipeline runs: purity and the CI parity check, `just check`, the portal build, the rust `just gate` (when rust, primitives or the CI files changed), the ownership check on `item/*` branches (a detached HEAD or another branch name is logged as skipped; `branch=item/<id>` names it), and `just mutants-changed` when rust changed, under `flock ~/.cache/othala-mutants.lock` with `MUTANTS_JOBS=2`. `full=1` forces every step, `mutants=0` skips the mutation tier. Other caps default to `CARGO_BUILD_JOBS=4 RUST_TEST_THREADS=2`. It fetches `origin main` first and stops when `~` has under 80G free.
- **e2e is not an MR gate.** CI runs e2e only on tags and schedules, and this zone has no podman. When portal, e2e, deploy, kratos or hydra changed, preflight stops with "e2e: needs podman, absent in this zone; e2e for this MR is UNPROVEN until the next scheduled or tag pipeline". `e2e=0` proceeds, and the final line then reads `PREFLIGHT PASS <sha> (e2e UNPROVEN: deferred to schedule/tag)`.
- **The log is the evidence.** `~/log/preflight-<shortsha>.log` begins with the HEAD sha and ends with `PREFLIGHT PASS <sha>`, written only when every step passed on a clean tree. No such line for the head commit, no push for review.
- **An MR body cites its `PREFLIGHT PASS` line**, and says which steps were skipped and what is UNPROVEN.
- **CI runs once per MR, as a replay.** Checkpoint pushes use `git push -o ci.skip`; only the final push runs a pipeline.
- **Never poll, retry or rerun a pipeline.** A red pipeline is reproduced locally with the same recipe, or reported as infra (runner, quota, registry).
- **Every job is tagged to an estate runner through a variable** (`E2E_RUNNER_TAG`, a project variable, in `default:`); no job runs on the shared SaaS runners, and no file here names a machine.
- **The heavy tiers are schedule-only:** the image builds, e2e, e2e-upgrade, and the mutation and fuzz shards (`just gate-slow`).
- **Gate logic lives in recipes, never in CI.** Each job that runs on a merge request or push (anything but a tag, schedule or web/api rule) calls `just <recipe>` plus allowlisted setup lines, uses no key the check does not understand, and each recipe is reachable from `just preflight`. `scripts/check-ci-parity.sh`, run by `just purity`, parses the YAML (defaults, `extends`, `!reference`, anchors, includes) and fails otherwise.

CI-only, not run by preflight: the catalog components (secret, osv, pin-audit, reference-check, node-build, automerge-gate, cloudflare-worker, container, release). Follow-up: mise-pinned local recipes for gitleaks (secret-verdict) and osv-scanner (osv-verdict), in preflight, once mise.toml may pin them.
