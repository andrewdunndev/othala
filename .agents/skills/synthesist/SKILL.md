---
name: synthesist
description: >-
  Workflow and command reference for the synthesist CLI, a specification graph
  manager that tracks trees, specs, tasks, discoveries, campaigns, outcomes and
  sessions as claims under claims/. Use when planning, tracking or recording
  work in this repo with synthesist: starting or resuming a spec, creating or
  claiming tasks, recording discoveries, managing sessions and phases, or any
  other synthesist read or write.
---

<!-- Everything below is the output of `mise exec -- synthesist skill`, at the
     version pinned in mise.toml. Regenerate it when that pin moves; do not
     hand-edit it. -->

# Synthesist -- Specification Graph Manager (v3)

## Data Model

Estate > Trees > Specs > Tasks.

- **Tree**: a project domain (e.g. "upstream", "lever", "sysml")
- **Spec**: a unit of work within a tree (e.g. "auth-migration", "gkg-bench")
- **Task**: an atomic work item in a dependency DAG within a spec
- **Discovery**: a timestamped finding recorded during work
- **Campaign**: an umbrella grouping of specs pursuing a shared outcome
- **Session**: a tag applied to writes, identifying who and when
- **Phase**: the current point in the workflow state machine (per session)

Path format: `tree/spec` (e.g. "upstream/auth", "lever/ci-containers").

Every entity is a **claim** in an append-only, content-addressed log
stored in `claims/`. Updates are recorded as *supersessions* -- the
previous claim is not overwritten, the full history is preserved.
Multi-user writes merge automatically via CRDT.

Observation-layer data -- stakeholders, dispositions, signals,
topics -- has moved to the `lattice` tool. It is no longer part of
synthesist.

## Worked Example: Full Session Lifecycle

```bash
# 1. Initialize and start a session
synthesist init                                      # creates the claims/ directory
synthesist session start research --tree upstream --spec auth \
  --summary "Auth migration research"

# 2. Set phase and create the work plan
export SYNTHESIST_SESSION=research
synthesist phase set plan                            # orient -> plan for this session
synthesist tree add upstream --description "GitLab upstream project"
synthesist spec add upstream/auth --goal "Migrate auth API from v2 to v3"
synthesist task add upstream/auth "Research API versioning strategy"
synthesist task add upstream/auth "Implement token refresh migration" --depends-on t1
synthesist task add upstream/auth "Write integration tests" --depends-on t2 --gate human

# 3. Pin the agree snapshot, then present plan to human (AGREE phase)
synthesist spec update upstream/auth --agree-snapshot <claim-iris>
synthesist phase set agree
# Present: 3 tasks, t3 has human gate.
# Human approves. Human says: "proceed"

# 4. Execute
synthesist phase set execute
synthesist task claim upstream/auth t1
# ... do the research work ...
synthesist task done upstream/auth t1

# 5. Reflect -- check what's ready
synthesist phase set reflect
synthesist task ready upstream/auth
# Returns: [{"id": "t2", "summary": "Implement token refresh migration"}]
synthesist discovery add upstream/auth \
  --finding "v3 API supports token refresh natively, no custom implementation needed" \
  --impact "high -- simplifies t2 significantly"

# 6. Continue executing
synthesist phase set execute
synthesist task claim upstream/auth t2
synthesist task done upstream/auth t2
# t3 has gate=human: present it to the human, and claim it only once
# they approve, naming them. The claim is refused without --approved-by.
synthesist task claim upstream/auth t3 --approved-by "Dana Reyes"
synthesist task done upstream/auth t3

# 7. Report and close (a session cannot close while it owns in_progress tasks)
synthesist phase set report
synthesist discovery add upstream/auth \
  --finding "Migration completed using incremental approach"
synthesist session close research
```

## Behavioral Contract

### Workflow State Machine

7-phase cycle. Phase enforcement is algorithmic -- the CLI rejects
operations that violate the current phase. Transitions are validated.

| Phase | Accepted writes | Transitions to |
|-------|-----------------|---------------|
| ORIENT | None. Read status and discoveries. | plan |
| PLAN | Everything except `task claim`, `task done`, `task block`. Build the plan here: trees, specs, tasks, dependencies, acceptance criteria. Pin the agree snapshot with `spec update --agree-snapshot <claim-iris>` before leaving. | agree |
| AGREE | None. Present the plan and block until the human approves. | execute |
| EXECUTE | `task claim`, `done`, `reset`, `block`, `wait`; `discovery add`; `spec update`. Not `spec add`, nor `task add`, `cancel`, `update`, `acceptance`: those change the plan. | reflect, report |
| REFLECT | `discovery add`; `spec update`; `task reset`, `block`, `wait`. Not `task claim` or `done`, nor `task add`, `cancel`, `update`, `acceptance`. | execute, replan, report |
| REPLAN | Everything except `task claim` and `task done`. Change the plan here, then pin a new agree snapshot. | agree |
| REPORT | `discovery add` and `spec update` only. Then close the session. | (end) |

`outcome add` is accepted in every phase. `session` and `phase`
commands are not subject to the table. To change the plan during
EXECUTE or REFLECT, go through REPLAN and AGREE again; there is no
shortcut back.

Every fresh session starts in ORIENT and must transition to PLAN
before its first write. The orient -> plan transition is valid by
default, so `synthesist phase set plan --session=<id>` (or with
`SYNTHESIST_SESSION` set) works without `--force`.

**What `--force` does.** It overrides the per-phase write table,
phase transition validation, and task ownership (it takes over a task
another session owns). It does not override anything else: EXECUTE is
entered only from AGREE or REFLECT even with `--force`, and task
status transitions, claim dependencies, the human gate, acceptance
criteria, dependency and link validation, parent existence and
session liveness have no override. Reach for `--force` rarely; a
refusal usually means the workflow step before this one was skipped.

**Phase is per-session.** Each Phase claim is scoped to the
session id of the writing session. There is no estate-wide phase;
concurrent sessions can sit in different phases without
interfering. `synthesist phase show` and `synthesist phase set`
both require `--session=<id>` (or `SYNTHESIST_SESSION`); a missing
session fails with a discoverable error pointing at the
resolution.

To inspect every live session's phase at once, use
`synthesist status` (each entry in `sessions[]` carries its
current phase).

### Session Protocol

All write operations require a session that was started and is still
open. Writes are tagged with the session identifier so the origin of
every claim is recoverable. Reads need no session.

```bash
synthesist session start my-session           # appends a Session claim
export SYNTHESIST_SESSION=my-session          # or use --session=my-session
synthesist phase set plan                     # a fresh session is in ORIENT
synthesist task add tree/spec "task"          # writes tagged with the session
synthesist task list tree/spec                # reads current view
synthesist session close my-session           # appends a closing supersession
```

- **Start before writing.** A write from a session that was never
  started, or that has been closed, is refused, and so is `phase set`.
  `--force` does not change this. Run `session start` first.
- **A session belongs to the user who started it.** Its asserter is
  `user:local:<user>:<id>`, where `<user>` is `$USER`. Another user
  (or the same person under a different `$USER`) who wants to use the
  same id must run `session start` too; theirs is a separate session.
- **One open session per id.** `session start` is refused for an id
  you already have open. A closed session can be started again.
- **Finish or release work before closing.** `session close` is
  refused while the session owns in_progress tasks. Complete them, or
  release them with `synthesist task reset`.
- **Recovering a dead session's tasks.** From a live session, run
  `synthesist --force task reset --owned-by <dead-session>`. The reset
  is recorded under your session, not the dead one.

Sessions are *not* separate database files. There is no
`session merge` and no `session discard`.

Multi-user writes merge automatically via CRDT. Run
`synthesist conflicts` to surface unresolved supersessions when
concurrent writers have disagreed; resolve them by appending a new
claim that supersedes the contested chain.

### AGREE Gate

The AGREE phase is a hard gate. The agent presents:
1. The task tree (what will be done, in dependency order)
2. Assumptions and risks
3. Which tasks need human gates
4. What "done" looks like

The agent halts and waits for explicit human approval.

**Pin the agree snapshot before `phase set agree`.** While still in
PLAN, record the exact claims the human is agreeing to:

```bash
synthesist spec update <tree/spec> --agree-snapshot <claim-iris>
```

This pins the snapshot in PLAN so the AGREE gate is anchored to a
concrete set of claim IRIs rather than whatever the live view happens
to be at approval time. Run it before `synthesist phase set agree`.

The **plan-at-risk** overlay reports where the live plan no longer
matches the pinned snapshot. For each pinned task it compares the
plan fields (summary, description, depends_on, files, gate,
acceptance criteria) with the task as it stands now, and returns one
hit per task that was changed, cancelled, or added after agreement.
Claiming and completing tasks is the plan being carried out, not
changed, and produces no hit.

```bash
synthesist overlay run plan-at-risk
```

A hit means the human agreed to something other than what is now
planned: REPLAN, pin a new snapshot, and get agreement again. `task
ready` marks tasks of an affected spec with `plan_at_risk: true`.

### Task Lifecycle

Every task command checks the task's current status. A command not
listed for a status is refused; `--force` does not override this.

| Command | Accepted from | Result |
|---------|---------------|--------|
| `task claim` | pending | in_progress |
| `task done` | in_progress | done |
| `task reset` | in_progress, blocked, waiting | pending (owner cleared) |
| `task block` | pending, in_progress, waiting | blocked |
| `task wait` | pending, in_progress, blocked | waiting |
| `task cancel` | pending, in_progress, blocked, waiting | cancelled |
| `task update`, `task acceptance` | pending, in_progress, blocked, waiting | unchanged |

`done` and `cancelled` are final. To leave `blocked` or `waiting`,
use `task reset`, then claim again: a waiting task is finished with
`task reset`, `task claim`, `task done`. To redo finished work, add a
new task.

**Resuming work in a new session.** A fresh session starts in ORIENT
whatever state the spec is in, and EXECUTE is reached only through
AGREE. To pick up a spec someone already agreed, start a session, read
the spec and its tasks, then `phase set plan`, `phase set agree`,
present what you are about to continue, and wait for the human before
`phase set execute`. Tasks left in_progress by a session that is
closed can be released with `synthesist --force task reset --owned-by
<that-session>`; the refusal you get when you touch such a task says
whether its owner is still open.

**Claiming.** `task claim` is refused unless every dependency is
done; a cancelled dependency counts as unmet, so rewire it with
`task update --depends-on` during PLAN or REPLAN. A task with
`gate=human` additionally needs `--approved-by <name>`: stop, ask the
human, and pass the name of the person who approved. Never supply a
name on your own initiative. The name is stored on the task as
`gate_approved_by`.

**Ownership.** Claiming makes your session the task's owner. `done`,
`block`, `wait`, `cancel`, `update`, `acceptance` and `reset` on a
task owned by another session are refused. `--force` takes the task
over and makes you its owner; use it only when the other session is
known to be dead.

**Acceptance criteria.** `task done` runs every criterion's verify
command before completing the task: with `sh -c`, in the directory
you invoked synthesist from, with stdin closed and a 600 second limit
per command. All criteria run even if one fails. If any fails the
task stays in_progress and the error lists each failure with its exit
status and the tail of its output. Fix the cause and run `task done`
again. `--verify-timeout <seconds>` raises the limit. `--skip-verify`
completes the task without running anything and records
`verify_skipped: true` on it; use it only when the human tells you
to. Because the commands run from your current directory, run `task
done` from the directory the criteria were written for (normally the
repo root).

**Parents and names.** A tree must exist and be open before a spec
is added under it, and a spec must exist before tasks, discoveries
or outcomes are added to it. A tree name or spec id is added once;
adding it again is refused. A closed tree keeps its name and its
history, and accepts nothing new until `synthesist tree reopen <name>`.

## Command Reference

### Estate
```
synthesist init                                  # creates the claims/ directory; the only command that does
synthesist status                                # trees, task counts, ready tasks, sessions
synthesist check                                 # integrity errors, plus warnings for history the current rules would refuse
synthesist conflicts                             # list diamond conflicts (same prior superseded by >1 live successor)
synthesist version                               # version + update check
synthesist skill                                 # this file
```
A command that needs an estate and finds none fails with `no synthesist
estate found`; it creates nothing. That usually means you are in the
wrong directory: go to the project, or name its estate with
`--data-dir <dir>` or `SYNTHESIST_DIR`. Run `init` only for a project
that has no estate yet; a second `claims/` splits the record in two.
Below an existing `claims/` directory `init` is refused and names the
one it found, which the commands you run there use. Check whether it is
this project's estate. If it is, you do not need `init`. If it is not
(a stray estate, or an unrelated directory called `claims`), write
nothing to it and do not delete it: tell the human, and once they agree
run `synthesist --data-dir . init` to give the project its own estate.

### Trees
```
synthesist tree add <name> --description TEXT     # e.g. tree add upstream --description "GitLab"; the name must be new
synthesist tree list                              # hides closed trees
synthesist tree list --include-closed             # include trees superseded with status=closed
synthesist tree show <name>                       # name, description, spec_count, session_count
synthesist tree close <name>                      # supersede with status=closed; nothing can be added under it until reopened
synthesist tree reopen <name>                     # reopen a closed tree
synthesist tree close <name> --start-id <hash>    # disambiguate when multiple trees share <name>
```

### Specs
```
synthesist spec add <tree/spec> --goal TEXT        # e.g. spec add upstream/auth --goal "Migrate v2->v3"; tree must be open, id must be new
synthesist spec show <tree/spec>
synthesist spec update <tree/spec> --status done   # work delivered; spec moves to terminal state
synthesist spec list <tree>                       # positional form, e.g. spec list upstream
synthesist spec list --tree <name>                # flag form (same effect)
```
Status values: `draft`, `active`, `done`, `superseded`. To record
how a spec was disposed of (`completed`, `abandoned`, `deferred`,
`superseded_by`), use `synthesist outcome add` -- those are
Outcome claim values, not Spec status values, and the CLI rejects
them at parse time with a redirect message.

### Tasks
IDs auto-generate as t1, t2, ... unless --id is provided.
```
synthesist task add <tree/spec> "summary" --depends-on t1,t2 --gate human --files src/auth.rs
synthesist task list <tree/spec> --active          # hide cancelled tasks
synthesist task list <tree/spec> --human           # text table instead of JSON
synthesist task show <tree/spec> <id>              # full detail with deps, files, criteria, owner
synthesist task update <tree/spec> <id> --summary "revised summary"
synthesist task update <tree/spec> <id> --depends-on t4,t5   # replace dep list
synthesist task update <tree/spec> <id> --depends-on ""      # clear dep list
synthesist task acceptance <tree/spec> <id> --criterion "tests pass" --verify "cargo test"
synthesist task acceptance <tree/spec> <id> --clear    # remove every criterion (PLAN/REPLAN)
synthesist task claim <tree/spec> <id>             # pending -> in_progress (sets owner); every dependency must be done
synthesist task claim <tree/spec> <id> --approved-by "Name"   # required when the task has gate=human
synthesist task done <tree/spec> <id>              # in_progress -> done; runs every acceptance criterion first
synthesist task done <tree/spec> <id> --verify-timeout 1800   # per-command limit in seconds (default 600)
synthesist task done <tree/spec> <id> --skip-verify           # complete without running them; recorded on the task
synthesist task reset <tree/spec> <id>             # in_progress/blocked/waiting -> pending, clears owner
synthesist task reset                              # bulk: every in_progress task this session owns
synthesist --force task reset --owned-by <session> # bulk: another (dead) session's in_progress tasks
synthesist task separate <tree/spec> <id>          # one id, several live heads: give each its own id (PLAN/REPLAN)
synthesist task block <tree/spec> <id>             # pending/in_progress/waiting -> blocked
synthesist task wait <tree/spec> <id> --reason "waiting on MR !123"   # pending/in_progress/blocked -> waiting
synthesist task cancel <tree/spec> <id> --reason "approach changed"   # any status except done -> cancelled
synthesist task ready <tree/spec>                  # pending tasks with all deps done
```
`--depends-on` accepts only ids of other existing tasks in the same
spec and refuses a list that would close a cycle. `done` and
`cancelled` are final. See **Task Lifecycle** for the full rules.

### Discoveries
```
synthesist discovery add <tree/spec> --finding "SQLite outperforms DuckDB for this workload" --impact high
synthesist discovery list <tree/spec>
```

### Outcomes
Outcome claims express *what happened* to a spec (distinct from
Spec status, which expresses *what state the spec is in*). Each
Outcome is its own claim with its own asserter and timestamp;
multiple Outcomes against the same spec form a history.
```
synthesist outcome add <tree/spec> --status completed --note "shipped in MR !500"
synthesist outcome add <tree/spec> --status abandoned --note "scope folded into auth-v3"
synthesist outcome add <tree/spec> --status deferred --note "blocked by upstream"
synthesist outcome add <tree/spec> --status superseded_by --linked-spec other/spec --note "absorbed"
synthesist outcome list <tree/spec>
```
Status values: `completed`, `abandoned`, `deferred`,
`superseded_by`. The `superseded_by` status requires
`--linked-spec` (the schema rejects it without). `--linked-spec`
must name another spec that exists, as `tree/spec`.

### Campaigns
```
synthesist campaign add <tree> <spec-id> --summary "Auth migration"
synthesist campaign add <tree> <spec-id> --backlog --title "Future: OAuth2 support"
synthesist campaign add <tree> <spec-id> --summary "Token refresh" --blocked-by auth,oauth2
synthesist campaign list <tree>
```
An active entry must name a spec that exists; a `--backlog` entry may
name one that is still to be written. Each `--blocked-by` id must be
an existing spec or campaign entry of the same tree.

### Sessions
```
synthesist session start <id> --tree upstream --spec auth --summary "Auth work"   # refused if you already have <id> open
synthesist session close <id>                     # refused while the session owns in_progress tasks
synthesist session close <id> --start-id <hash>   # disambiguate when multiple openers share <id>
synthesist session list                           # open sessions
synthesist session status <id>                    # active or closed, and when it started
```

Only a session that was started and is still open may write. A
closed session can be started again with the same id.

Multi-user writes merge automatically via CRDT. Run
`synthesist conflicts` to surface unresolved supersessions.

### Phase
Phase is per-session in v3. Both `phase show` and `phase set`
require `--session=<id>` or `SYNTHESIST_SESSION`. To see every
live session's phase at once, use `synthesist status`.
```
synthesist phase show --session=<id>               # current phase for one session
synthesist phase show                              # ERROR if SYNTHESIST_SESSION unset
synthesist phase set plan --session=<id>           # orient -> plan (validated)
synthesist phase set execute --session=<id>        # accepted only from agree or reflect
synthesist --force phase set replan --session=<id> # override transition validation (never into execute)
```

### Data Management
```
synthesist export                                                                  # full JSON backup (claim log export)
synthesist import backup.json                                                      # restore from backup
synthesist migrate status                                                          # report schema version + pending migrations
synthesist migrate v2-to-v3 --dry-run                                              # plan the v2-to-v3 migration without writing
```

Migration is an integrated subcommand. Pass `--dry-run` first to
plan the chain, then re-run without it. See synthesist/MIGRATION.md
for the operator runbook.

Observation commands (`stakeholder`, `disposition`, `signal`,
`topic`, `stance`, `landscape`) have moved to the `lattice` tool.
Running them here prints a pointer to the replacement.

### Graph
Read-only projection of the whole estate as one JSON document
(`synthesist.graph/1`) for renderers and agents: tree, spec and task
nodes plus `contains`, `depends_on` (prerequisite -> dependent),
`superseded_by` and `blocked_by` edges. Reads the logs directly; needs
no session and works in any phase.
```
synthesist graph                                   # whole estate (closed trees hidden)
synthesist graph --tree upstream --task-status pending,in_progress
synthesist graph --spec upstream/auth --ready      # ready tasks; neighbours kept as ghosts
synthesist graph --search oauth --search-mode filter
synthesist graph --include discoveries,closed-trees --detail
synthesist graph --format html -o graph.html --open  # offline page: Overview + Layered DAG
```
Rollups always cover each spec's full task set, even when filtered.
`--search-mode filter` only narrows what the other filters kept.
An explicit `--tree` / `--spec` includes a closed tree.

## Display Conventions

- All output is JSON. The LLM formats for human display.
- Group tasks by status when presenting to humans.
- Use tables for task lists, not raw JSON.
- Summarize before showing detail.

## Error Handling

Errors return non-zero exit code and a message on stderr. A refusal
names the thing it is about, its current state, what would be
accepted, and the commands or phases that lead there. **Follow the
route the error prints.** Do not reach for `--force` to get past a
refusal whose message gives you a legal path:

```
error: task upstream/auth/t1 is in_progress; `task claim` is accepted only from: pending. It is already yours; run `synthesist task done upstream/auth t1` when the work is finished.
error: phase violation (plan): `task claim` is not accepted in PLAN; it is accepted in: execute. Path from here: plan -> agree -> execute. AGREE is the human's approval of the plan: present it and wait for their answer before `phase set execute`. Change phase with `synthesist phase set <phase>`, or pass --force to override the phase gate.
error: task upstream/auth/t2 cannot be claimed: dependency t1 is pending, not done. `task claim` is accepted only when every dependency is done; complete them first, or change the list with `synthesist task update <tree/spec> <id> --depends-on <ids>`.
error: task upstream/auth/t3 has gate=human; `task claim` is accepted only with --approved-by <name>, naming the person who approved starting it. Stop and ask the human; do not supply a name yourself.
error: task upstream/auth/t1 already owned by research; `task done` is accepted only from the owning session. Session research is still open and last wrote on <date>: check with whoever is running it before taking its work. Pass --force to take the task over.
error: invalid phase transition: plan -> execute (valid: agree). EXECUTE is entered only from agree or reflect; --force does not skip AGREE. Legal path: plan -> agree -> execute, one `synthesist phase set <phase>` at a time. AGREE is the human's approval of the plan: present it and wait for their answer before `phase set execute`.
error: session ghost was never started; `task claim` is accepted only from a started, open session. Start it with `synthesist session start ghost`, or see open sessions with `synthesist session list`.
error: invalid session ID '../main': must not contain path separators or '..'
```

A failed acceptance check lists every failing criterion:

```
error: task upstream/auth/t2 stays in_progress: 1 of 2 acceptance criteria failed.
  [2] tests pass: `cargo test` exited with status 101
      | test auth::refresh ... FAILED
`task done` is accepted only when every verify command exits 0. Fix the failures and run it again, raise the limit with --verify-timeout <seconds>, or pass --skip-verify to complete the task with the skip recorded on it.
```

Schema errors carry full diagnostic detail: claim type, field
name, actual value, and expected enum set. The `--status
completed` / `abandoned` / `deferred` family on `spec update`
rejects with an inline redirect at parse time:

```
error: invalid value 'completed' for '--status <STATUS>':
       `completed` is an Outcome value, not a Spec status.
       To record this disposition, run
       `synthesist outcome add <tree>/<spec> --status completed [--note "..."]`.
       Spec status accepts: draft, active, done, superseded
```

On error: read the message, diagnose the root cause, fix it.
Do not retry the identical command blindly.

### `synthesist check` warnings

The rules above apply to new writes. An estate written before them
keeps working: reads never fail on old history, and each task is
judged by its current status only. `synthesist check` reports what
the rules would refuse today as warnings; they do not fail the check
(`passed` stays true).

| Warning kind | Meaning |
|--------------|---------|
| `illegal_transition` | a task moved between statuses by a step no command accepts now |
| `done_with_unmet_dependencies` | a done task depends on a task that is not done |
| `dependency_cycle` | tasks of a spec depend on each other in a loop; none can be claimed |
| `orphan_tree`, `orphan_spec` | claims are filed under a tree or spec that was never created |
| `duplicate_head` | a tree name, spec id or task id was added more than once |
| `unstarted_session` | a session wrote claims without being started |
| `dangling_link` | an outcome's linked spec or a campaign blocker does not exist |
| `abandoned_task` | in-progress tasks belong to a session that is not open |
| `cancelled_dependency` | an open task depends on a cancelled task and cannot be claimed |
| `unowned_task` | an in-progress task has no owner; any session may complete it |
| `acceptance_not_a_command` | an open task has a verify command that is not a command on this machine |

Every warning carries `needs_action` and an `action` saying what to
do; `summary` gives the totals per kind.

### Working on an estate written before these rules

Nothing has to be migrated. History written by an older release is
accepted as it is: reads never fail on it, and each task is judged by
its current status only. The rules apply to what you write next. When
a command is refused, the error names the legal next step; follow it.

After upgrading, run `synthesist check`. Every warning has an
`action`, and `summary` groups them. Only warnings with
`needs_action: true` block work. `synthesist status` lists those under
`needs_attention`. Run it again after fixing: creating a missing tree
can reveal specs missing under it.

| What you find | Way out |
|---|---|
| Your session id is refused as never started, or as started by someone else | `synthesist session start <id>`. A session belongs to the user who started it; `session list` shows who that is. |
| A session is in ORIENT and every write is refused | `phase set plan`, `phase set agree`, wait for the human, `phase set execute`. A session that never set a phase is in ORIENT, even if it was working before the upgrade. |
| A task is in_progress under a session that is closed or was never started | `synthesist --force task reset --owned-by <session>`, then `task claim`. |
| A task is in_progress under a session that is open but silent | The refusal says when that session last wrote. Ask the human; if it is abandoned, release its tasks as above. |
| An open session nobody will return to | Release its tasks as above, then `synthesist session close <id>`. Anyone may close it. |
| A waiting or blocked task that is in fact finished | `task reset`, `task claim`, `task done`. |
| A pending task that was in fact done earlier | `task claim`, `task done`. |
| A done or cancelled task that needs more work | Add a new task, in PLAN or REPLAN. `done` and `cancelled` are final. |
| A task with gate=human | Ask the human, then `task claim --approved-by <name>`. |
| A task is in_progress with no owner | An older release did not record one. Any session in EXECUTE may complete it with `task done`; or `task reset`, then `task claim`, to own it first. |
| A task depends on a cancelled or missing task, or on itself | In PLAN or REPLAN, `task update <tree/spec> <id> --depends-on <ids>`. An empty value clears the list. `check` prints the exact command. |
| A task has acceptance criteria written under 3.0.x | They never ran before; `task done` now runs each one with `sh` in the directory you call it from. Read them with `task show` first. Some are descriptions, not commands: in PLAN or REPLAN, `task acceptance <tree/spec> <id> --clear`, then add real commands. |
| Acceptance criteria fail, or cannot run on this machine | Fix the failure, or `task done --skip-verify`; the skip is recorded on the task. |
| Claims sit under a tree or spec that was never created | `tree add <name> --description <text>`, `spec add <tree/spec> --goal <text>`, once. |
| A closed tree still needs work | `synthesist tree reopen <name>`. |
| A tree or spec was added twice | `tree close <name> --start-id <id>` for the extra tree head; `spec update <tree/spec>` with no fields for the spec. `check` prints the exact command. |
| One task id has several live heads | Two writers added a task under the same id, and commands reach only one. In PLAN or REPLAN, `synthesist task separate <tree/spec> <id>`: the oldest keeps the id, each other head gets a new one, nothing is merged. |
| A spec's agree snapshot is empty | 3.0.0 dropped it on `spec update`. Pin it again in PLAN or REPLAN with `spec update <tree/spec> --agree-snapshot <ids>`. |
| `illegal_transition`, `done_with_unmet_dependencies`, `dangling_link`, another user's `unstarted_session` | Nothing. They describe the past. |

### `synthesist check` errors on existing data after upgrading from v2.3.x

Estates upgrading from v2.3 may surface schema errors for spec
claims with `status: "completed"`, `"abandoned"`, or `"deferred"`.
v2.3's CLI advertised those values in `--help` even though the
schema rejected them; users sometimes wrote them via `--force`.
v2.4.0 surfaces those claims as schema errors during `check`.
The estate is still usable -- errors are advisory.

To clean, record the disposition as an `Outcome` claim and reset
the spec status to a valid terminal value:

```
synthesist outcome add <tree>/<spec> --status completed --note "what shipped"
synthesist --force spec update <tree>/<spec> --status done
```

## Storage

All state lives in `claims/` at the repo root.

- `claims/<asserter>/log.jsonl` -- git-tracked, append-only per-asserter
  log. Each line is one compact JSON-LD claim document. There is one
  log per asserter (e.g. `claims/user-local-agd/log.jsonl`), so
  concurrent writers never contend on the same file.
- `claims/_schema.json` -- git-tracked schema version record.
- `claims/_view.gamma` -- gitignored, disposable redb gamma index file.
  The query engine rebuilds it from the per-asserter logs whenever the
  cache is absent or stale; it carries no source-of-truth state.

The per-asserter logs are the source of truth. The gamma index is a
rebuildable local cache. Never read or write these files directly;
always use synthesist subcommands.

Conflict resolution is via **supersession**: concurrent writers that
disagree produce competing supersession chains, and resolution means
appending a new claim that supersedes the contested chain. See the
`nomograph-claim` documentation for the substrate contract.

## Schema (v3)

Synthesist's claim types are described declaratively in a SHACL Turtle
document shipped alongside the binary:

```
ontology/synthesist.shacl.ttl
```

The SHACL shapes are a **documentation artifact only**. They are not
evaluated at runtime. Synthesist's imperative validators in
`src/schema/*.rs` remain authoritative. External tools and LLM consumers
may use the shapes to understand the predicate vocabulary, cardinality
constraints, and allowed enum values for each claim type.

### Claim types and their SHACL shapes

| Claim type | Shape IRI | Key predicates |
|------------|-----------|---------------|
| Tree | `synthesist:TreeShape` | `synthesist:name` (required), `synthesist:description` |
| Spec | `synthesist:SpecShape` | `synthesist:tree`, `synthesist:id`, `synthesist:goal`, `synthesist:status` |
| Task | `synthesist:TaskShape` | `synthesist:tree`, `synthesist:spec`, `synthesist:id`, `synthesist:summary`, `synthesist:status` |
| Discovery | `synthesist:DiscoveryShape` | `synthesist:tree`, `synthesist:spec`, `synthesist:id`, `synthesist:finding`, `synthesist:date` |
| Session | `synthesist:SessionShape` | `synthesist:id`, `synthesist:summary` |
| Phase | `synthesist:PhaseShape` | `synthesist:session_id`, `synthesist:name` |
| Campaign | `synthesist:CampaignShape` | `synthesist:tree`, `synthesist:spec`, `synthesist:kind` |
| Outcome | `synthesist:OutcomeShape` | `synthesist:tree`, `synthesist:spec`, `synthesist:status` |

Every claim includes the universal PROV-O envelope:
- `prov:generatedAtTime` -- ISO 8601 timestamp with millisecond precision
- `prov:wasAttributedTo` -- asserter IRI identifying who wrote the claim

Prefix declarations used throughout the shapes:
- `synthesist:` = `<https://nomograph.org/synthesist/>`
- `prov:` = `<http://www.w3.org/ns/prov#>`
- `xsd:` = `<http://www.w3.org/2001/XMLSchema#>`
- `nomograph:` = `<https://nomograph.org/v3/>`

Read `ontology/synthesist.shacl.ttl` at the synthesist repo root for the full
shape definitions, including `sh:in` value sets for enumerated fields such
as `synthesist:status` on Task and Spec, and `synthesist:name` on Phase.
