# othala: task recipes. `just setup` once, then `just test`.
# Local tools come from mise.toml (`mise install`); CI's image bakes just and node.

set shell := ["bash", "-euo", "pipefail", "-c"]

# list recipes
default:
    @just --list

# the node major mise.toml pins must be the one running; CI's image is graded here
[private]
node-guard:
    #!/usr/bin/env bash
    want=$(sed -n 's/^node = "\([0-9]*\).*/\1/p' mise.toml)
    have=$(node -p 'process.versions.node.split(".")[0]')
    [ "$want" = "$have" ] || { echo "node $have is running, mise.toml pins $want"; exit 1; }

# first-time install: the three npm trees, lockfile-exact, no install scripts
setup: node-guard
    npm ci --include=dev --ignore-scripts --prefix portal
    npm ci --include=dev --ignore-scripts --prefix e2e
    npm ci --include=dev --ignore-scripts --prefix site

# unit tests (vitest: src and scripts)
test:
    cd portal && npm test

# the CI check-portal sequence: astro check, tsc over e2e and site, vitest, manifest lint, YAML parse
check: node-guard
    cd portal && npm run check
    portal/node_modules/.bin/tsc --noEmit -p e2e
    portal/node_modules/.bin/tsc --noEmit -p site
    cd portal && npm test
    cd portal && npm run lint:manifests
    node scripts/check-yaml.mjs

# everything an MR pipeline runs, here first: CI is the replay of a passing preflight (CI.md). Steps tee into ~/log/preflight-<shortsha>.log, which starts with the HEAD sha and ends with `PREFLIGHT PASS <sha>` only if every step passed. Arguments `full=1` forces e2e and the rust gates whatever the diff. `mutants=0` skips the mutation tier, `e2e=0` defers e2e to the schedule or tag pipeline (the PASS line then says e2e is UNPROVEN), `branch=item/<id>` names the branch for the ownership check. Caps default to CARGO_BUILD_JOBS=4 MUTANTS_JOBS=2 RUST_TEST_THREADS=2 and any of them can be set in the environment. Heavy steps stop when ~ has under 80G free, and mutants-changed runs under the zone semaphore (flock ~/.cache/othala-mutants.lock). Every recipe CI calls on a merge request or push must be reachable from here (scripts/check-ci-parity.sh, run by `just purity`), so a step added to a job is added below.
preflight *args:
    #!/usr/bin/env bash
    set -euo pipefail
    export CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS:-4} MUTANTS_JOBS=${MUTANTS_JOBS:-2} RUST_TEST_THREADS=${RUST_TEST_THREADS:-2} VITEST_MAX_WORKERS=${VITEST_MAX_WORKERS:-2}
    full=0 mutants=1 e2e=1 branch=""
    for a in {{ args }}; do
        case $a in
            full=[01]) full=${a#full=} ;;
            mutants=[01]) mutants=${a#mutants=} ;;
            e2e=[01]) e2e=${a#e2e=} ;;
            branch=item/[a-z0-9._-]*) branch=${a#branch=} ;;
            *) echo "preflight: unknown argument '$a' (full=0|1, mutants=0|1, e2e=0|1, branch=item/<id>)"; exit 1 ;;
        esac
    done
    [ -z "$(git status --porcelain)" ] || { echo "preflight: the tree is not clean; a PASS names a commit, so commit first"; exit 1; }
    sha=$(git rev-parse HEAD)
    mkdir -p ~/log
    log=~/log/preflight-${sha:0:8}.log
    echo "$sha" > "$log"
    echo "preflight $sha caps: vitest=$VITEST_MAX_WORKERS jobs=$CARGO_BUILD_JOBS mutants=$MUTANTS_JOBS test-threads=$RUST_TEST_THREADS full=$full mutants=$mutants e2e=$e2e" | tee -a "$log"
    git fetch -q origin main || { echo "preflight: git fetch origin main failed; the base must be current" | tee -a "$log"; exit 1; }
    mb=$(git merge-base origin/main HEAD) || { echo "preflight: no merge base with origin/main (git fetch origin)" | tee -a "$log"; exit 1; }
    changed=$(git diff --no-renames --name-only "$mb" HEAD)
    touches() { [ "$full" = 1 ] || grep -qE "$1" <<< "$changed"; }
    step() {
        local name=$1; shift
        echo "=== step $name: $*" | tee -a "$log"
        if ! bash -euo pipefail -c "$*" 2>&1 | tee -a "$log"; then echo "=== FAIL $name" | tee -a "$log"; exit 1; fi
        echo "=== ok $name" | tee -a "$log"
    }
    # a heavy step needs room: builds and mutants copies share this volume with every topic in the zone
    disk() {
        local free; free=$(df -BG --output=avail ~ | tail -1 | tr -dc 0-9)
        [ "$free" -ge 80 ] || { echo "preflight: only ${free}G free on ~ (need 80G); prune worktrees and target/ dirs, then rerun" | tee -a "$log"; exit 1; }
    }
    skip() { echo "=== skip $1: no matching change since ${mb:0:8} (full=1 forces)" | tee -a "$log"; }
    disk
    step setup 'just setup'
    step purity 'just purity'
    step check-portal 'just check'
    step verify-othala 'just build'
    if touches '^(rust/|primitives/|mise\.toml$|\.gitlab-ci\.yml$|\.gitlab/rust\.yml$)'; then
        disk
        step gate 'cd rust && mise x -- just gate'
    else skip gate; fi
    # the ownership gate judges item/<id> branches; a detached HEAD or another name is logged, and `branch=item/<id>` names the branch
    [ -n "$branch" ] || branch=$(git rev-parse --abbrev-ref HEAD)
    if [[ $branch == item/* ]]; then step check-ownership "cd rust && mise x -- just own-base $(printf %q "$branch")"
    else echo "=== skip check-ownership: branch '$branch' is not item/<id> (pass branch=item/<id> to judge it as one)" | tee -a "$log"; fi
    # heavy tier, schedule-only in CI: the mutation floors of the crates this branch changes, through the zone semaphore; any failure fails preflight
    if [ "$mutants" != 1 ]; then echo "=== skip mutants-changed: mutants=0" | tee -a "$log"
    elif touches '^(rust/|mise\.toml$)'; then
        disk
        step mutants-changed 'cd rust && flock ~/.cache/othala-mutants.lock env MUTANTS_JOBS=2 mise x -- just mutants-changed'
    else skip mutants-changed; fi
    # CI runs e2e only on tags and schedules, and this zone may have no podman: an MR's e2e is then UNPROVEN, never silently passed
    unproven=""
    if touches '^(portal/|e2e/|deploy/|kratos/|hydra/)'; then
        if [ "$e2e" = 0 ]; then
            echo "=== skip e2e: e2e=0 (e2e UNPROVEN: deferred to schedule/tag)" | tee -a "$log"; unproven=" (e2e UNPROVEN: deferred to schedule/tag)"
        elif ! command -v podman > /dev/null; then
            echo "e2e: needs podman, absent in this zone; e2e for this MR is UNPROVEN until the next scheduled or tag pipeline (pass e2e=0 to proceed)" | tee -a "$log"; exit 1
        else disk; step e2e 'just e2e'; fi
    else skip e2e; fi
    [ "$(git rev-parse HEAD)" = "$sha" ] || { echo "preflight: HEAD moved during the run" | tee -a "$log"; exit 1; }
    [ -z "$(git status --porcelain)" ] || { echo "preflight: the tree changed during the run; no PASS" | tee -a "$log"; exit 1; }
    echo "PREFLIGHT PASS $sha$unproven" | tee -a "$log"

# production bundle
build:
    cd portal && npm run build

# UI iteration without the full stack
dev:
    cd portal && npm run dev

# the purity gate, then bash -n over every tracked shell script
purity:
    bash scripts/check-purity.sh
    bash scripts/check-ci-parity.sh
    bash scripts/check-shell.sh

# the full stack from this working tree: build both images locally, then run the e2e harness
e2e:
    #!/usr/bin/env bash
    set -euo pipefail
    registry=localhost/othala
    version=local
    podman build -t "$registry:$version" -f portal/Containerfile .
    podman build -t "$registry/e2e-tester:$version" -f e2e/Containerfile e2e
    cd e2e
    AUTH_REGISTRY="$registry" AUTH_VERSION="$version" bash validate.sh

# one-shot custom-format pg_dump of the kratos and hydra databases into <dir>, from a running deploy/example stack.
# compose is a COMPOSE_FILE-style list (colon-separated) so an override file can ride along.
backup dir compose="deploy/example/compose.yml":
    #!/usr/bin/env bash
    set -euo pipefail
    umask 077
    export COMPOSE_FILE="{{ compose }}"
    mkdir -p "{{ dir }}"
    for db in kratos hydra; do
      docker compose exec -T postgres pg_dump --username postgres --format custom --dbname "$db" > "{{ dir }}/$db.dump.partial"
    done
    for db in kratos hydra; do mv "{{ dir }}/$db.dump.partial" "{{ dir }}/$db.dump"; done

# restore <dir>'s kratos.dump and hydra.dump into the running postgres. --clean --if-exists replaces what is there, so it
# works on the empty databases postgres-init.sh made (roles, owners and uuid-ossp already exist; pg_dump carries no roles)
# and on a populated one; --single-transaction leaves a database untouched when its restore fails. Owners are kept (no
# --no-owner): the kratos and hydra roles own their tables and must still after the restore.
restore dir compose="deploy/example/compose.yml":
    #!/usr/bin/env bash
    set -euo pipefail
    export COMPOSE_FILE="{{ compose }}"
    for db in kratos hydra; do
      docker compose exec -T postgres pg_restore --username postgres --dbname "$db" --clean --if-exists --single-transaction --exit-on-error < "{{ dir }}/$db.dump"
    done

# exact row count of every table in the kratos and hydra databases, one "<db> <table> <rows>" line each
pg-counts compose="deploy/example/compose.yml":
    #!/usr/bin/env bash
    set -euo pipefail
    export COMPOSE_FILE="{{ compose }}"
    for db in kratos hydra; do
      docker compose exec -T postgres psql --username postgres --dbname "$db" -Atq -F ' ' -c "select table_name, (xpath('/row/c/text()', query_to_xml(format('select count(*) as c from %I.%I', table_schema, table_name), false, true, '')))[1]::text from information_schema.tables where table_schema = 'public' and table_type = 'BASE TABLE' order by 1" | sed "s/^/$db /"
    done

# move a deploy/example stack to the postgres major its compose.yml now pins (edit the image line first): dump with the
# writers stopped, set the old major's data dir aside as <major>/docker.pre-upgrade (never deleted: rollback), start the new
# major so postgres-init.sh recreates roles and databases, restore, start the stack, and fail unless every row count
# matches. <dir> keeps the dumps and the counts.before / counts.after files.
pg-major-upgrade dir compose="deploy/example/compose.yml":
    #!/usr/bin/env bash
    set -euo pipefail
    export COMPOSE_FILE="{{ compose }}"
    j() { "{{ just_executable() }}" --justfile "{{ justfile() }}" --working-directory "$PWD" "$@"; }
    docker compose stop othala kratos hydra render
    j backup "{{ dir }}" "{{ compose }}"
    j pg-counts "{{ compose }}" > "{{ dir }}/counts.before"
    docker compose rm -sf postgres
    # The new image mounts the same volume; busybox sh renames every other major's docker dir.
    docker compose run --rm --no-deps -T --entrypoint sh postgres -c '
      set -eu
      new=$(postgres --version | sed "s/[^0-9]*\([0-9][0-9]*\).*/\1/")
      for d in /var/lib/postgresql/*/docker; do
        [ -d "$d" ] || continue
        m=${d#/var/lib/postgresql/}; m=${m%/docker}
        [ "$m" != "$new" ] || continue
        [ ! -e "$d.pre-upgrade" ] || { echo "$d.pre-upgrade exists" >&2; exit 1; }
        mv "$d" "$d.pre-upgrade" && echo "kept $d.pre-upgrade"
      done'
    docker compose up -d postgres
    # Init runs a socket-only server first; TCP answers only once the real one is up.
    for _ in $(seq 60); do
      docker compose exec -T postgres pg_isready -h 127.0.0.1 -U postgres -q && break
      sleep 2
    done
    docker compose exec -T postgres pg_isready -h 127.0.0.1 -U postgres -q
    j restore "{{ dir }}" "{{ compose }}"
    j pg-counts "{{ compose }}" > "{{ dir }}/counts.after"
    diff "{{ dir }}/counts.before" "{{ dir }}/counts.after" || { echo "row counts differ after restore" >&2; exit 1; }
    docker compose up -d --force-recreate render kratos hydra othala caddy
    cat "{{ dir }}/counts.after"

# favicon rasters from portal/public/favicon.svg (the repo-root favicon.svg): ico 16/32/48, touch icon 180 on white, manifest 192/512
icons:
    #!/usr/bin/env bash
    set -euo pipefail
    cd portal/public
    cp ../../favicon.svg favicon.svg
    t=$(mktemp -d); trap 'rm -rf "$t"' EXIT
    for s in 16 32 48; do /opt/homebrew/bin/rsvg-convert -w $s -h $s favicon.svg -o "$t/$s.png"; done
    /opt/homebrew/bin/magick "$t/16.png" "$t/32.png" "$t/48.png" favicon.ico
    /opt/homebrew/bin/rsvg-convert -w 180 -h 180 -b white favicon.svg -o apple-touch-icon.png
    /opt/homebrew/bin/rsvg-convert -w 192 -h 192 favicon.svg -o icon-192.png
    /opt/homebrew/bin/rsvg-convert -w 512 -h 512 favicon.svg -o icon-512.png
