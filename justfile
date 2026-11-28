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

# everything an MR pipeline runs, here first: CI is the replay of a passing preflight (CI.md). Steps tee into ~/log/preflight-<shortsha>.log, which starts with the HEAD sha and ends with `PREFLIGHT PASS <sha>` only if every step passed. Arguments `full=1` forces e2e and the rust gates whatever the diff. `mutants=0` skips the mutation tier. Caps default to CARGO_BUILD_JOBS=4 MUTANTS_JOBS=2 RUST_TEST_THREADS=2 and any of them can be set in the environment. Heavy steps stop when ~ has under 80G free, and mutants run one crate at a time under the zone semaphore (flock ~/.cache/othala-mutants.lock), only for crates whose src changed. Every recipe CI calls on a merge request or push must be reachable from here (scripts/check-ci-parity.sh, run by `just purity`), so a step added to a job is added below.
preflight *args:
    #!/usr/bin/env bash
    set -euo pipefail
    export CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS:-4} MUTANTS_JOBS=${MUTANTS_JOBS:-2} RUST_TEST_THREADS=${RUST_TEST_THREADS:-2}
    full=0 mutants=1
    for a in {{ args }}; do
        case $a in full=[01]) full=${a#full=} ;; mutants=[01]) mutants=${a#mutants=} ;; *) echo "preflight: unknown argument '$a' (full=0|1, mutants=0|1)"; exit 1 ;; esac
    done
    [ -z "$(git status --porcelain)" ] || { echo "preflight: the tree is not clean; a PASS names a commit, so commit first"; exit 1; }
    sha=$(git rev-parse HEAD)
    mkdir -p ~/log
    log=~/log/preflight-${sha:0:8}.log
    echo "$sha" > "$log"
    echo "preflight $sha caps: jobs=$CARGO_BUILD_JOBS mutants=$MUTANTS_JOBS test-threads=$RUST_TEST_THREADS full=$full mutants=$mutants" | tee -a "$log"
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
    step purity 'just purity'
    step setup 'just setup'
    step check-portal 'just check'
    step verify-othala 'just build'
    if touches '^(rust/|primitives/|mise\.toml$|\.gitlab-ci\.yml$|\.gitlab/rust\.yml$)'; then
        disk
        step gate 'cd rust && mise x -- just gate'
    else skip gate; fi
    branch=$(git rev-parse --abbrev-ref HEAD)
    if [[ $branch == item/* ]]; then step check-ownership "cd rust && mise x -- just own-base $branch"; fi
    # heavy tier, schedule-only in CI: the mutation floors of each crate whose src changed, one at a time under the zone semaphore
    if [ "$mutants" != 1 ]; then echo "=== skip mutants: mutants=0" | tee -a "$log"
    else
        crates=$(cd rust && ./crates.sh | jq -r 'select(.mutants) | .name' | while read -r c; do grep -q "^rust/$c/src/" <<< "$changed" && echo "$c"; done || true)
        if [ -z "$crates" ]; then skip mutants
        else
            for c in $crates; do disk; step "mutants-$c" "cd rust && flock ~/.cache/othala-mutants.lock mise x -- just mutants $c"; done
        fi
    fi
    if touches '^(portal/|e2e/|deploy/|kratos/|hydra/)'; then
        disk
        step e2e 'just e2e'
    else skip e2e; fi
    [ "$(git rev-parse HEAD)" = "$sha" ] || { echo "preflight: HEAD moved during the run" | tee -a "$log"; exit 1; }
    echo "PREFLIGHT PASS $sha" | tee -a "$log"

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

# one-shot custom-format pg_dump of the kratos and hydra databases into <dir>, from a running deploy/example stack
backup dir compose="deploy/example/compose.yml":
    #!/usr/bin/env bash
    set -euo pipefail
    umask 077
    mkdir -p "{{ dir }}"
    for db in kratos hydra; do
      docker compose -f "{{ compose }}" exec -T postgres pg_dump --username postgres --format custom --dbname "$db" > "{{ dir }}/$db.dump.partial"
    done
    for db in kratos hydra; do mv "{{ dir }}/$db.dump.partial" "{{ dir }}/$db.dump"; done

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
