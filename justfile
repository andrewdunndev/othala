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

# record the Node major each Node image of a catalog tag ships (`ci` has no Node since 5.5.0; needs network and podman; ci-pins.test.mjs grades the pins against portal/scripts/ci-image-node.json)
pipeline-node tag:
    #!/usr/bin/env bash
    set -euo pipefail
    for i in ci-node ci-runtime-node; do
      printf '%s: ' "$i"
      podman run --rm --entrypoint node "registry.gitlab.com/dunn.dev/pipeline/$i:{{tag}}" -p 'process.versions.node.split(".")[0]'
    done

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
    cd site && node_modules/.bin/astro sync
    portal/node_modules/.bin/tsc --noEmit -p site
    cd portal && npm test
    cd portal && npm run lint:manifests
    node scripts/check-yaml.mjs

# everything an MR pipeline runs, here first: CI is the replay of a passing preflight (CI.md). Steps tee into ~/log/preflight-<shortsha>.log, which starts with the HEAD sha and ends with `PREFLIGHT PASS <sha>` only if every step passed. Arguments `full=1` forces e2e whatever the diff. `e2e=0` defers e2e to the schedule or tag pipeline (the PASS line then says e2e is UNPROVEN). The cap defaults to VITEST_MAX_WORKERS=2 and can be set in the environment. Every recipe CI calls on a merge request or push must be reachable from here (scripts/check-ci-parity.sh, run by `just purity`), so a step added to a job is added below.
preflight *args:
    #!/usr/bin/env bash
    set -euo pipefail
    export VITEST_MAX_WORKERS=${VITEST_MAX_WORKERS:-2}
    full=0 e2e=1
    for a in {{ args }}; do
        case $a in
            full=[01]) full=${a#full=} ;;
            e2e=[01]) e2e=${a#e2e=} ;;
            *) echo "preflight: unknown argument '$a' (full=0|1, e2e=0|1)"; exit 1 ;;
        esac
    done
    [ -z "$(git status --porcelain)" ] || { echo "preflight: the tree is not clean; a PASS names a commit, so commit first"; exit 1; }
    sha=$(git rev-parse HEAD)
    mkdir -p ~/log
    log=~/log/preflight-${sha:0:8}.log
    echo "$sha" > "$log"
    echo "preflight $sha caps: vitest=$VITEST_MAX_WORKERS full=$full e2e=$e2e" | tee -a "$log"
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
    skip() { echo "=== skip $1: no matching change since ${mb:0:8} (full=1 forces)" | tee -a "$log"; }
    step setup 'just setup'
    step purity 'just purity'
    step check-portal 'just check'
    step verify-othala 'just build'
    step check-boot 'just boot'
    # CI runs e2e only on tags and schedules, and this zone may have no podman: an MR's e2e is then UNPROVEN, never silently passed
    unproven=""
    if touches '^(portal/|e2e/|deploy/|kratos/|hydra/)'; then
        if [ "$e2e" = 0 ]; then
            echo "=== skip e2e: e2e=0 (e2e UNPROVEN: deferred to schedule/tag)" | tee -a "$log"; unproven=" (e2e UNPROVEN: deferred to schedule/tag)"
        elif ! command -v podman > /dev/null; then
            echo "e2e: needs podman, absent in this zone; e2e for this MR is UNPROVEN until the next scheduled or tag pipeline (pass e2e=0 to proceed)" | tee -a "$log"; exit 1
        else step e2e 'just e2e'; fi
    else skip e2e; fi
    [ "$(git rev-parse HEAD)" = "$sha" ] || { echo "preflight: HEAD moved during the run" | tee -a "$log"; exit 1; }
    [ -z "$(git status --porcelain)" ] || { echo "preflight: the tree changed during the run; no PASS" | tee -a "$log"; exit 1; }
    echo "PREFLIGHT PASS $sha$unproven" | tee -a "$log"

# production bundle
build:
    cd portal && npm run build

# build as portal/Containerfile does, keep only what its runtime stage copies, boot that and request it (stubbed Ory, e2e fixtures)
boot: node-guard
    #!/usr/bin/env bash
    set -euo pipefail
    # outside the repo, so no node_modules above the tree can stand in for a package it lacks
    t=$(mktemp -d); trap 'rm -rf "$t"' EXIT
    mkdir "$t/build" "$t/app"
    tar -C portal --exclude=node_modules --exclude=dist --exclude=.astro --exclude='.env*' -cf - . | tar -C "$t/build" -xf -
    (cd "$t/build" && npm ci --include=dev --ignore-scripts && npm run build && npm prune --omit=dev)
    mv "$t/build/dist" "$t/build/node_modules" "$t/build/package.json" "$t/app/"
    # no image endpoint, so no sharp in the server bundle
    if grep -rq sharp "$t/app/dist/server"; then echo 'boot: FAIL sharp is in dist/server' >&2; exit 1; fi
    node scripts/boot-built.mjs "$t/app"

# UI iteration without the full stack
dev:
    cd portal && npm run dev

# the purity gate, then bash -n over every tracked shell script
purity:
    bash scripts/check-purity.sh
    bash scripts/check-ci-parity.sh
    bash scripts/check-shell.sh

# the portal image's floor, a heavy local recipe (it builds with podman; CI's fast tier does not run it, and it is not in preflight): the app layers add no npm, npx, corepack or package manager (dnf, yum, rpm, microdnf) beyond what the ci-runtime-node base already ships, node is at mise.toml's major and at least the version pinned in the build stage, and the image is within a size cap. With no image argument it builds portal/Containerfile (podman, rootless; wrap in `systemd-run --user --scope -p MemoryMax=48G`), checks it and removes it by id; with one it checks that image and leaves it. Exits non-zero on any breach. Since ci-runtime-node 6.0.0 the base ships no npm and no package manager; the `dnf` and `rpm` listed as inherited on every run are directories, among them the rpm database that scanners read. Cap: the image measures 263 MB on this tree (the ci-runtime-node 6.1.0 base 233 MB, the app layers 30 MB), so the default 290 MB is that plus about 10%, rounded up to a 5 MB step. Re-measure when the base is bumped.
image-floor image="" max_mb="290":
    #!/usr/bin/env bash
    set -euo pipefail
    want=$(sed -n 's/^node = "\([0-9]*\).*/\1/p' mise.toml)
    min=$(sed -n 's|^FROM .*library/node:\([0-9][0-9.]*\)@sha256:.* AS build$|\1|p' portal/Containerfile)
    base=$(sed -n 's|^FROM \(registry\.gitlab\.com/dunn\.dev/pipeline/ci-runtime-node:[^ ]*\)$|\1|p' portal/Containerfile)
    [ -n "$want" ] && [ -n "$min" ] && [ -n "$base" ] || { echo "image-floor: FAIL cannot read the node major (mise.toml), the node version or the runtime base (portal/Containerfile)"; exit 1; }
    img="{{ image }}"
    if [ -z "$img" ]; then
        iid=$(mktemp); trap 'rm -f "$iid"' EXIT
        podman build -q --layers=false --iidfile "$iid" -f portal/Containerfile . > /dev/null
        img=$(cat "$iid"); built=$img
        trap 'podman rmi -f "$built" > /dev/null 2>&1 || true; rm -f "$iid"' EXIT
    fi
    fail=0
    # no shell guaranteed in every image, so list files from an export
    pm='(^|/)(npm|npx|corepack|dnf|dnf5|dnf-3|yum|rpm|rpmdb|rpmbuild|microdnf)$|(^|/)node_modules/(npm|corepack)(/|$)'
    lsfiles() { c=$(podman create "$1"); podman export "$c" | tar -tf - | sed 's|^\./||; s|/$||' | sort -u; podman rm -f "$c" > /dev/null; }
    ifiles=$(lsfiles "$img"); bfiles=$(lsfiles "$base")
    inherited=$(grep -E "$pm" <<< "$bfiles" | grep -E '(^|/)(npm|npx|corepack|dnf|yum|rpm|microdnf)$' | sed 's|.*/||' | sort -u | paste -sd' ' || true)
    echo "image-floor: inherited from the base: ${inherited:-none}"
    added=$(comm -13 <(echo "$bfiles") <(echo "$ifiles") | grep -E "$pm" || true)
    if [ -n "$added" ]; then echo "image-floor: FAIL the app layers add npm or a package manager:"; echo "$added" | head -20; fail=1; fi
    v=$(podman run --rm --network none -e NODE_OPTIONS= "$img" node --version)
    case $v in v$want.*) echo "image-floor: node $v (mise.toml pins $want)" ;; *) echo "image-floor: FAIL node is $v, mise.toml pins $want"; fail=1 ;; esac
    [ "$(printf '%s\n%s\n' "$min" "${v#v}" | sort -V | head -1)" = "$min" ] || { echo "image-floor: FAIL node $v is older than $min (the Containerfile build stage)"; fail=1; }
    bytes=$(podman image inspect --format '{{ "{{.Size}}" }}' "$img")
    echo "image-floor: size $((bytes / 1000000)) MB (cap {{ max_mb }} MB)"
    [ "$bytes" -le $(( {{ max_mb }} * 1000000 )) ] || { echo "image-floor: FAIL image is over {{ max_mb }} MB"; fail=1; }
    [ "$fail" = 0 ] && echo "image-floor: PASS"
    exit "$fail"

# the release gate on known vulnerabilities (needs network; CI's scan-image job runs it before promote-image): fails on any critical that has a fix, in the image's Fedora packages, its node binary or its npm packages, the ones dist/ inlines included. `image` is a syft source, such as registry:<ref>@sha256:... or oci-archive:<file>. It also fails when a tool is not its pinned build, when the database cannot be fetched, when the database does not know the image's Fedora release, or when the scan did not see the Fedora packages, node or the inlined packages: an empty result from a blind scan is not a pass. syft lists the packages because grype alone cannot select the cataloger that reads the image's othala-bundled.cdx.json. grype, not trivy: trivy has no Fedora data and reports nothing for it. An exception is an `ignore` entry with a reason in .grype.yaml, which grype reads from the repo root.
image-scan image:
    #!/usr/bin/env bash
    set -euo pipefail
    tmp=$(mktemp -d); db=
    trap '[ -z "$db" ] || kill "$db" 2>/dev/null || true; wait; rm -rf "$tmp"' EXIT
    fail() { echo "image-scan: FAIL $*"; exit 1; }
    fetch() { # name version sha256
        curl -fsSL --retry 5 --retry-all-errors -o "$tmp/$1.tgz" "https://github.com/anchore/$1/releases/download/v$2/$1_$2_linux_amd64.tar.gz" || fail "cannot download $1 $2"
        echo "$3  $tmp/$1.tgz" | sha256sum -c --quiet - || fail "the $1 $2 download does not match its pinned sha256"
        tar -xzf "$tmp/$1.tgz" -C "$tmp" "$1"
    }
    fetch syft 1.58.0 8bf6b1b9f1cd0b9eaca595f8f4b45f5d2815850a5b0f78d31fac0023772d24e8
    fetch grype 0.124.0 eac3d7bfde660dcf286c32da3e470e1dd957fe5fe31bf4b32967587b35fb28fe
    export SYFT_CHECK_FOR_APP_UPDATE=false GRYPE_CHECK_FOR_APP_UPDATE=false GRYPE_DB_CACHE_DIR=${GRYPE_DB_CACHE_DIR:-$tmp/db}
    # the database is the slow part (about 2 minutes), so fetch it while syft reads the image
    "$tmp/grype" db update -q & db=$!
    "$tmp/syft" scan "{{ image }}" -q --select-catalogers +sbom-cataloger -o "syft-json=$tmp/sbom.json" || fail "syft could not read {{ image }}"
    seen() { jq --arg p "$1" '[.artifacts[] | select((.purl // "") | startswith($p))] | length' "$tmp/sbom.json"; }
    rpms=$(seen pkg:rpm/fedora/) node=$(seen pkg:generic/node@) inlined=$(seen pkg:npm/astro@)
    [ "$rpms" -gt 0 ] && [ "$node" -gt 0 ] && [ "$inlined" -gt 0 ] || fail "blind scan: saw $rpms Fedora packages, $node node binaries and $inlined copies of astro; none may be 0"
    wait "$db" || fail "grype could not fetch its database"
    db=
    # grype matches nothing, and says nothing, for a Fedora release its database does not know
    os=$(jq -r '.distro | "\(.id):\(.versionID)"' "$tmp/sbom.json")
    "$tmp/grype" db search --distro "$os" --pkg openssl -o json > "$tmp/os.json" || fail "the database has no advisories for $os, so the scan cannot see its packages"
    "$tmp/grype" "sbom:$tmp/sbom.json" -q -o "json=$tmp/scan.json" || fail "grype could not scan {{ image }}"
    jq -r '[.matches[] | select(.vulnerability.fix.state == "fixed")] | group_by(.vulnerability.severity)[] | "image-scan: \(length) fixable \(.[0].vulnerability.severity)"' "$tmp/scan.json"
    critical=$(jq -r '[.matches[] | select(.vulnerability.fix.state == "fixed" and .vulnerability.severity == "Critical") | "\(.vulnerability.id) \(.artifact.name) \(.artifact.version), fixed in \(.vulnerability.fix.versions | join(" or "))"] | unique[]' "$tmp/scan.json")
    [ -z "$critical" ] || fail "fixable criticals:"$'\n'"$critical"
    echo "image-scan: PASS no fixable critical (saw $rpms Fedora packages, node and the inlined npm packages)"

# tag pipelines only: fail when this version is already in the registry
version-unpublished:
    node scripts/version-tag.mjs check

# tag pipelines only: put the image the pipeline built, tested, scanned and signed under its version tag
publish-version:
    node scripts/version-tag.mjs publish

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

# CI exports AUTH_REGISTRY and AUTH_VERSION for images it built. With AUTH_VERSION unset, build both current-tree images locally under the real registry name
# and leave AUTH_REGISTRY at upgrade.sh's default: the previous release is pulled from the published registry, CUR=local resolves to local storage.
# (Chosen form: no registry override; upgrade.sh keeps a single registry variable.)
# the CI e2e-upgrade job (needs full git history with tags): install the newest earlier release, seed state, swap in this tree's example, check it survives.
e2e-upgrade:
    #!/usr/bin/env bash
    set -euo pipefail
    if [ -z "${AUTH_VERSION:-}" ]; then
      registry=registry.gitlab.com/dunn.dev/othala
      version=local
      podman build -t "$registry:$version" -f portal/Containerfile .
      podman build -t "$registry/e2e-tester:$version" -f e2e/Containerfile e2e
      export AUTH_REGISTRY="$registry" AUTH_VERSION="$version"
    fi
    cd e2e
    bash upgrade.sh

# the example stack's database tooling is deploy/example/pg-major-upgrade.sh; these wrap it. compose is a COMPOSE_FILE-style
# colon-separated list, so an override file can ride along.
# one-shot custom-format pg_dump of the kratos and hydra databases into <dir>, from a running stack
backup dir compose="deploy/example/compose.yml":
    bash deploy/example/pg-major-upgrade.sh backup "{{ dir }}" "{{ compose }}"

# restore <dir>'s kratos.dump and hydra.dump into the running postgres (flags: see the script's header)
restore dir compose="deploy/example/compose.yml":
    bash deploy/example/pg-major-upgrade.sh restore "{{ dir }}" "{{ compose }}"

# exact row count of every table in the kratos and hydra databases, one "<db> <table> <rows>" line each
pg-counts compose="deploy/example/compose.yml":
    bash deploy/example/pg-major-upgrade.sh counts "{{ compose }}"

# move the stack to the postgres major its compose.yml now pins (edit the image line first); old data dir kept as docker.pre-upgrade
pg-major-upgrade dir compose="deploy/example/compose.yml":
    bash deploy/example/pg-major-upgrade.sh upgrade "{{ dir }}" "{{ compose }}"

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
