#!/usr/bin/env bash
# Database tooling for the example stack, no other dependency than docker compose:
#   pg-major-upgrade.sh backup  <dir> [compose]   custom-format pg_dump of kratos and hydra into <dir>
#   pg-major-upgrade.sh restore <dir> [compose]   pg_restore both dumps into the running postgres
#   pg-major-upgrade.sh counts        [compose]   "<db> <table> <rows>" for every public table
#   pg-major-upgrade.sh upgrade <dir> [compose]   move to the postgres major compose.yml now pins
# compose is a COMPOSE_FILE-style list (colon-separated), default deploy/example/compose.yml.
#
# upgrade: refuses to run over existing dumps or when the server already runs the target major; stops the writers; dumps
# and validates both dumps (backup validates its own); sets the old major's data dir aside as <major>/docker.pre-upgrade (never deleted: rollback);
# starts the new major so postgres-init.sh recreates the roles and databases; restores; fails unless every row count
# matches; starts the stack. <dir> keeps the dumps and counts.before / counts.after.
#
# restore uses --clean --if-exists so it works on the empty databases postgres-init.sh made (roles, owners and uuid-ossp
# exist; pg_dump carries no roles) and on populated ones, --single-transaction so a failed database is left untouched, and
# keeps owners (no --no-owner) so the kratos and hydra roles still own their tables.

set -euo pipefail
cmd="${1:?usage: $0 backup|restore|upgrade <dir> [compose] | counts [compose]}"; shift
if [[ "$cmd" == counts ]]; then dir=""; else dir="${1:?<dir> required}"; shift; fi
export COMPOSE_FILE="${1:-deploy/example/compose.yml}"

# podman-compose prepends an ANSI reset to the first line of exec output; strip it, and the CRs a tty adds.
clean() { sed 's/\x1b\[[0-9;]*m//g' | tr -d '\r'; }
pg() { docker compose exec -T postgres "$@"; }
# Only subcommands and flags that both docker compose v2 and podman-compose (what `docker compose` is on a podman host) have:
# exec -T, run --rm --no-deps -T --entrypoint, up -d --force-recreate --no-deps, stop. No rm, cp, config --images.
# Scripts and SQL go in on stdin (exec and run keep stdin open), so no argument carries spaces or quotes.

backup() {
    umask 077
    mkdir -p "$dir"
    # Binary output cannot be cleaned in place, so it travels as base64. The inner sh has its own pipeline, so it needs its
    # own pipefail or pg_dump's failure is lost behind base64's exit status (busybox ash has pipefail).
    for db in kratos hydra; do
        pg sh <<<"set -o pipefail; pg_dump --username postgres --format custom --dbname $db | base64" | clean | base64 -d > "$dir/$db.dump.partial"
    done
    for db in kratos hydra; do mv "$dir/$db.dump.partial" "$dir/$db.dump"; done
    validate
}

restore() {
    for db in kratos hydra; do
        pg pg_restore --username postgres --dbname "$db" --clean --if-exists --single-transaction --exit-on-error < "$dir/$db.dump"
    done
}

counts() {
    for db in kratos hydra; do
        pg psql --username postgres --dbname "$db" -Atq -F '|' <<<"select table_name, (xpath('/row/c/text()', query_to_xml(format('select count(*) as c from %I.%I', table_schema, table_name), false, true, '')))[1]::text from information_schema.tables where table_schema = 'public' and table_type = 'BASE TABLE' order by 1" | clean | tr '|' ' ' | sed "s/^/$db /"
    done
}

# A dump pg_restore cannot list, or one with no entries, must not outlive the data it stands for.
validate() {
    for db in kratos hydra; do
        n=$(pg pg_restore --list < "$dir/$db.dump" | clean | grep -vc '^;' || true)
        [[ "$n" -gt 0 ]] || { echo "$dir/$db.dump lists no entries" >&2; exit 1; }
    done
}

upgrade() {
    for db in kratos hydra; do
        [[ ! -e "$dir/$db.dump" ]] || { echo "$dir/$db.dump exists; use an empty <dir> (a rerun must not overwrite good dumps)" >&2; exit 1; }
    done
    # The target major is whatever the pinned image's binary reports.
    target=$(docker compose run --rm --no-deps -T --entrypoint postgres postgres --version </dev/null | clean | sed -n 's/.*PostgreSQL) \([0-9][0-9]*\).*/\1/p' | head -1)
    running=$(pg psql --username postgres -Atq <<<'show server_version_num' | clean) || {
        echo "the old postgres is not running: pin the previous image in $COMPOSE_FILE, run docker compose up -d postgres, then rerun" >&2; exit 1; }
    running=$((running / 10000))
    [[ -n "$target" ]] || { echo "could not read the postgres major of the image in $COMPOSE_FILE" >&2; exit 1; }
    [[ "$running" != "$target" ]] || { echo "the running server is already postgres $target; nothing to upgrade (a rerun after the data move: restore from the dumps instead)" >&2; exit 1; }

    docker compose stop othala kratos hydra render
    backup
    counts > "$dir/counts.before"
    # down, never -v: containers and networks go (stopped dependents block recreating postgres), named volumes stay.
    docker compose down
    # The new image mounts the same volume; busybox sh renames every other major's docker dir.
    docker compose run --rm --no-deps -T --entrypoint sh postgres <<'SH'
set -eu
new=$(postgres --version | sed "s/[^0-9]*\([0-9][0-9]*\).*/\1/")
for d in /var/lib/postgresql/*/docker; do
  [ -d "$d" ] || continue
  m=${d#/var/lib/postgresql/}; m=${m%/docker}
  [ "$m" != "$new" ] || continue
  [ ! -e "$d.pre-upgrade" ] || { echo "$d.pre-upgrade exists" >&2; exit 1; }
  mv "$d" "$d.pre-upgrade"
  echo "kept $d.pre-upgrade"
done
SH
    docker compose up -d --no-deps postgres
    # Init runs a socket-only server first; TCP answers only once the real one is up.
    ready=""
    for _ in $(seq 60); do
        if pg pg_isready -h 127.0.0.1 -U postgres -q; then ready=1; break; fi
        sleep 2
    done
    [[ -n "$ready" ]] || { echo "postgres $target not ready after 120s" >&2; docker compose logs --tail 40 postgres >&2 || true; exit 1; }
    restore
    counts > "$dir/counts.after"
    diff "$dir/counts.before" "$dir/counts.after" || { echo "row counts differ after restore" >&2; exit 1; }
    # Down again, then a plain up: under podman `up --force-recreate <services>` starts a service twice when another listed
    # service depends on it (othala, via caddy) and fails on its static IP.
    docker compose down
    # Podman restarts a one-shot dependency (a migrate job) a second time while compose starts it: one start fails
    # "internal libpod error" and `up` exits 125 with the rest running. The second `up -d` finds everything started.
    docker compose up -d || docker compose up -d
    healthy=0
    for _ in $(seq 60); do
        # podman-compose's JSON ps differs from docker's; count "(healthy)" in the plain output. Long-runners: postgres, kratos, hydra, othala.
        healthy=$(docker compose ps 2>/dev/null | grep -c '(healthy)' || true)
        [[ "$healthy" -lt 4 ]] || break
        sleep 5
    done
    [[ "$healthy" -ge 4 ]] || { echo "stack not healthy after 300s ($healthy/4)" >&2; docker compose ps >&2 || true; docker compose logs --tail 40 >&2 || true; exit 1; }
    cat "$dir/counts.after"
}

"$cmd"
