// Invariant: postgres-init.sh reads <VAR>_FILE (one or the other, never empty), and `just backup` fails loudly: a dead
// pg_dump pipeline or a dump with no entries leaves no finished <db>.dump behind. Both scripts run against stubbed psql/docker.

import { test, beforeEach, afterEach } from 'vitest';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync, rmSync, existsSync, chmodSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { tmpdir } from 'node:os';

const DEPLOY = resolve(import.meta.dirname, '../../deploy/example');
let t;
beforeEach(() => { t = mkdtempSync(join(tmpdir(), 'deploy-shell-')); mkdirSync(join(t, 'bin')); });
afterEach(() => rmSync(t, { recursive: true, force: true }));

const stub = (name, body) => { const p = join(t, 'bin', name); writeFileSync(p, `#!/usr/bin/env bash\n${body}\n`); chmodSync(p, 0o755); };
const run = (script, args, env) =>
  spawnSync('bash', [join(DEPLOY, script), ...args], { encoding: 'utf8', env: { PATH: `${join(t, 'bin')}:${process.env.PATH}`, HOME: t, ...env } });

const initEnv = (extra) => ({ POSTGRES_USER: 'postgres', ...extra });
const stubPsql = () => stub('psql', `cat >> "${t}/sql.log"`);

test('postgres-init reads a password from <VAR>_FILE into the SQL', () => {
  stubPsql();
  writeFileSync(join(t, 'k'), 'kratos-from-file\n');
  writeFileSync(join(t, 'h'), 'hydra-from-file');
  const r = run('postgres-init.sh', [], initEnv({ KRATOS_PG_PASS_FILE: join(t, 'k'), HYDRA_PG_PASS_FILE: join(t, 'h') }));
  assert.equal(r.status, 0, r.stderr);
  const sql = readFileSync(join(t, 'sql.log'), 'utf8');
  assert.match(sql, /CREATE USER kratos WITH PASSWORD 'kratos-from-file'/);
  assert.match(sql, /CREATE USER hydra WITH PASSWORD 'hydra-from-file'/);
});

test('postgres-init refuses both forms, an empty file and a missing file', () => {
  stubPsql();
  writeFileSync(join(t, 'k'), 'x');
  writeFileSync(join(t, 'empty'), '');
  const base = { HYDRA_PG_PASS: 'plain' };
  const both = run('postgres-init.sh', [], initEnv({ ...base, KRATOS_PG_PASS: 'p', KRATOS_PG_PASS_FILE: join(t, 'k') }));
  assert.notEqual(both.status, 0);
  assert.match(both.stderr, /not both/);
  const empty = run('postgres-init.sh', [], initEnv({ ...base, KRATOS_PG_PASS_FILE: join(t, 'empty') }));
  assert.notEqual(empty.status, 0);
  assert.match(empty.stderr, /unreadable or empty/);
  const missing = run('postgres-init.sh', [], initEnv({ ...base, KRATOS_PG_PASS_FILE: join(t, 'nope') }));
  assert.notEqual(missing.status, 0);
  assert.equal(existsSync(join(t, 'sql.log')), false, 'no SQL ran after a refusal');
});

// A docker stand-in: `exec ... sh` is the pg_dump pipeline (its stdin script is kept), `exec ... pg_restore --list` is the validation.
const stubDocker = ({ dumpExit = 0, listing = '; header\n1; 1 TABLE t\n' }) => stub('docker', `
args="$*"
case "$args" in
  *"pg_restore --list"*) cat >/dev/null; printf '%b' ${JSON.stringify(listing)}; exit 0 ;;
  *"exec -T postgres sh"*) cat >> "${t}/remote.sh"; [ ${dumpExit} -eq 0 ] || exit ${dumpExit}; printf 'PGDMP' | base64; exit 0 ;;
esac
exit 0`);

test('backup writes both dumps and its remote pipeline runs under pipefail', () => {
  stubDocker({});
  const out = join(t, 'out');
  const r = run('pg-major-upgrade.sh', ['backup', out], {});
  assert.equal(r.status, 0, r.stderr);
  for (const db of ['kratos', 'hydra']) assert.equal(readFileSync(join(out, `${db}.dump`), 'utf8'), 'PGDMP');
  assert.match(readFileSync(join(t, 'remote.sh'), 'utf8'), /set -o pipefail; pg_dump .*\| base64/);
});

test('backup fails and leaves no finished dump when the dump command dies', () => {
  stubDocker({ dumpExit: 3 });
  const out = join(t, 'out');
  const r = run('pg-major-upgrade.sh', ['backup', out], {});
  assert.notEqual(r.status, 0);
  assert.equal(existsSync(join(out, 'kratos.dump')), false);
});

test('backup fails when a dump lists no entries', () => {
  stubDocker({ listing: '; only comments\n' });
  const r = run('pg-major-upgrade.sh', ['backup', join(t, 'out')], {});
  assert.notEqual(r.status, 0);
  assert.match(r.stderr, /lists no entries/);
});
