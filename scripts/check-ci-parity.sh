#!/usr/bin/env bash
# CI parity: gate logic never lives only in CI (CI.md). For every job in .gitlab-ci.yml and
# its local includes that runs on a merge request or a push:
#   1. each script, before_script and after_script line is a `just <recipe>` call, or one of the
#      setup lines allowlisted below; anything else is inline gate logic and fails;
#   2. each recipe it calls is reachable from `just preflight`, so a passing local run proves it.
# A job whose rules name only tags, schedules or web/api runs (release, schedule, tag jobs) is
# exempt from both. CI_FILE overrides the file under test (the seeded proof copies it).
# The YAML is read line by line (jobs at column 0, keys at 2, list items at 4), which is the
# shape this repo's CI files keep; a block scalar in a script fails here rather than slipping by.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
command -v just > /dev/null || { echo "check-ci-parity: just is not on PATH"; exit 1; }
command -v node > /dev/null || { echo "check-ci-parity: node is not on PATH"; exit 1; }
just --dump --dump-format json > "${TMPDIR:-/tmp}/parity-root.$$.json"
just --justfile rust/justfile --dump --dump-format json > "${TMPDIR:-/tmp}/parity-rust.$$.json"
trap 'rm -f "${TMPDIR:-/tmp}/parity-root.$$.json" "${TMPDIR:-/tmp}/parity-rust.$$.json"' EXIT
PARITY_ROOT="${TMPDIR:-/tmp}/parity-root.$$.json" PARITY_RUST="${TMPDIR:-/tmp}/parity-rust.$$.json" \
    exec node - "${CI_FILE:-.gitlab-ci.yml}" <<'JS'
const fs = require('fs');
const [file] = process.argv.slice(2);
const errors = [];
// Setup lines a job may run besides `just`: they prepare the checkout or toolchain and decide nothing.
const SETUP = [
  /^cd rust$/,                                                              // recipes of the rust workspace run from rust/
  /^git config --global --add safe\.directory "\$CI_PROJECT_DIR"$/,         // checkout uid differs from the job user
  /^git fetch origin \+refs\/heads\/main:refs\/remotes\/origin\/main$/,     // the base ref a recipe diffs against
  /^rustup toolchain install( [\w.-]+)*( --profile minimal)?$/,             // toolchains the recipes use
  /^cargo install --locked cargo-deny@\$\(just deny-pin\)$/,                // the tool pin lives in the justfile
];
const files = [file];
const read = (f) => fs.readFileSync(f, 'utf8').split('\n');
const jobs = {};
const parse = (f) => {
  const lines = read(f);
  let cur = null;
  for (const raw of lines) {
    if (/^\s*#/.test(raw) || /^\s*$/.test(raw)) continue;
    const top = /^([.\w-]+):\s*(.*)$/.exec(raw);
    if (top) { cur = { name: top[1], lines: [], file: f }; jobs[top[1]] = cur; continue; }
    if (cur) cur.lines.push(raw);
  }
  // local includes, one level (.gitlab/rust.yml)
  for (const m of lines.join('\n').matchAll(/^\s*- local: (\S+)/gm)) if (!files.includes(m[1])) { files.push(m[1]); parse(m[1]); }
};
parse(file);
// a job's sections: indent-2 keys, list items at indent 4 (continuation lines folded into the item)
const sections = (job) => {
  const out = {}; let key = null;
  for (const l of job.lines) {
    const k = /^  ([\w-]+):\s*(.*)$/.exec(l);
    if (k) { key = k[1]; out[key] = { scalar: k[2], items: [] }; continue; }
    const it = /^    - (.*)$/.exec(l);
    if (it && key) { out[key].items.push(it[1]); continue; }
    if (key && out[key].items.length && /^      /.test(l)) { out[key].items[out[key].items.length - 1] += '\n' + l.trim(); continue; }
    if (key && /^    \S/.test(l) && out[key]) out[key].items.push(l.trim());
  }
  return out;
};
const effective = (name, seen = []) => {
  const j = jobs[name]; if (!j || seen.includes(name)) return {};
  const own = sections(j);
  const ext = own.extends ? (own.extends.scalar ? [own.extends.scalar.replace(/[\[\]\s]/g, '')] : own.extends.items) : [];
  let eff = {};
  for (const e of ext.flatMap((x) => x.split(','))) eff = { ...eff, ...effective(e, [...seen, name]) };
  return { ...eff, ...own };
};
// does the job run on a merge request or a push? No rules: yes. Otherwise a rule that is not `when: never` names one.
const runsOnMrOrPush = (sec) => {
  if (!sec.rules) return !!(sec.script || sec.before_script);
  return sec.rules.items.some((r) => !/when:\s*never/.test(r) && /merge_request_event|== "push"|CI_COMMIT_BRANCH|CI_MERGE_REQUEST/.test(r));
};
// reachability from `just preflight`
const load = (p) => JSON.parse(fs.readFileSync(p, 'utf8')).recipes;
const recipes = { root: load(process.env.PARITY_ROOT), rust: load(process.env.PARITY_RUST) };
const body = (r) => r.body.map((ln) => ln.filter((f) => typeof f === 'string').join(''));
const reach = { root: new Set(), rust: new Set() };
const visit = (scope, name) => {
  if (reach[scope].has(name)) return;
  const r = recipes[scope][name]; if (!r) return;
  reach[scope].add(name);
  for (const d of r.dependencies) visit(scope, d.recipe);
  for (const ln of body(r)) {
    if (/^\s*#/.test(ln)) continue;
    // a preflight line that says `cd rust` calls the rust workspace's recipes; elsewhere a call stays in its file
    const sc = name === 'preflight' && /cd rust\b/.test(ln) ? 'rust' : scope;
    for (const m of ln.matchAll(/\bjust ([a-z][\w-]*)/g)) visit(sc, m[1]);
  }
};
if (!recipes.root.preflight) errors.push('the root justfile has no `preflight` recipe');
else visit('root', 'preflight');
for (const name of Object.keys(jobs)) {
  if (name.startsWith('.') || ['default', 'workflow', 'include', 'stages', 'variables'].includes(name)) continue;
  const sec = effective(name);
  if (!runsOnMrOrPush(sec)) continue;
  let scope = 'root';
  for (const key of ['before_script', 'script', 'after_script']) {
    for (const line of (sec[key] ? sec[key].items : [])) {
      if (/^#/.test(line)) continue;
      if (/\n|^[|>]/.test(line)) { errors.push(`${name}: ${key} has a multi-line item (${line.split('\n')[0]}); gate logic belongs in a just recipe`); continue; }
      if (SETUP.some((re) => re.test(line))) { if (line === 'cd rust') scope = 'rust'; continue; }
      const m = /^just ([a-z][\w-]*)(\s.*)?$/.exec(line);
      if (!m) { errors.push(`${name}: ${key} runs \`${line}\`; put it in a just recipe (setup lines are allowlisted in scripts/check-ci-parity.sh)`); continue; }
      if (!recipes[scope][m[1]]) errors.push(`${name}: \`just ${m[1]}\` is not a recipe of the ${scope} justfile`);
      else if (!reach[scope].has(m[1])) errors.push(`${name}: \`just ${m[1]}\` (${scope} justfile) is not reachable from \`just preflight\`; add it there, or make the job a release, schedule or tag job`);
    }
  }
}
if (errors.length) { console.error('check-ci-parity: FAIL\n  ' + errors.join('\n  ')); process.exit(1); }
console.log(`check-ci-parity: ok (${files.join(', ')}; every merge-request and push job is just calls reachable from preflight)`);
JS
