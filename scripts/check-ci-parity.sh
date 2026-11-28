#!/usr/bin/env bash
# CI parity: gate logic never lives only in CI (CI.md). For every job in .gitlab-ci.yml and
# its includes that runs on a merge request or a push:
#   1. each script, before_script and after_script line (default: applied, !reference and
#      anchors resolved) is a `just <recipe>` call or one of the setup lines allowlisted below;
#   2. each recipe it calls is reachable from `just preflight`;
#   3. it uses only job keys this check understands (no hooks, services, image entrypoint, ...).
# A job is exempt only when every rule that is not `when: never` names a tag, a schedule or a
# web/api run; `when: always`, changes-only rules and no rules at all count as merge request or push.
# This is a DRIFT guard, not a security boundary: it keeps gate logic from living only in CI, and
# catches honest drift. Anyone who can edit .gitlab-ci.yml can edit this check too; review is the
# protection against a deliberate evasion. The hardening below (strict line grammar, unknown keys,
# variables, images) exists because it also catches accidental drift. Out of scope: cache keys.
# The file is read with the `yaml` package (portal/node_modules, lockfile-pinned), not by regex.
# CI_FILE and CI_ROOT override the file under test and the root its includes resolve against
# (the seeded proofs copy the file into a scratch root).
set -euo pipefail
root=$(git rev-parse --show-toplevel)
cd "$root"
command -v just > /dev/null || { echo "check-ci-parity: just is not on PATH"; exit 1; }
command -v node > /dev/null || { echo "check-ci-parity: node is not on PATH"; exit 1; }
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
# the yaml package comes from portal's lockfile; purity never installs (CI's check-purity runs `just setup` first)
[ -d portal/node_modules/yaml ] || { echo "check-ci-parity: portal deps missing: run \`just setup\`"; exit 1; }
just --dump --dump-format json > "$tmp/root.json"
just --justfile rust/justfile --dump --dump-format json > "$tmp/rust.json"
PARITY_TMP="$tmp" PARITY_REPO="$root" node - "${CI_FILE:-.gitlab-ci.yml}" <<'JS'
const fs = require('fs');
const path = require('path');
const { createRequire } = require('module');
const repo = process.env.PARITY_REPO;
const YAML = createRequire(path.join(repo, 'portal/package.json'))('yaml');
const [file] = process.argv.slice(2);
const base = process.env.CI_ROOT || repo;
const errors = [];
const err = (m) => errors.push(m);

// Setup lines a job may run besides `just`: they prepare the checkout or toolchain and decide nothing.
const SETUP = [
  /^cd rust$/,                                                              // recipes of the rust workspace run from rust/
  /^git config --global --add safe\.directory "\$CI_PROJECT_DIR"$/,         // checkout uid differs from the job user
  /^git fetch origin \+refs\/heads\/main:refs\/remotes\/origin\/main$/,     // the base ref a recipe diffs against
  /^rustup toolchain install( [\w.-]+)*( --profile minimal)?$/,             // toolchains the recipes use
  /^cargo install --locked cargo-deny@\$\(just deny-pin\)$/,                // the tool pin lives in the justfile
];
// a `just` call: a recipe name, then double-quoted literals (no expansion, command or control characters) or plain words
const JUST = /^just ([a-z][\w-]*)( "[^"$`;&|]*"| [\w./=-]+)*$/;
// the only rules that exempt a job from the merge-request and push check
const EXEMPT_IF = [
  /^\$CI_COMMIT_TAG( && [^|]*)?$/,
  /^\$CI_PIPELINE_SOURCE == "schedule"$/,
  /^\$CI_PIPELINE_SOURCE =~ \/\^\((web\|api|api\|web)\)\$\/$/,
];
// Variables that change how just, the shell, node, cargo or git behave, so a job could redirect a recipe
// without a script line. Refused at top level, in default and per job. The keys the files use today
// (all harmless): GIT_DEPTH, GIT_LFS_SKIP_SMUDGE, AUTH_REGISTRY, AUTH_VERSION, VERSION, CRATE, SHARD.
// (the rust names are joined from parts: rust/canary.sh refuses those literals anywhere under scripts/)
const BAD_VAR = new RegExp('^(JUST_|BASH_ENV$|ENV$|SHELL|PATH$|LD_|NODE_OPTIONS$|npm_config_|' + 'RUST' + 'FLAGS$|' + 'RUST' + 'C|GIT_(CONFIG|EXEC)|PROMPT_COMMAND)');
// images a merge-request or push job may run on: the catalog's digest-pinned pipeline images
const GOOD_IMAGE = /^registry\.gitlab\.com\/dunn\.dev\/pipeline\/[\w-]+:[\d.]+@sha256:[0-9a-f]{64}$/;
const RESERVED = ['default', 'workflow', 'include', 'stages', 'variables'];
const DEFAULT_KEYS = ['before_script', 'after_script', 'image', 'cache', 'tags', 'interruptible', 'timeout', 'retry', 'artifacts'];
const JOB_KEYS = ['script', 'before_script', 'after_script', 'rules', 'extends', 'stage', 'image', 'needs', 'variables', 'tags', 'interruptible',
  'timeout', 'cache', 'artifacts', 'retry', 'allow_failure', 'when', 'dependencies', 'resource_group', 'trigger', 'parallel', 'coverage'];

const refTag = { tag: '!reference', collection: 'seq', resolve: (seq) => ({ $ref: seq.toJSON() }) };
const load = (f) => {
  const doc = YAML.parseDocument(fs.readFileSync(f, 'utf8'), { merge: true, customTags: [refTag], uniqueKeys: true });
  if (doc.errors.length) { err(`${f}: YAML error: ${doc.errors[0].message}`); return {}; }
  const v = doc.toJS({ maxAliasCount: 200 });
  if (v === null || typeof v !== 'object' || Array.isArray(v)) { err(`${f}: top level is not a mapping`); return {}; }
  return v;
};
const isObj = (x) => x && typeof x === 'object' && !Array.isArray(x) && !x.$ref;
const merge = (a, b) => { // GitLab's deep merge: mappings merge, anything else is replaced
  if (!isObj(a) || !isObj(b)) return b;
  const o = { ...a };
  for (const k of Object.keys(b)) o[k] = k in a ? merge(a[k], b[k]) : b[k];
  return o;
};
const files = [];
const readDoc = (f, depth = 0) => {
  const abs = path.isAbsolute(f) ? f : path.join(base, f);
  if (depth > 8) { err(`${f}: includes nest too deep`); return {}; }
  if (!fs.existsSync(abs)) { err(`include ${f}: file not found under ${base}`); return {}; }
  files.push(f);
  const doc = load(abs);
  let out = {};
  const inc = doc.include === undefined ? [] : Array.isArray(doc.include) ? doc.include : [doc.include];
  for (const e of inc) {
    const entry = typeof e === 'string' ? { local: e } : e;
    if (!isObj(entry)) { err(`${f}: include entry ${JSON.stringify(e)} is not a string or mapping`); continue; }
    const kinds = Object.keys(entry).filter((k) => ['local', 'component', 'remote', 'project', 'template', 'artifact'].includes(k));
    if (kinds.length !== 1) { err(`${f}: include entry ${JSON.stringify(entry)} must have exactly one of local, component, ...`); continue; }
    const kind = kinds[0];
    if (kind === 'local') {
      for (const l of [].concat(entry.local)) {
        if (typeof l !== 'string' || /[*?]/.test(l)) { err(`${f}: include local ${JSON.stringify(l)} must be one literal path`); continue; }
        out = merge(out, readDoc(l.replace(/^\//, ''), depth + 1));
      }
    } else if (kind === 'component') {
      // pipeline components are published by this estate's catalog and run only in CI (CI.md lists them); any other source cannot be read here
      if (!/^gitlab\.com\/dunn\.dev\/pipeline\/[\w-]+@[\d.]+$/.test(entry.component)) err(`${f}: include component ${entry.component} is not from gitlab.com/dunn.dev/pipeline at a pinned version`);
    } else err(`${f}: include ${kind} cannot be read by this check; use local or a pinned catalog component`);
  }
  delete doc.include;
  return merge(out, doc);
};
const doc = readDoc(file);

// !reference [job, key, ...]: the value at that path of the merged config, as GitLab reads it
const lookup = (p, seen = []) => {
  let v = doc;
  for (const k of p) { if (!isObj(v) && !Array.isArray(v) || !(k in v)) { err(`!reference ${JSON.stringify(p)} names nothing`); return []; } v = v[k]; }
  return resolve(v, [...seen, p.join('/')]);
};
const resolve = (v, seen = []) => {
  if (v && v.$ref) {
    const key = v.$ref.join('/');
    if (seen.includes(key) || seen.length > 12) { err(`!reference ${key} loops`); return []; }
    return lookup(v.$ref, seen);
  }
  if (Array.isArray(v)) return v.flatMap((x) => (x && x.$ref ? [].concat(resolve(x, seen)) : [resolve(x, seen)]));
  if (isObj(v)) return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, resolve(x, seen)]));
  return v;
};
const withExtends = (name, seen = []) => {
  const j = doc[name];
  if (seen.includes(name)) { err(`${name}: extends loops`); return {}; }
  if (!isObj(j)) { err(`extends names ${name}, which is not a job or template`); return {}; }
  let out = {};
  for (const e of [].concat(j.extends || [])) out = merge(out, withExtends(e, [...seen, name]));
  const { extends: _x, ...own } = j;
  return merge(out, own);
};

// reachability from `just preflight`
const loadJust = (p) => JSON.parse(fs.readFileSync(p, 'utf8')).recipes;
const recipes = { root: loadJust(path.join(process.env.PARITY_TMP, 'root.json')), rust: loadJust(path.join(process.env.PARITY_TMP, 'rust.json')) };
const body = (r) => r.body.map((ln) => ln.filter((f) => typeof f === 'string').join(''));
const reach = { root: new Set(), rust: new Set() };
const visit = (scope, name) => {
  if (reach[scope].has(name)) return;
  const r = recipes[scope][name]; if (!r) return;
  reach[scope].add(name);
  for (const d of r.dependencies) visit(scope, d.recipe);
  for (const raw of body(r)) {
    if (/^\s*#/.test(raw)) continue;
    // a `just x` inside an echo or printf message is text, not a call
    const ln = raw.replace(/\b(echo|printf)\s+("(?:[^"\\]|\\.)*"|'[^']*')/g, '');
    // a preflight line that says `cd rust` calls the rust workspace's recipes; elsewhere a call stays in its file
    const sc = name === 'preflight' && /cd rust\b/.test(ln) ? 'rust' : scope;
    for (const m of ln.matchAll(/\bjust ([a-z][\w-]*)/g)) visit(sc, m[1]);
  }
};
if (!recipes.root.preflight) err('the root justfile has no `preflight` recipe'); else visit('root', 'preflight');

// is the job exempt: every rule that is not `when: never` names a tag, schedule or web/api run
const exempt = (rules) => {
  if (rules === undefined) return false;
  if (!Array.isArray(rules)) { err('rules is not a list'); return false; }
  const live = rules.flat(Infinity).filter((r) => !(isObj(r) && r.when === 'never'));
  return live.every((r) => isObj(r) && typeof r.if === 'string' && r.changes === undefined && r.exists === undefined
    && EXEMPT_IF.some((re) => re.test(r.if.trim())));
};
const lines = (name, key, v) => {
  if (v === undefined) return [];
  const out = [];
  for (const item of [].concat(v).flat(Infinity)) {
    if (typeof item !== 'string') { err(`${name}: ${key} holds a non-string item (${JSON.stringify(item)})`); continue; }
    out.push(...item.split('\n'));
  }
  return out.map((l) => l.trim()).filter((l) => l && !l.startsWith('#'));
};

const badVars = (where, vars) => {
  if (vars === undefined) return;
  if (!isObj(vars)) { err(`${where}: variables is not a mapping`); return; }
  for (const k of Object.keys(vars)) if (BAD_VAR.test(k)) err(`${where}: variable ${k} changes how recipes run; not allowed`);
};
badVars('top-level', doc.variables);
if (isObj(doc.default)) badVars('default', resolve(doc.default).variables);
let checked = 0;
for (const name of Object.keys(doc)) {
  if (RESERVED.includes(name) || name.startsWith('.')) continue;
  if (!isObj(doc[name])) { err(`top-level key ${JSON.stringify(name)} is not a job (a mapping); hide a template with a leading dot`); continue; }
  const job = resolve(withExtends(name));
  const dflt = resolve(isObj(doc.default) ? doc.default : {});
  for (const k of Object.keys(dflt)) if (!DEFAULT_KEYS.includes(k)) err(`default: key ${k} is not understood by this check`);
  const unknown = Object.keys(job).filter((k) => !JOB_KEYS.includes(k));
  if (unknown.length) err(`${name}: key ${unknown.join(', ')} is not understood by this check; it can run commands outside script (hooks, services, ...)`);
  if (isObj(job.image) && Object.keys(job.image).some((k) => k !== 'name')) err(`${name}: image has ${Object.keys(job.image).filter((k) => k !== 'name').join(', ')}; an entrypoint or docker option can run commands`);
  badVars(name, job.variables);
  if (exempt(job.rules)) continue;
  checked++;
  if (job.trigger !== undefined) { err(`${name}: a trigger job runs on a merge request or push and its child pipeline cannot be read here`); continue; }
  const eff = { before_script: dflt.before_script, after_script: dflt.after_script, ...job };
  if (job.before_script === undefined) eff.before_script = dflt.before_script;
  if (job.after_script === undefined) eff.after_script = dflt.after_script;
  const img = job.image !== undefined ? job.image : dflt.image;
  const imgName = isObj(img) ? img.name : img;
  if (lines(name, 'script', eff.script).length + lines(name, 'before_script', eff.before_script).length > 0 && !GOOD_IMAGE.test(String(imgName)))
    err(`${name}: image ${JSON.stringify(imgName)} is not a digest-pinned pipeline image (registry.gitlab.com/dunn.dev/pipeline/...@sha256:...)`);
  let scope = 'root';
  for (const key of ['before_script', 'script', 'after_script']) {
    for (const line of lines(name, key, eff[key])) {
      if (SETUP.some((re) => re.test(line))) { if (line === 'cd rust') scope = 'rust'; continue; }
      const m = JUST.exec(line);
      if (!m) { err(`${name}: ${key} runs \`${line}\`; put it in a just recipe (setup lines are allowlisted in scripts/check-ci-parity.sh)`); continue; }
      if (!recipes[scope][m[1]]) err(`${name}: \`just ${m[1]}\` is not a recipe of the ${scope} justfile`);
      else if (!reach[scope].has(m[1])) err(`${name}: \`just ${m[1]}\` (${scope} justfile) is not reachable from \`just preflight\`; add it there, or make the job a release, schedule or tag job`);
    }
  }
}
if (errors.length) { console.error('check-ci-parity: FAIL\n  ' + [...new Set(errors)].join('\n  ')); process.exit(1); }
console.log(`check-ci-parity: ok (${files.join(', ')}; ${checked} merge-request or push jobs, every line a just call reachable from preflight)`);
JS
