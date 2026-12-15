// `just boot`: unit tests resolve against the dev tree, so only running the pruned one shows a runtime package it lacks.
import { spawn, spawnSync } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { connect } from 'node:net';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';
import { fileURLToPath } from 'node:url';

const fail = (message) => {
  console.error(`boot: FAIL ${message}`);
  process.exit(1);
};

const app = resolve(process.argv[2] ?? fail('usage: boot-built.mjs <runtime-dir>'));
// Node resolves packages upward: a node_modules above the tree could stand in for one it lacks.
for (let dir = dirname(app); dir !== dirname(dir); dir = dirname(dir)) {
  if (existsSync(join(dir, 'node_modules'))) fail(`${dir}/node_modules would hide a package missing from ${app}`);
}

const repo = fileURLToPath(new URL('..', import.meta.url));
const content = join(repo, 'e2e/content');
// read literally, as compose and e2e/lib.sh do
const pairs = (text) => Object.fromEntries([...text.matchAll(/^([A-Za-z_]\w*)=(.*)$/gm)].map((m) => [m[1], m[2]]));
const env = { PATH: process.env.PATH, NODE_ENV: 'production', ...pairs(readFileSync(join(repo, 'e2e/othala.env'), 'utf8')), PORTAL_ADMIN_BIND_HOST: '127.0.0.1' };

// stdout is never echoed: gen-secrets writes secrets there
const config = (...args) => {
  const run = spawnSync(process.execPath, ['dist/server/config.mjs', ...args], { cwd: app, env, encoding: 'utf8', timeout: 60_000 });
  if (run.status !== 0) fail(`config.mjs ${args[0]}\n${run.stderr}`);
  return run.stdout;
};
Object.assign(env, pairs(config('gen-secrets', '--content', content)));
const rendered = mkdtempSync(join(tmpdir(), 'boot-render-'));
process.on('exit', () => rmSync(rendered, { recursive: true, force: true }));
config('render', '--policy', repo, '--content', content, '--out', rendered);
const out = (file) => join(rendered, file);
config('check-ory', '--policy', repo, '--kratos', out('kratos/kratos.yml'), '--hydra', out('hydra/hydra.yml'),
  '--identity-schema', out('kratos/identity.schema.json'), '--jsonnet', out('kratos/hooks/recovery-gate.jsonnet'));
console.log('boot: ok config.mjs gen-secrets, render, check-ory');

// the listeners' ports are fixed: something already on one would answer in place of the tree under test
const taken = (port) => new Promise((done) => {
  const socket = connect(port, '127.0.0.1');
  socket.once('connect', () => { socket.end(); done(true); });
  socket.once('error', () => done(false));
});
for (const port of [8080, 4431]) if (await taken(port)) fail(`port ${port} is already in use`);

// NODE_OPTIONS and argv repeat portal/Containerfile's, so otel.mjs loads as it does in the image
const stubs = fileURLToPath(new URL('boot-stubs.mjs', import.meta.url));
const server = spawn(process.execPath, ['./dist/server/listen.mjs'], {
  cwd: app,
  env: { ...env, NODE_OPTIONS: `--import ./dist/otel.mjs --import ${JSON.stringify(stubs)}`, BOOT_CONTENT_DIR: content },
});
let log = '';
for (const stream of [server.stdout, server.stderr]) stream.on('data', (chunk) => (log += chunk));
let exited = false;
server.on('close', () => (exited = true));
process.on('exit', () => server.kill('SIGKILL'));
for (const signal of ['SIGINT', 'SIGTERM']) process.on(signal, () => process.exit(1));

const missing = () => log.split('\n').filter((line) => /ERR_MODULE_NOT_FOUND|Cannot find (module|package)/.test(line));
const report = () => (missing().length ? missing() : log.trim().split('\n').slice(-20)).slice(0, 10).join('\n');

const up = () => log.includes('public listener on') && log.includes('admin listener on');
for (let tries = 0; !up() && !exited && tries < 300; tries++) await sleep(100);
if (!up() || exited) fail(`the server did not start\n${report()}`);

const signedIn = { cookie: 'boot=1' };
// [method, url, expected status, text only the loaded package can have produced]
const requests = [
  ['GET', 'http://127.0.0.1:4431/healthz', 200, '"ok"'],
  ['GET', 'http://127.0.0.1:8080/', 200, 'Grafana'],
  // crawlers must not index the sign-in and recovery pages; the file is static, so no gate redirects it
  ['GET', 'http://127.0.0.1:8080/robots.txt', 200, 'Disallow: /'],
  ['GET', 'http://127.0.0.1:8080/apps/grafana', 200, '<code>role_attribute_path</code>'],
  // statuspage and tailscale render their guides through isomorphic-dompurify and jsdom, the one package kept out of the bundle
  ['GET', 'http://127.0.0.1:8080/apps/statuspage', 200, '<code>auth_kind: external</code>'],
  ['GET', 'http://127.0.0.1:8080/requirements/tailscale', 200, 'href="https://apps.apple.com/app/id1470499037"'],
  // an empty body is refused before any mail is sent; answering at all loads the mailer
  ['POST', 'http://127.0.0.1:8080/api/request', 400, '"ok":false'],
  // the image endpoint answers 404 whatever the format: the stock one loads sharp (500 here) or serves SVG as html or js
  ...['png', 'html', 'js'].map((f) => ['GET', `http://127.0.0.1:8080/_image?href=%2Ffavicon.svg&f=${f}`, 404, '']),
];
const failures = [];
for (const [method, url, status, text] of requests) {
  const label = `${method} ${url}`;
  try {
    const res = await fetch(url, {
      method,
      redirect: 'manual',
      signal: AbortSignal.timeout(30_000),
      headers: { ...signedIn, ...(method === 'POST' && { 'content-type': 'application/json' }) },
      ...(method === 'POST' && { body: '{}' }),
    });
    const body = await res.text();
    if (res.status !== status) failures.push(`${label}: status ${res.status}, expected ${status}`);
    else if (!body.includes(text)) failures.push(`${label}: the response lacks ${text}`);
    else console.log(`boot: ok ${res.status} ${label}`);
  } catch (e) {
    failures.push(`${label}: ${e.message}`);
  }
}
// A client with no cookie jar is sent into a flow at most once, then lands on an error page: the stubbed Kratos refuses
// every flow fetch, and Kratos itself (not served here) would answer the first hop with a fresh flow id. Recovery is
// what crawlers index, so it is walked as well as login.
for (const flow of ['login', 'recovery']) {
  const seen = [];
  let path = `/auth/${flow}`;
  let last;
  for (let hop = 0; hop < 8; hop++) {
    seen.push(path);
    if (path.startsWith(`/self-service/${flow}/browser`)) { path = `/auth/${flow}?flow=00000000-0000-4000-8000-0000000000f1`; continue; }
    last = await fetch(`http://127.0.0.1:8080${path}`, { redirect: 'manual', signal: AbortSignal.timeout(30_000) });
    if (!last.headers.has('location')) break;
    path = last.headers.get('location');
  }
  const into = seen.filter((p) => p.startsWith(`/self-service/${flow}/browser`)).length;
  if (into > 1) failures.push(`cookieless ${flow}: sent into the flow ${into} times: ${seen.join(' -> ')}`);
  else if (last?.status !== 410) failures.push(`cookieless ${flow}: ended at ${last?.status} after ${seen.join(' -> ')}, expected a 410 error page`);
  else console.log(`boot: ok cookieless ${flow}, ${into} redirect into the flow, then 410`);
}
server.kill('SIGKILL');
if (failures.length || missing().length) fail(`requests\n${failures.join('\n')}\nserver log:\n${report()}`);
console.log('boot: PASS');
process.exit(0);
