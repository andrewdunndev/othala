// Invariant: a release image has no version tag before e2e, e2e-upgrade and scan-image have passed on that image.
// The first half pins the pipeline's wiring and proves each rule on a broken copy; the second runs the script on a fake registry.

import { afterAll, beforeAll, beforeEach, test } from 'vitest';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { fileURLToPath } from 'node:url';
import { parse } from 'yaml';
import { check, publish, registry } from '../../scripts/version-tag.mjs';

const reference = { tag: '!reference', collection: 'seq', resolve: (seq) => ({ $ref: seq.toJSON() }) };
const load = () => parse(readFileSync(fileURLToPath(new URL('../../.gitlab-ci.yml', import.meta.url)), 'utf8'), { customTags: [reference] });

const BUILDS = ['build-othala', 'build-e2e-tester'];
const AFTER = ['sbom-othala', 'create-release', 'upload-release-assets'];
const needsOf = (job) => (job.needs ?? []).map((n) => (typeof n === 'string' ? { job: n } : n));

const PROTECTED_TAG = '$CI_COMMIT_TAG && $CI_COMMIT_REF_PROTECTED == "true"';
// these jobs decide whether a version appears, so they are pinned whole (publish-version and version-unpublished but for the image)
const PINNED = {
  // the component supplies the rest; a stage, needs, script or `when` here would take it out from behind the checks
  'promote-image': { rules: [{ if: PROTECTED_TAG }] },
  'version-unpublished': { stage: 'verify', rules: [{ if: '$CI_COMMIT_TAG' }], script: ['just version-unpublished'] },
  'publish-version': {
    stage: 'package',
    interruptible: false,
    needs: [{ job: 'build-othala', artifacts: true }, 'promote-image'],
    variables: { CANDIDATE: 'candidate-$CI_PIPELINE_ID' },
    rules: [{ if: PROTECTED_TAG }],
    script: ['just publish-version'],
  },
};
const GATES = {
  e2e: ['cd e2e', 'bash validate.sh'],
  'e2e-upgrade': ['just e2e-upgrade'],
  'scan-image': ['just image-scan "registry:${CONTAINER_IMAGE_NAME}@${CONTAINER_IMAGE_DIGEST}"'],
};
const isDeep = (a, b) => { try { assert.deepEqual(a, b); return true; } catch { return false; } };

function problems(ci) {
  const found = [];
  const bad = (cond, text) => cond && found.push(text);
  const rules = (name) => {
    const own = ci[name].rules ?? ci[ci[name].extends].rules;
    return own.$ref ? own.$ref.reduce((at, key) => at[key], ci) : own;
  };
  const onTag = (name) => rules(name).find((r) => r.if === '$CI_COMMIT_TAG');
  const images = ci.include.filter((i) => i.component?.includes('/container-image@')).map((i) => i.inputs);
  const candidate = PINNED['publish-version'].variables.CANDIDATE;

  for (const [name, want] of Object.entries(PINNED)) {
    const { image, ...job } = ci[name];
    bad(!isDeep(job, want), `${name} is not the pinned job`);
  }

  bad(!isDeep(images.map((i) => i.job_name).sort(), [...BUILDS].sort()), 'an image build this test does not know');
  bad(images.find((i) => i.job_name === 'build-othala')?.promote_later !== true, 'build-othala moves :latest itself');
  for (const name of BUILDS) {
    bad(onTag(name)?.variables?.VERSION !== candidate, `${name} does not push the candidate tag`);
    bad(!isDeep(ci[name].needs, [{ job: 'version-unpublished', optional: true }]), `${name} does not wait on version-unpublished`);
  }
  for (const name of ['e2e', 'e2e-upgrade']) bad(onTag(name)?.variables?.AUTH_VERSION !== candidate, `${name} does not test the candidate tag`);
  for (const [name, job] of Object.entries(ci)) {
    if (name === 'include' || name === 'workflow' || job === null || typeof job !== 'object') continue;
    // everything but the conditions: a variable, a script line or a hook that names the version
    const rest = JSON.stringify(job, (key, value) => (key === 'if' ? undefined : value));
    bad(/CI_COMMIT_(TAG|REF_NAME|REF_SLUG)/.test(rest), `${name} is handed the version`);
  }

  const promote = ci.include.find((i) => i.component?.includes('/container-promote@')).inputs;
  bad(promote.container_image_job !== 'build-othala', 'promote-image signs another build');
  const promoteStage = ci.stages.indexOf(promote.stage);
  for (const [name, script] of Object.entries(GATES)) {
    const job = ci[name];
    const rule = onTag(name);
    bad(!rule || rule.when || rule.allow_failure || job.when || job.allow_failure, `${name} can be skipped or ignored on a tag`);
    const stage = ci.stages.indexOf(job.stage ?? ci[job.extends]?.stage);
    bad(stage < 0 || stage >= promoteStage, `${name} is not in a stage before promote-image`);
    bad(!isDeep(job.script, script), `${name} does not run the pinned check`);
  }
  for (const name of AFTER) bad(!needsOf(ci[name]).some((n) => n.job === 'publish-version' && !n.optional), `${name} does not wait on the version tag`);
  return found;
}

test('the recipes run the script and pass its result on', () => {
  const justfile = readFileSync(fileURLToPath(new URL('../../justfile', import.meta.url)), 'utf8');
  for (const [recipe, mode] of [['version-unpublished', 'check'], ['publish-version', 'publish']]) {
    const body = justfile.match(new RegExp(`^${recipe}:\\n((?:[ \\t]+.*\\n)+)`, 'm'))?.[1];
    assert.equal(body, `    node scripts/version-tag.mjs ${mode}\n`, recipe);
  }
});

test('no version tag before e2e, e2e-upgrade and scan-image pass', () => assert.deepEqual(problems(load()), []));

const broken = {
  'the build pushes the version, as before': [(ci) => (ci['.heavy-image-rules'][0].variables.VERSION = '$CI_COMMIT_TAG'), 'build-othala does not push the candidate tag'],
  'e2e pulls the version': [(ci) => (ci.e2e.rules[0].variables.AUTH_VERSION = '$CI_COMMIT_TAG'), 'e2e does not test the candidate tag'],
  'another job is handed the version': [(ci) => (ci['check-boot'].variables = { VERSION: '$CI_COMMIT_TAG' }), 'check-boot is handed the version'],
  'e2e-upgrade may fail': [(ci) => (ci['e2e-upgrade'].allow_failure = true), 'e2e-upgrade can be skipped or ignored on a tag'],
  'scan-image is manual': [(ci) => (ci['scan-image'].when = 'manual'), 'scan-image can be skipped or ignored on a tag'],
  'e2e has no tag rule': [(ci) => ci.e2e.rules.shift(), 'e2e can be skipped or ignored on a tag'],
  'e2e ignores its result': [(ci) => (ci.e2e.script[1] += ' || true'), 'e2e does not run the pinned check'],
  'e2e runs beside promote-image': [(ci) => (ci.e2e.stage = 'package'), 'e2e is not in a stage before promote-image'],
  'promote-image signs another digest': [(ci) => (ci.include.find((i) => i.component?.includes('/container-promote@')).inputs.container_image_job = 'build-e2e-tester'), 'promote-image signs another build'],
  'promote-image waits only on the build': [(ci) => (ci['promote-image'].needs = ['build-othala']), 'promote-image is not the pinned job'],
  'promote-image runs whatever failed': [(ci) => (ci['promote-image'].rules[0].when = 'always'), 'promote-image is not the pinned job'],
  'promote-image runs beside the checks': [(ci) => (ci['promote-image'].stage = 'e2e'), 'promote-image is not the pinned job'],
  'publish-version waits only on the build': [(ci) => ci['publish-version'].needs.pop(), 'publish-version is not the pinned job'],
  'publish-version always runs': [(ci) => (ci['publish-version'].rules[0].when = 'always'), 'publish-version is not the pinned job'],
  'a published version is only reported': [(ci) => (ci['version-unpublished'].script[0] += ' || true'), 'version-unpublished is not the pinned job'],
  'a published version may be ignored': [(ci) => (ci['version-unpublished'].rules[0].allow_failure = true), 'version-unpublished is not the pinned job'],
  'the build does not wait for the version check': [(ci) => delete ci['build-e2e-tester'].needs, 'build-e2e-tester does not wait on version-unpublished'],
  'a script copies the image to the version': [(ci) => (ci['check-boot'].script.push('copy "$CI_COMMIT_TAG"')), 'check-boot is handed the version'],
  'another image build': [(ci) => ci.include.push({ component: 'x/container-image@1', inputs: { job_name: 'build-more' } }), 'an image build this test does not know'],
  'the release does not wait': [(ci) => ci['create-release'].needs.pop(), 'create-release does not wait on the version tag'],
};
for (const [name, [breakIt, problem]] of Object.entries(broken)) {
  test(`caught: ${name}`, () => {
    const ci = load();
    breakIt(ci);
    assert.ok(problems(ci).includes(problem), JSON.stringify(problems(ci)));
  });
}

// ---- the script, on a registry that keeps manifests in memory and answers like GitLab's: a token challenge, then Bearer ----

const TYPE = 'application/vnd.oci.image.manifest.v1+json';
const digest = (s) => `sha256:${createHash('sha256').update(s).digest('hex')}`;
const [ROOT, TESTER] = ['group/app', 'group/app/e2e-tester'];
let server, origin, tags, writes, status;
beforeAll(async () => {
  server = createServer(async (req, res) => {
    const url = new URL(req.url, origin);
    if (url.pathname === '/token') {
      const ok = req.headers.authorization === `Basic ${Buffer.from('bot:pw').toString('base64')}`;
      return res.writeHead(ok ? 200 : 401).end(JSON.stringify({ token: url.searchParams.get('scope') }));
    }
    if (url.pathname === '/v2/') return res.writeHead(401, { 'www-authenticate': `Bearer realm="${origin}/token",service="container_registry"` }).end();
    const [, repo, tag] = url.pathname.match(/^\/v2\/(.+)\/manifests\/(.+)$/);
    const scope = req.method === 'PUT' ? 'pull,push' : 'pull';
    if (req.headers.authorization !== `Bearer repository:${repo}:${scope}`) return res.writeHead(401).end();
    if (status) return res.writeHead(status).end();
    if (req.method === 'PUT') {
      const chunks = [];
      for await (const c of req) chunks.push(c);
      tags[`${repo}:${tag}`] = Buffer.concat(chunks).toString();
      writes.push([`${repo}:${tag}`, req.headers['content-type']]);
      return res.writeHead(201).end();
    }
    const body = tags[`${repo}:${tag}`];
    return body === undefined ? res.writeHead(404).end() : res.writeHead(200, { 'content-type': TYPE }).end(body);
  });
  await new Promise((done) => server.listen(0, '127.0.0.1', done));
  origin = `http://127.0.0.1:${server.address().port}`;
});
afterAll(() => server.close());
beforeEach(() => {
  tags = { [`${ROOT}:candidate-7`]: '{"app": 1}\n', [`${TESTER}:candidate-7`]: '{"tester":1}' };
  writes = [];
  status = 0;
});
const reg = () => registry({ origin, user: 'bot', password: 'pw' });
const job = (over = {}) => ({ repos: [TESTER, ROOT], version: 'v1.2.3', candidate: 'candidate-7', digests: { [ROOT]: digest('{"app": 1}\n') }, ...over });

test('publish puts the candidate bytes under the version, the release image last', async () => {
  await publish(reg(), job());
  assert.deepEqual(writes, [[`${TESTER}:v1.2.3`, TYPE], [`${ROOT}:v1.2.3`, TYPE]]);
  assert.equal(tags[`${ROOT}:v1.2.3`], '{"app": 1}\n');
  // a retry of the job writes nothing
  await publish(reg(), job());
  assert.equal(writes.length, 2);
});

const refused = async (setup, message, over) => {
  setup();
  await assert.rejects(publish(reg(), job(over)), { message });
  assert.deepEqual(writes, []);
};
test('publish writes nothing when the candidate is not the digest the checks ran on', () =>
  refused(() => (tags[`${ROOT}:candidate-7`] = 'moved'), `${ROOT}:candidate-7 is ${digest('moved')}, but the build reported ${digest('{"app": 1}\n')}`));
test('publish writes nothing when a candidate is missing', () =>
  refused(() => delete tags[`${ROOT}:candidate-7`], `${ROOT}:candidate-7 is not in the registry`));
test('publish never moves a version tag', () =>
  refused(() => (tags[`${ROOT}:v1.2.3`] = 'old'), `${ROOT}:v1.2.3 already exists as ${digest('old')}, not ${digest('{"app": 1}\n')}`));
test('publish stops on a registry error', () =>
  refused(() => (status = 500), `the registry answered 500 for ${TESTER}:candidate-7`));

test('check passes only on a 404 for every image', async () => {
  await check(reg(), job());
  tags[`${ROOT}:v1.2.3`] = 'old';
  await assert.rejects(check(reg(), job()), { message: `${ROOT}:v1.2.3 already exists as ${digest('old')}; a version is published once` });
  status = 503;
  await assert.rejects(check(reg(), job()), { message: `the registry answered 503 for ${TESTER}:v1.2.3` });
});

// the command as the jobs run it; only the registry's address is redirected to the fake one
const script = fileURLToPath(new URL('../../scripts/version-tag.mjs', import.meta.url));
const run = async (mode, env = {}) => {
  const redirect = `data:text/javascript,const f=fetch;globalThis.fetch=(u,o)=>f(String(u).replace('https://registry.test','${origin}'),o)`;
  const child = spawn(process.execPath, ['--import', redirect, script, mode], {
    env: {
      CI_COMMIT_TAG: 'v1.2.3', CI_REGISTRY: 'registry.test', CI_REGISTRY_IMAGE: `registry.test/${ROOT}`, CI_REGISTRY_USER: 'bot', CI_REGISTRY_PASSWORD: 'pw',
      CANDIDATE: 'candidate-7', CONTAINER_IMAGE_DIGEST: digest('{"app": 1}\n'), ...env,
    },
  });
  let out = '';
  for (const stream of [child.stdout, child.stderr]) stream.on('data', (chunk) => (out += chunk));
  const code = await new Promise((done) => child.on('close', done));
  assert.ok(!out.includes('pw'), 'the output holds the password');
  return { code, out };
};

test('the command publishes both images, then refuses the version as taken', async () => {
  assert.equal((await run('check')).code, 0);
  assert.equal((await run('publish')).code, 0);
  assert.deepEqual(writes.map(([ref]) => ref), [`${TESTER}:v1.2.3`, `${ROOT}:v1.2.3`]);
  const again = await run('check');
  assert.equal(again.code, 1);
  assert.match(again.out, /e2e-tester:v1\.2\.3 already exists/);
});
test('the command fails and writes nothing on another digest, on none, and on an outside VERSION', async () => {
  const other = await run('publish', { CONTAINER_IMAGE_DIGEST: digest('other') });
  assert.equal(other.code, 1);
  assert.match(other.out, /but the build reported/);
  const none = await run('publish', { CONTAINER_IMAGE_DIGEST: '' });
  assert.equal(none.code, 1);
  assert.match(none.out, /CONTAINER_IMAGE_DIGEST is not set/);
  for (const name of ['VERSION', 'AUTH_VERSION']) {
    const set = await run('check', { [name]: 'latest' });
    assert.equal(set.code, 1);
    assert.match(set.out, new RegExp(`${name} is set from outside`));
  }
  assert.deepEqual(writes, []);
});
