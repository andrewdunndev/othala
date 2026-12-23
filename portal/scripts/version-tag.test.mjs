// Invariant: a release image has no version tag before e2e, e2e-upgrade and scan-image have passed on that image.
// The first half pins the pipeline's wiring and proves each rule on a broken copy; the second runs the script on a fake registry.

import { afterAll, beforeAll, beforeEach, test } from 'vitest';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { fileURLToPath } from 'node:url';
import { parse } from 'yaml';
import { check, publish, registry } from '../../scripts/version-tag.mjs';

const reference = { tag: '!reference', collection: 'seq', resolve: (seq) => ({ $ref: seq.toJSON() }) };
const load = () => parse(readFileSync(fileURLToPath(new URL('../../.gitlab-ci.yml', import.meta.url)), 'utf8'), { customTags: [reference] });

const BUILDS = ['build-othala', 'build-e2e-tester'];
const GATES = ['e2e', 'e2e-upgrade', 'scan-image'];
const AFTER = ['sbom-othala', 'create-release', 'upload-release-assets'];
const needsOf = (job) => (job.needs ?? []).map((n) => (typeof n === 'string' ? { job: n } : n));

function problems(ci) {
  const found = [];
  const bad = (cond, text) => cond && found.push(text);
  const rules = (name) => {
    const own = ci[name].rules ?? (ci[name].extends && ci[ci[name].extends].rules);
    return own.$ref ? own.$ref.reduce((at, key) => at[key], ci) : own;
  };
  const onTag = (name) => rules(name).find((r) => /^\$CI_COMMIT_TAG\b/.test(r.if));
  const stage = (name) => ci.stages.indexOf(ci[name].stage ?? ci[ci[name].extends]?.stage);
  const input = (component, name) => ci.include.find((i) => i.component?.includes(`/${component}@`) && (!name || i.inputs.job_name === name)).inputs;
  const candidate = ci['publish-version'].variables.CANDIDATE;

  bad(!/\$CI_PIPELINE_ID$/.test(candidate) || /^v?\d/.test(candidate), 'the candidate tag is not a per-pipeline name');
  for (const name of BUILDS) bad(onTag(name)?.variables?.VERSION !== candidate, `${name} does not push the candidate tag`);
  for (const name of ['e2e', 'e2e-upgrade']) bad(onTag(name)?.variables?.AUTH_VERSION !== candidate, `${name} does not test the candidate tag`);
  for (const [name, job] of Object.entries(ci)) {
    const vars = [job?.variables, ...(Array.isArray(job?.rules) ? job.rules.map((r) => r.variables) : []), ...(Array.isArray(job) ? job.map((r) => r?.variables) : [])];
    bad(vars.some((v) => v && /CI_COMMIT_(TAG|REF_NAME)/.test(JSON.stringify(v))), `${name} is handed the version`);
  }

  bad(input('container-image', 'build-othala').promote_later !== true, 'build-othala moves :latest itself');
  const promoteStage = ci.stages.indexOf(input('container-promote').stage);
  for (const name of GATES) {
    const job = ci[name];
    const rule = onTag(name);
    bad(!rule || rule.when || rule.allow_failure || job.when || job.allow_failure, `${name} can be skipped or ignored on a tag`);
    bad(stage(name) < 0 || stage(name) >= promoteStage, `${name} is not in a stage before promote-image`);
  }
  bad(ci['promote-image'].needs !== undefined, 'promote-image has a needs list, so it no longer waits on every earlier stage');
  bad(ci['promote-image'].when || ci['promote-image'].allow_failure, 'promote-image can be ignored');

  const last = ci['publish-version'];
  bad(!needsOf(last).some((n) => n.job === 'promote-image' && !n.optional), 'publish-version does not wait on promote-image');
  bad(!needsOf(last).some((n) => n.job === 'build-othala' && n.artifacts !== false && !n.optional), 'publish-version does not get the built digest');
  bad(last.when || last.allow_failure || rules('publish-version').some((r) => r.when || r.allow_failure), 'publish-version runs whatever failed before it');
  bad(!onTag('version-unpublished') || ci['version-unpublished'].allow_failure || stage('version-unpublished') >= promoteStage, 'a published version does not stop the pipeline');
  for (const name of AFTER) bad(!needsOf(ci[name]).some((n) => n.job === 'publish-version'), `${name} does not wait on the version tag`);
  return found;
}

test('no version tag before e2e, e2e-upgrade and scan-image pass', () => assert.deepEqual(problems(load()), []));

const broken = {
  'the build pushes the version, as before': [(ci) => (ci['.heavy-image-rules'][0].variables.VERSION = '$CI_COMMIT_TAG'), 'build-othala does not push the candidate tag'],
  'e2e pulls the version': [(ci) => (ci.e2e.rules[0].variables.AUTH_VERSION = '$CI_COMMIT_TAG'), 'e2e does not test the candidate tag'],
  'another job is handed the version': [(ci) => (ci['check-boot'].variables = { VERSION: '$CI_COMMIT_TAG' }), 'check-boot is handed the version'],
  'e2e-upgrade may fail': [(ci) => (ci['e2e-upgrade'].allow_failure = true), 'e2e-upgrade can be skipped or ignored on a tag'],
  'scan-image is manual': [(ci) => (ci['scan-image'].when = 'manual'), 'scan-image can be skipped or ignored on a tag'],
  'e2e has no tag rule': [(ci) => ci.e2e.rules.shift(), 'e2e can be skipped or ignored on a tag'],
  'e2e runs beside promote-image': [(ci) => (ci.e2e.stage = 'package'), 'e2e is not in a stage before promote-image'],
  'promote-image waits only on the build': [(ci) => (ci['promote-image'].needs = ['build-othala']), 'promote-image has a needs list, so it no longer waits on every earlier stage'],
  'publish-version waits only on the build': [(ci) => ci['publish-version'].needs.pop(), 'publish-version does not wait on promote-image'],
  'publish-version always runs': [(ci) => (ci['publish-version'].rules[0].when = 'always'), 'publish-version runs whatever failed before it'],
  'the release does not wait': [(ci) => ci['create-release'].needs.pop(), 'create-release does not wait on the version tag'],
  'a published version is built again': [(ci) => (ci['version-unpublished'].allow_failure = true), 'a published version does not stop the pipeline'],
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
