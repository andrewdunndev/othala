// Invariant: the production redactor (makeRedactor over RULES) removes every sensitive value and leaves the rest intact,
// and every rule in the table is load-bearing: removing it leaks exactly the canaries it guards.

import { test } from 'vitest';
import assert from 'node:assert/strict';
import { isAdminSpan, makeRedactor, RedactingSpanProcessor, RULES } from '../src/server/otel.mjs';

const REDACTED = '[REDACTED]';
const redactAttributes = makeRedactor(RULES);
const through = (key) => (value) => {
  const attributes = { [key]: value };
  redactAttributes(attributes);
  return attributes[key];
};
const scrubUrl = through('url.full');
const scrubQuery = through('url.query');

test('scrubUrl redacts every sensitive value in a ?-bearing http.url', () => {
  const url =
    'https://auth.example.test/auth/login?token=t1&code=c1&state=s1' +
    '&login_challenge=lc1&consent_challenge=cc1&logout_challenge=gc1&flow=f1';
  const out = scrubUrl(url);
  for (const k of [
    'token',
    'code',
    'state',
    'login_challenge',
    'consent_challenge',
    'logout_challenge',
    'flow',
  ]) {
    assert.match(out, new RegExp(`${k}=\\[REDACTED\\]`), `${k} not redacted`);
  }
  assert.ok(out.startsWith('https://auth.example.test/auth/login?'));
  for (const v of ['t1', 'c1', 's1', 'lc1', 'cc1', 'gc1', 'f1']) {
    assert.equal(out.includes(`=${v}`), false, `raw value ${v} leaked`);
  }
});

test('scrubUrl preserves non-sensitive params and a relative http.target shape', () => {
  const out = scrubUrl('/auth/login?token=secret&next=/dashboard&foo=bar');
  assert.match(out, /token=\[REDACTED\]/);
  assert.match(out, /next=\/dashboard/);
  assert.match(out, /foo=bar/);
  assert.ok(out.startsWith('/auth/login?'));
});

test('scrubUrl preserves path and trailing fragment verbatim', () => {
  const out = scrubUrl('/oauth2/consent?consent_challenge=abc&ok=1#section-2');
  assert.match(out, /consent_challenge=\[REDACTED\]/);
  assert.match(out, /ok=1/);
  assert.ok(out.endsWith('#section-2'), 'fragment not preserved');
  assert.ok(out.startsWith('/oauth2/consent?'));
});

test('scrubUrl returns a ?-less string unchanged', () => {
  assert.equal(scrubUrl('/auth/login'), '/auth/login');
  assert.equal(scrubUrl(''), '');
  assert.equal(scrubUrl(undefined), undefined);
});

test('scrubQuery scrubs a bare query string (no leading ?)', () => {
  const out = scrubQuery('token=abc&foo=bar');
  assert.match(out, /token=\[REDACTED\]/);
  assert.match(out, /foo=bar/);
  assert.equal(out.includes('abc'), false, 'raw token leaked');
});

test('scrubQuery is case-insensitive on the key and keeps bare flags', () => {
  assert.match(scrubQuery('TOKEN=abc'), /TOKEN=\[REDACTED\]/);
  assert.equal(scrubQuery('debug&foo=bar'), 'debug&foo=bar');
});

test('isAdminSpan is true for /admin/ targets and absolute admin URLs', () => {
  assert.equal(isAdminSpan({ 'http.target': '/admin/' }), true);
  assert.equal(isAdminSpan({ 'http.target': '/admin/profile-gate' }), true);
  assert.equal(isAdminSpan({ 'http.route': '/admin/recovery-gate' }), true);
  assert.equal(
    isAdminSpan({ 'http.url': 'https://host/admin/profile-gate' }),
    true,
  );
});

test('isAdminSpan is false for non-admin routes and empty/missing attrs', () => {
  assert.equal(isAdminSpan({ 'http.target': '/auth/login' }), false);
  assert.equal(isAdminSpan({ 'url.path': '/' }), false);
  assert.equal(isAdminSpan({}), false);
  assert.equal(isAdminSpan(null), false);
});

test('redactAttributes redacts sensitive request/response header attrs', () => {
  const attrs = {
    'http.request.header.cookie': 'ory_kratos_session=abc',
    'http.request.header.authorization': 'Bearer xyz',
    'http.request.header.x-csrf-token': 'csrf123',
    'http.response.header.set-cookie': 'ory_kratos_session=def; Path=/',
    'http.request.header.accept': 'text/html',
  };
  redactAttributes(attrs);
  assert.equal(attrs['http.request.header.cookie'], REDACTED);
  assert.equal(attrs['http.request.header.authorization'], REDACTED);
  assert.equal(attrs['http.request.header.x-csrf-token'], REDACTED);
  assert.equal(attrs['http.response.header.set-cookie'], REDACTED);
  assert.equal(attrs['http.request.header.accept'], 'text/html');
});

test('redactAttributes redacts ARRAY-valued sensitive headers (set-cookie)', () => {
  const attrs = {
    'http.response.header.set-cookie': ['a=1; Path=/', 'b=2; HttpOnly'],
    'http.request.header.cookie': ['v'],
  };
  redactAttributes(attrs);
  assert.equal(attrs['http.response.header.set-cookie'], REDACTED);
  assert.equal(attrs['http.request.header.cookie'], REDACTED);
});

test('redactAttributes scrubs ?-bearing url attrs and the bare url.query', () => {
  const attrs = {
    'http.url': 'https://host/auth/login?token=t&foo=bar',
    'http.target': '/oauth2/consent?consent_challenge=cc&ok=1',
    'url.full': 'https://host/x?code=c',
    'url.query': 'flow=f&keep=1', // BARE — no leading '?'
  };
  redactAttributes(attrs);
  assert.match(attrs['http.url'], /token=\[REDACTED\]/);
  assert.match(attrs['http.url'], /foo=bar/);
  assert.match(attrs['http.target'], /consent_challenge=\[REDACTED\]/);
  assert.match(attrs['url.full'], /code=\[REDACTED\]/);
  assert.match(attrs['url.query'], /flow=\[REDACTED\]/);
  assert.match(attrs['url.query'], /keep=1/);
  assert.equal(attrs['url.query'].includes('=f&'), false, 'raw flow leaked');
});

function fakeDelegate() {
  const calls = { onStart: [], onEnd: [], forceFlush: 0, shutdown: 0 };
  return {
    calls,
    onStart(span, ctx) {
      calls.onStart.push([span, ctx]);
    },
    onEnd(span) {
      calls.onEnd.push(span);
    },
    forceFlush() {
      calls.forceFlush += 1;
      return Promise.resolve();
    },
    shutdown() {
      calls.shutdown += 1;
      return Promise.resolve();
    },
  };
}

test('RedactingSpanProcessor DROPS an admin span (delegate.onEnd not called)', () => {
  const delegate = fakeDelegate();
  const proc = new RedactingSpanProcessor(delegate, redactAttributes);
  proc.onEnd({ attributes: { 'http.target': '/admin/profile-gate' } });
  assert.equal(delegate.calls.onEnd.length, 0, 'admin span was forwarded');
});

test('RedactingSpanProcessor forwards a non-admin span ONCE with scrubbed attrs', () => {
  const delegate = fakeDelegate();
  const proc = new RedactingSpanProcessor(delegate, redactAttributes);
  const span = {
    attributes: {
      'http.target': '/auth/login?token=secret&foo=bar',
      'http.request.header.cookie': 'ory_kratos_session=abc',
    },
  };
  proc.onEnd(span);
  assert.equal(delegate.calls.onEnd.length, 1, 'non-admin span not forwarded once');
  const forwarded = delegate.calls.onEnd[0];
  assert.strictEqual(forwarded, span, 'forwarded a different span object');
  assert.match(forwarded.attributes['http.target'], /token=\[REDACTED\]/);
  assert.match(forwarded.attributes['http.target'], /foo=bar/);
  assert.equal(forwarded.attributes['http.request.header.cookie'], REDACTED);
});

test('scrubUrl redacts return_to including nested challenge ids', () => {
  const nested = encodeURIComponent('/oauth2/auth?login_challenge=abc123&x=1');
  const out = scrubUrl(`/auth/login?return_to=${nested}&foo=bar`);
  assert.match(out, /return_to=\[REDACTED\]/);
  assert.equal(out.includes('abc123'), false);
  assert.match(out, /foo=bar/);
});

test('scrubQuery redacts return_to carrying a consent challenge', () => {
  const nested = encodeURIComponent('/consent?consent_challenge=zzz999');
  const out = scrubQuery(`return_to=${nested}`);
  assert.equal(out, 'return_to=[REDACTED]');
});

// ── Every rule is load-bearing ──

// canary → where it sits and the rules that guard it. A query canary needs both its param rule and its attribute rule.
const param = (name) => ({ attributes: { 'url.full': `https://h/x?${name}=LEAK(param ${name})&keep=1` }, guards: [`query-param:${name}`, 'url-attr:url.full'] });
const urlAttr = (key) => ({ attributes: { [key]: `${key === 'url.query' ? '' : '/x?'}token=LEAK(attr ${key})` }, guards: ['query-param:token', `url-attr:${key}`] });
const header = (key, suffix, wrap = (v) => v) => ({ attributes: { [key]: wrap(`LEAK(header ${key})`) }, guards: [`header:${suffix}`] });
const CANARIES = {
  'LEAK(admin server)': { attributes: { 'url.path': '/admin/LEAK(admin server)' }, guards: ['drop-admin'] },
  'LEAK(admin client)': { attributes: { 'url.full': 'http://kratos:4434/admin/identities/LEAK(admin client)' }, guards: ['drop-admin'] },
  'LEAK(param token)': param('token'),
  'LEAK(param code)': param('code'),
  'LEAK(param state)': param('state'),
  'LEAK(param login_challenge)': param('login_challenge'),
  'LEAK(param consent_challenge)': param('consent_challenge'),
  'LEAK(param logout_challenge)': param('logout_challenge'),
  'LEAK(param device_challenge)': param('device_challenge'),
  'LEAK(param user_code)': param('user_code'),
  'LEAK(param flow)': param('flow'),
  'LEAK(param return_to)': param('return_to'),
  'LEAK(attr http.url)': urlAttr('http.url'),
  'LEAK(attr http.target)': urlAttr('http.target'),
  'LEAK(attr url.path)': urlAttr('url.path'),
  'LEAK(attr http.route)': urlAttr('http.route'),
  'LEAK(attr url.query)': urlAttr('url.query'),
  'LEAK(header http.request.header.cookie)': header('http.request.header.cookie', 'cookie', (v) => [v]),
  'LEAK(header http.response.header.set-cookie)': header('http.response.header.set-cookie', 'set-cookie', (v) => [v]),
  'LEAK(header http.request.header.authorization)': header('http.request.header.authorization', 'authorization'),
  'LEAK(header http.request.header.x-csrf-token)': header('http.request.header.x-csrf-token', 'x-csrf-token'),
  'LEAK(header http.response.header.x-csrf-token)': header('http.response.header.x-csrf-token', 'x-csrf-token'),
  'LEAK(db.statement)': { attributes: { 'db.statement': "SELECT 'LEAK(db.statement)'" }, guards: ['delete:db.statement'] },
  'LEAK(db.query.text)': { attributes: { 'db.query.text': "SELECT 'LEAK(db.query.text)'" }, guards: ['delete:db.query.text'] },
};

/** The canaries still present in what the processor forwards when redacting with `rules`. */
function leaks(rules, canaries = CANARIES) {
  const exported = [];
  const proc = new RedactingSpanProcessor({ onEnd: (span) => exported.push(span) }, makeRedactor(rules));
  for (const { attributes } of Object.values(canaries)) proc.onEnd({ attributes: structuredClone(attributes) });
  const text = JSON.stringify(exported);
  return Object.keys(canaries).filter((canary) => text.includes(canary));
}

test('the rule table is frozen and holds 23 distinct rules', () => {
  assert.ok(Object.isFrozen(RULES));
  assert.equal(RULES.length, 23, 'a new rule needs a canary below, then this count');
  assert.equal(new Set(RULES).size, 23);
});

test('no canary survives the production rules, and every canary is present without rules', () => {
  assert.deepEqual(leaks(RULES), []);
  assert.deepEqual(leaks([]), Object.keys(CANARIES));
});

test.each([...RULES])('without %s exactly its own canaries leak', (rule) => {
  const guarded = Object.keys(CANARIES).filter((canary) => CANARIES[canary].guards.includes(rule));
  assert.notDeepEqual(guarded, [], `${rule} guards no canary`);
  assert.deepEqual(leaks(RULES.filter((r) => r !== rule)), guarded);
});

test('a canary no rule guards is reported as a leak', () => {
  const unguarded = { 'LEAK(user agent)': { attributes: { 'user_agent.original': 'LEAK(user agent)' }, guards: [] } };
  assert.deepEqual(leaks(RULES, { ...CANARIES, ...unguarded }), ['LEAK(user agent)']);
});

test('makeRedactor refuses a rule of an unknown kind', () => {
  assert.throws(() => makeRedactor([...RULES, 'query-parm:token']), { message: 'unknown redaction rule query-parm:token' });
});
