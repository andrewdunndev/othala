// Invariant: with the OTHALA_OTLP_TLS_* paths set, spans leave only over mutual TLS (client leaf presented, collector
// verified against that CA and its host name), redacted, and a rotated leaf is picked up without a restart; a bad
// certificate loses spans, never the portal. Each case runs the bootstrap in a child process against a local collector.

import { afterAll, beforeAll, describe, test, vi } from 'vitest';
import assert from 'node:assert/strict';
import { execFileSync, spawn } from 'node:child_process';
import { X509Certificate } from 'node:crypto';
import { copyFileSync, mkdtempSync, mkdirSync, readFileSync, rmSync } from 'node:fs';
import https from 'node:https';
import net from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createInterface } from 'node:readline';
import { fileURLToPath } from 'node:url';
import { gunzipSync } from 'node:zlib';
import { ReloadingExporter } from '../src/server/otel.mjs';

const OTEL = fileURLToPath(new URL('../src/server/otel.mjs', import.meta.url));
const PORTAL = fileURLToPath(new URL('..', import.meta.url));

// ── Throwaway PKI, generated per run; a missing openssl fails the suite ──

let dir;
const removeDir = () => dir && rmSync(dir, { recursive: true, force: true });
const pem = (name) => join(dir, name);

function certificate(name, issuer, ...extensions) {
  execFileSync(
    'openssl',
    [
      'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-noenc', '-days', '2',
      '-subj', `/CN=${name}`, '-keyout', pem(`${name}.key`), '-out', pem(`${name}.crt`),
      ...(issuer ? ['-CA', pem(`${issuer}.crt`), '-CAkey', pem(`${issuer}.key`)] : []),
      ...['basicConstraints=critical,CA:' + (issuer ? 'FALSE' : 'TRUE'), ...extensions].flatMap((e) => ['-addext', e]),
    ],
    { stdio: 'pipe' },
  );
}

beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), 'othala-otel-mtls-'));
  process.once('exit', removeDir);
  certificate('ca');
  certificate('other-ca');
  certificate('collector', 'ca', 'subjectAltName=DNS:localhost');
  certificate('impostor', 'other-ca', 'subjectAltName=DNS:localhost');
  certificate('leaf-1', 'ca');
  certificate('leaf-2', 'ca');
  certificate('foreign-leaf', 'other-ca');
});
afterAll(removeDir);

const fingerprint = (leaf) => new X509Certificate(readFileSync(pem(`${leaf}.crt`))).fingerprint256;

/** A tls/ directory as a deployment mounts it, holding `leaf` (none: empty). */
function mount(name, leaf) {
  mkdirSync(pem(name));
  const files = { ca: pem(`${name}/root_ca.crt`), cert: pem(`${name}/leaf.crt`), key: pem(`${name}/leaf.key`) };
  if (leaf) install(files, leaf);
  return files;
}
function install(files, leaf, parts = ['ca', 'cert', 'key']) {
  const from = { ca: 'ca.crt', cert: `${leaf}.crt`, key: `${leaf}.key` };
  for (const part of parts) copyFileSync(pem(from[part]), files[part]);
}

// ── Collector and portal stand-in ──

async function collector(identity = 'collector') {
  const requests = [];
  let refused = 0;
  const server = https.createServer(
    {
      ca: readFileSync(pem('ca.crt')),
      cert: readFileSync(pem(`${identity}.crt`)),
      key: readFileSync(pem(`${identity}.key`)),
      requestCert: true,
      rejectUnauthorized: true,
    },
    async (req, res) => {
      const { subject, fingerprint256 } = req.socket.getPeerCertificate();
      const { servername } = req.socket;
      const raw = Buffer.concat(await Array.fromAsync(req));
      const body = (req.headers['content-encoding'] === 'gzip' ? gunzipSync(raw) : raw).toString();
      requests.push({ url: req.url, subject: subject.CN, fingerprint256, servername, headers: req.headers, body });
      res.end('{}');
    },
  );
  server.on('tlsClientError', () => (refused += 1));
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  return {
    requests,
    refused: () => refused,
    port: server.address().port,
    close: () => {
      server.close();
      server.closeAllConnections();
    },
  };
}

// /auth/login calls an admin and a non-admin path over node:http, which the instrumentation patches; /flush exports what is queued.
const CHILD = `(async () => {
  let clock = 0;
  if (process.env.TEST_OTLP) {
    const { startTelemetry } = await import(process.env.TEST_OTEL);
    startTelemetry(JSON.parse(process.env.TEST_OTLP), null, () => clock);
  }
  const http = require('node:http');
  const { trace } = require('@opentelemetry/api');
  const get = (path) => new Promise((resolve, reject) => {
    http.get({ host: '127.0.0.1', port: server.address().port, path }, (r) => r.resume().on('end', resolve)).on('error', reject);
  });
  const server = http.createServer(async (req, res) => {
    const { pathname, searchParams } = new URL(req.url, 'http://child');
    if (pathname === '/flush') {
      clock = Number(searchParams.get('clock'));
      return res.end(await trace.getTracerProvider().getDelegate().forceFlush().then(() => 'delivered', () => 'lost'));
    }
    if (pathname === '/auth/login') {
      await get('/admin/identities/LEAK-admin');
      await get('/inner?code=LEAK-code');
    }
    res.end('ok');
  }).listen(0, '127.0.0.1', () => console.log(server.address().port));
})();`;

/** Run the bootstrap in a child: by --import as the image does, or with an injected clock. */
async function portal(files, endpoint, { clock = false, env = {} } = {}) {
  const otlp = {
    OTHALA_OTLP_ENDPOINT: endpoint,
    OTHALA_OTLP_TLS_CA: files.ca,
    OTHALA_OTLP_TLS_CERT: files.cert,
    OTHALA_OTLP_TLS_KEY: files.key,
    OTHALA_OTLP_HOST_NAME: 'host-a',
  };
  const child = spawn(process.execPath, [...(clock ? [] : ['--import', OTEL]), '-e', CHILD], {
    cwd: PORTAL,
    env: { ...process.env, ...env, ...(clock ? { TEST_OTEL: OTEL, TEST_OTLP: JSON.stringify(otlp) } : otlp) },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  const stderr = [];
  createInterface({ input: child.stderr }).on('line', (line) => stderr.push(line));
  const exited = new Promise((resolve) => child.once('exit', (code, signal) => resolve({ code, signal })));
  const port = await Promise.race([
    new Promise((resolve) => createInterface({ input: child.stdout }).once('line', resolve)),
    exited.then(() => assert.fail(`child exited: ${stderr.join('\n')}`)),
  ]);
  const get = async (path, flags, headers = {}) => {
    const traceparent = `00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-${flags}`;
    const res = await fetch(`http://127.0.0.1:${port}${path}`, { headers: { traceparent, ...headers } })
      .catch((err) => assert.fail(`the portal does not answer: ${err.cause?.code ?? err}`));
    return `${res.status} ${await res.text()}`;
  };
  return {
    child,
    exited,
    stderr,
    // The start-up line names the mode; every later line is a problem.
    problems: () => stderr.filter((line) => !line.startsWith('[portal:otel] enabled ') && !line.includes('unset) — no spans')),
    signIn: () => get('/auth/login?login_challenge=LEAK-login&keep=1', '01', { cookie: 'session=LEAK-cookie', authorization: 'Bearer LEAK-bearer' }),
    flush: (at = 0) => get(`/flush?clock=${at}`, '00'),
    async deliver(at) {
      assert.equal(await this.signIn(), '200 ok');
      return this.flush(at);
    },
    stop: () => child.kill('SIGKILL'),
  };
}

const spansOf = (request) =>
  JSON.parse(request.body).resourceSpans.flatMap((r) => r.scopeSpans).flatMap((s) => s.spans)
    .map(({ attributes }) => Object.fromEntries(attributes.map((a) => [a.key, a.value.stringValue])));

/** The child's stderr is a pipe of its own, so its lines can trail the HTTP answer. */
const reported = (app, lines) => vi.waitFor(() => assert.deepEqual(app.problems(), lines));

/** Set up a collector and a portal, run `body`, and always stop both. */
async function scenario(files, options, body) {
  const server = await collector(options.identity);
  let app;
  try {
    app = await portal(files, `${options.host ?? 'localhost'}:${server.port}`, options);
    await body(app, server);
  } finally {
    app?.stop();
    server.close();
  }
}

describe.concurrent('export over mutual TLS', { timeout: 30_000 }, () => {
  test('spans arrive redacted, gzipped and attributed, with the client leaf and SNI of the endpoint host', () =>
    scenario(mount('deliver', 'leaf-1'), {}, async (app, server) => {
      assert.equal(await app.deliver(), '200 delivered');
      assert.equal(server.requests.length, 1);
      const [request] = server.requests;
      assert.equal(request.url, '/v1/traces');
      assert.equal(request.subject, 'leaf-1');
      assert.equal(request.fingerprint256, fingerprint('leaf-1'));
      assert.equal(request.servername, 'localhost');
      assert.equal(request.headers['content-encoding'], 'gzip');
      const resource = JSON.parse(request.body).resourceSpans[0].resource.attributes;
      assert.deepEqual(Object.fromEntries(resource.map((a) => [a.key, a.value.stringValue])), {
        'service.name': 'othala-portal',
        'deployment.environment': 'production',
        'host.name': 'host-a',
      });
      const seen = spansOf(request).map((a) => a['url.full']?.replace(/:\d+/, '') ?? `${a['url.path']}?${a['url.query']}`);
      assert.deepEqual(seen.sort(), [
        '/auth/login?login_challenge=[REDACTED]&keep=1',
        '/inner?code=[REDACTED]',
        'http://127.0.0.1/inner?code=[REDACTED]',
      ]);
      assert.ok(!request.body.includes('LEAK'), 'a canary left the process');
      assert.ok(!request.body.includes('/admin'), 'an admin span left the process');
      await reported(app, []);
    }));

  test('OTEL_EXPORTER_OTLP_* cannot redirect the export, change its identity or add a header', () => {
    const env = {};
    for (const signal of ['', 'TRACES_']) {
      Object.assign(env, {
        [`OTEL_EXPORTER_OTLP_${signal}ENDPOINT`]: 'http://127.0.0.1:1',
        [`OTEL_EXPORTER_OTLP_${signal}HEADERS`]: 'x-from-env=1',
        [`OTEL_EXPORTER_OTLP_${signal}COMPRESSION`]: 'none',
        [`OTEL_EXPORTER_OTLP_${signal}TIMEOUT`]: '1',
        [`OTEL_EXPORTER_OTLP_${signal}CERTIFICATE`]: pem('other-ca.crt'),
        [`OTEL_EXPORTER_OTLP_${signal}CLIENT_CERTIFICATE`]: pem('foreign-leaf.crt'),
        [`OTEL_EXPORTER_OTLP_${signal}CLIENT_KEY`]: pem('foreign-leaf.key'),
      });
    }
    return scenario(mount('otel-env', 'leaf-1'), { env }, async (app, server) => {
      assert.equal(await app.deliver(), '200 delivered');
      const [{ subject, headers }] = server.requests;
      assert.equal(subject, 'leaf-1');
      assert.equal(headers['content-encoding'], 'gzip');
      assert.equal(headers['x-from-env'], undefined);
    });
  });

  test('a leaf from another CA: the collector refuses it, the portal reports the loss and stays up', () => {
    const files = mount('foreign', 'foreign-leaf');
    return scenario(files, {}, async (app, server) => {
      assert.equal(await app.deliver(), '200 lost');
      assert.ok(server.refused() > 0, 'the collector saw no refused handshake');
      assert.deepEqual(server.requests, []);
      await vi.waitFor(() => assert.equal(app.problems().length, 1, app.problems().join('\n')));
      assert.match(app.problems()[0], /^\[portal:otel\] export failed \((ECONNRESET|EPIPE|ERR_SSL_\w+)\), spans dropped since the last report: 3$/);
      assert.equal(await app.signIn(), '200 ok');
      assert.equal(app.child.exitCode, null);
    });
  });

  test.each([
    ['signed by another CA', { identity: 'impostor' }, 'UNABLE_TO_VERIFY_LEAF_SIGNATURE'],
    ['for another host name', { host: '127.0.0.1' }, 'ERR_TLS_CERT_ALTNAME_INVALID'],
  ])('a collector certificate %s: the portal sends nothing and stays up', (name, options, code) =>
    scenario(mount(name.replaceAll(' ', '-'), 'leaf-1'), options, async (app, server) => {
      assert.equal(await app.deliver(), '200 lost');
      assert.deepEqual(server.requests, []);
      await reported(app, [`[portal:otel] export failed (${code}), spans dropped since the last report: 3`]);
      assert.equal(await app.signIn(), '200 ok');
    }));

  test.each([
    ['signed by another CA', { identity: 'impostor' }, 'UNABLE_TO_VERIFY_LEAF_SIGNATURE'],
    ['for another host name', { host: '127.0.0.1' }, 'ERR_TLS_CERT_ALTNAME_INVALID'],
  ])('NODE_TLS_REJECT_UNAUTHORIZED=0 does not admit a collector certificate %s', (name, options, code) =>
    scenario(mount(`env-${name.replaceAll(' ', '-')}`, 'leaf-1'), { ...options, env: { NODE_TLS_REJECT_UNAUTHORIZED: '0' } }, async (app, server) => {
      assert.equal(await app.deliver(), '200 lost');
      assert.deepEqual(server.requests, []);
      await vi.waitFor(() => assert.ok(app.stderr.includes(`[portal:otel] export failed (${code}), spans dropped since the last report: 3`), app.stderr.join('\n')));
    }));
});

describe.concurrent('certificate reload', { timeout: 30_000 }, () => {
  test('a rotated leaf is presented after the check interval, not before', () => {
    const files = mount('rotate', 'leaf-1');
    return scenario(files, { clock: true }, async (app, server) => {
      assert.equal(await app.deliver(0), '200 delivered');
      install(files, 'leaf-2');
      assert.equal(await app.deliver(59_999), '200 delivered');
      assert.equal(await app.deliver(60_000), '200 delivered');
      assert.deepEqual(server.requests.map((r) => r.fingerprint256), ['leaf-1', 'leaf-1', 'leaf-2'].map(fingerprint));
      await reported(app, []);
    });
  });

  test('a key that does not match the certificate keeps the first leaf until the pair is complete', () => {
    const files = mount('mismatch', 'leaf-1');
    return scenario(files, { clock: true }, async (app, server) => {
      assert.equal(await app.deliver(0), '200 delivered');
      install(files, 'leaf-2', ['cert']);
      assert.equal(await app.deliver(60_000), '200 delivered');
      install(files, 'leaf-2', ['key']);
      assert.equal(await app.deliver(120_000), '200 delivered');
      assert.deepEqual(server.requests.map((r) => r.fingerprint256), ['leaf-1', 'leaf-1', 'leaf-2'].map(fingerprint));
      await reported(app, [
        '[portal:otel] TLS files not loaded (ERR_OSSL_X509_KEY_VALUES_MISMATCH), keeping the current certificate',
      ]);
    });
  });

  test('files missing at startup: the portal serves, then exports once they are good', () => {
    const files = mount('late');
    return scenario(files, { clock: true }, async (app, server) => {
      assert.equal(await app.deliver(0), '200 lost');
      install(files, 'leaf-1');
      assert.equal(await app.deliver(59_999), '200 lost');
      assert.equal(await app.deliver(60_000), '200 delivered');
      assert.deepEqual(server.requests.map((r) => r.subject), ['leaf-1']);
      await reported(app, [
        '[portal:otel] TLS files not loaded (ENOENT OTHALA_OTLP_TLS_CA), no spans exported until they load',
        '[portal:otel] export failed (TLS files not loaded), spans dropped since the last report: 3',
      ]);
    });
  });

  test('a key pasted in place of its path: one line names the variable, none holds the key', () => {
    const key = readFileSync(pem('leaf-1.key'), 'utf8');
    const body = key.split('\n').filter((line) => line && !line.startsWith('-----'));
    assert.ok(body.length > 0, 'the generated key has no body');
    return scenario({ ...mount('pasted', 'leaf-1'), key }, {}, async (app) => {
      assert.equal(await app.signIn(), '200 ok');
      // Leaking lines are replaced, so that a failure here does not print the key either.
      const masked = () => app.stderr.map((line) => (body.some((part) => line.includes(part)) ? '<key material>' : line));
      await vi.waitFor(() => assert.deepEqual(masked().filter((line) => !line.startsWith('[portal:otel] enabled ')), [
        '[portal:otel] TLS files not loaded (ENOENT OTHALA_OTLP_TLS_KEY), no spans exported until they load',
      ]));
    });
  });
});

describe('ReloadingExporter', () => {
  const OK = { code: 0 };
  const failed = (code) => ({ code: 1, error: Object.assign(new Error('x'), { code }) });

  /** A ReloadingExporter over scripted inner exporters; `built` lists them in order. */
  function scripted(files) {
    const state = { clock: 0, next: OK, built: [] };
    const build = () => {
      const inner = { calls: [], settle: null };
      inner.export = (_, done) => done(state.next);
      inner.forceFlush = () => new Promise((resolve) => { inner.calls.push('forceFlush'); inner.settle = resolve; });
      inner.shutdown = async () => void inner.calls.push('shutdown');
      state.built.push(inner);
      return inner;
    };
    state.exporter = new ReloadingExporter(files, build, () => state.clock);
    state.send = () => {
      let seen;
      state.exporter.export([], (result) => (seen = result));
      return seen;
    };
    return state;
  }

  test('a TLS failure rebuilds once until an export succeeds; other failures never do', () => {
    const s = scripted(mount('failures', 'leaf-1'));
    const after = (result) => {
      s.next = result;
      assert.equal(s.send(), result);
      return s.built.length;
    };
    assert.equal(after(failed('ECONNREFUSED')), 1);
    assert.equal(after(failed(503)), 1);
    assert.equal(after(failed('ERR_SSL_TLSV1_ALERT_CERTIFICATE_EXPIRED')), 2);
    assert.equal(after(failed('ERR_SSL_TLSV1_ALERT_CERTIFICATE_EXPIRED')), 2);
    assert.equal(after(OK), 2);
    assert.equal(after(failed('ECONNRESET')), 3);
  });

  test('the replaced exporter is shut down only after its in-flight export settles', async () => {
    const files = mount('retire', 'leaf-1');
    const s = scripted(files);
    install(files, 'leaf-2');
    s.clock = 60_000;
    s.send();
    assert.equal(s.built.length, 2);
    assert.deepEqual(s.built[0].calls, ['forceFlush']);
    s.built[0].settle();
    await vi.waitFor(() => assert.deepEqual(s.built[0].calls, ['forceFlush', 'shutdown']));
    await s.exporter.shutdown();
    assert.deepEqual(s.built[1].calls, ['shutdown']);
    assert.equal(s.send().code, 1, 'an export after shutdown must fail');
  });

  test('a CA file without a certificate is refused, and an inner exporter that throws fails the export', () => {
    const files = mount('broken', 'leaf-1');
    const s = scripted(files);
    copyFileSync(pem('leaf-1.key'), files.ca);
    s.clock = 60_000;
    const stderr = vi.spyOn(process.stderr, 'write').mockReturnValue(true);
    try {
      assert.equal(s.send(), OK);
      assert.deepEqual(stderr.mock.calls, [
        ['[portal:otel] TLS files not loaded (ERR_OSSL_PEM_NO_START_LINE), keeping the current certificate\n'],
      ]);
    } finally {
      stderr.mockRestore();
    }
    assert.equal(s.built.length, 1);
    const error = new Error('inner');
    s.built[0].export = () => { throw error; };
    assert.deepEqual(s.send(), { code: 1, error });
  });
});

describe.concurrent('SIGTERM in TLS mode', { timeout: 15_000 }, () => {
  /** Exit status and milliseconds from SIGTERM to exit, with a span queued. */
  async function sigterm(files, endpoint) {
    const app = await portal(files, endpoint);
    try {
      assert.equal(await app.signIn(), '200 ok');
      const sent = Date.now();
      app.child.kill('SIGTERM');
      const status = await Promise.race([app.exited, new Promise((r) => setTimeout(() => r('timeout'), 8000))]);
      return { status, ms: Date.now() - sent };
    } finally {
      app.stop();
    }
  }

  test('a dead collector: exits 143 within the bound', async () => {
    const { status, ms } = await sigterm(mount('dead', 'leaf-1'), 'localhost:1');
    assert.deepEqual(status, { code: 143, signal: null });
    assert.ok(ms < 4500, `${ms} ms`);
  });

  test('a collector that accepts and never answers the handshake: exits 143 within the bound', async () => {
    const sockets = [];
    const stall = net.createServer((socket) => sockets.push(socket)).listen(0, '127.0.0.1');
    await new Promise((r) => stall.once('listening', r));
    try {
      const { status, ms } = await sigterm(mount('stalled', 'leaf-1'), `localhost:${stall.address().port}`);
      assert.deepEqual(status, { code: 143, signal: null });
      assert.ok(ms < 4500, `${ms} ms`);
      assert.equal(sockets.length, 1, 'the final batch was not attempted');
    } finally {
      for (const socket of sockets) socket.destroy();
      stall.close();
    }
  });
});
