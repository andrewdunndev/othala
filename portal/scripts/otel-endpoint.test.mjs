// Invariant: portal tracing is off unless OTHALA_OTLP_ENDPOINT is set, a partial TLS config turns it off instead of
// falling back to plaintext, and the OTEL_* inputs are not read.

import { test, vi } from 'vitest';
import assert from 'node:assert/strict';
import http from 'node:http';
import { gunzipSync } from 'node:zlib';
import { TracerProvider } from '@opentelemetry/sdk-trace';
import { otlpConfig, otlpExporter, startTelemetry } from '../src/server/otel.mjs';

const ENDPOINT = { OTHALA_OTLP_ENDPOINT: 'collector.example.com:4318' };
const CA = { OTHALA_OTLP_TLS_CA: '/tls/root_ca.crt' };
const CERT = { OTHALA_OTLP_TLS_CERT: '/tls/leaf.crt' };
const KEY = { OTHALA_OTLP_TLS_KEY: '/tls/leaf.key' };
const UNSET = 'OTHALA_OTLP_ENDPOINT unset';
const PARTIAL = 'set all of OTHALA_OTLP_TLS_CA, OTHALA_OTLP_TLS_CERT, OTHALA_OTLP_TLS_KEY or none';

test('off when OTHALA_OTLP_ENDPOINT is unset or blank, whatever else is set', () => {
  for (const env of [{}, { OTHALA_OTLP_ENDPOINT: '  ' }, { ...CA, ...CERT, ...KEY }, { OTEL_EXPORTER_OTLP_ENDPOINT: 'http://collector:4318' }]) {
    assert.deepEqual(otlpConfig(env), { off: UNSET });
  }
});

test('no TLS path: plaintext; blank paths count as unset', () => {
  const plaintext = { url: 'http://collector.example.com:4318/v1/traces', tls: null, hostName: null };
  assert.deepEqual(otlpConfig(ENDPOINT), plaintext);
  assert.deepEqual(otlpConfig({ ...ENDPOINT, OTHALA_OTLP_TLS_CA: '', OTHALA_OTLP_TLS_CERT: ' ', OTHALA_OTLP_TLS_KEY: '' }), plaintext);
});

test('all three TLS paths: https; the host name is passed through', () => {
  assert.deepEqual(otlpConfig({ ...ENDPOINT, ...CA, ...CERT, ...KEY, OTHALA_OTLP_HOST_NAME: 'host-a' }), {
    url: 'https://collector.example.com:4318/v1/traces',
    tls: { ca: '/tls/root_ca.crt', cert: '/tls/leaf.crt', key: '/tls/leaf.key' },
    hostName: 'host-a',
  });
});

test.each([
  ['CA', CA, 'OTHALA_OTLP_TLS_CERT and OTHALA_OTLP_TLS_KEY'],
  ['CERT', CERT, 'OTHALA_OTLP_TLS_CA and OTHALA_OTLP_TLS_KEY'],
  ['KEY', KEY, 'OTHALA_OTLP_TLS_CA and OTHALA_OTLP_TLS_CERT'],
  ['CA and CERT', { ...CA, ...CERT }, 'OTHALA_OTLP_TLS_KEY'],
  ['CA and KEY', { ...CA, ...KEY }, 'OTHALA_OTLP_TLS_CERT'],
  ['CERT and KEY', { ...CERT, ...KEY }, 'OTHALA_OTLP_TLS_CA'],
])('only %s set: tracing is off with one stderr line naming what is missing', (_, vars, missing) => {
  const env = { ...ENDPOINT, ...vars };
  assert.deepEqual(otlpConfig(env), { off: `${missing} unset; ${PARTIAL}` });
  const stderr = vi.spyOn(process.stderr, 'write').mockReturnValue(true);
  try {
    assert.equal(startTelemetry(env), null);
    assert.deepEqual(stderr.mock.calls, [[`[portal:otel] disabled (${missing} unset; ${PARTIAL}) — no spans exported\n`]]);
  } finally {
    stderr.mockRestore();
  }
});

test('startTelemetry: returns null without starting the SDK when the endpoint is unset', () => {
  assert.equal(startTelemetry({ OTEL_EXPORTER_OTLP_ENDPOINT: 'http://collector:4318' }), null);
});

test('OTEL_EXPORTER_OTLP_* in the environment changes nothing on the wire', async () => {
  const requests = [];
  const collector = http.createServer(async (req, res) => {
    const raw = Buffer.concat(await Array.fromAsync(req));
    const body = req.headers['content-encoding'] === 'gzip' ? gunzipSync(raw) : raw;
    requests.push({ url: req.url, headers: req.headers, spans: JSON.parse(body).resourceSpans.length });
    // Longer than the hostile timeout below.
    setTimeout(() => res.end('{}'), 50);
  });
  await new Promise((r) => collector.listen(0, '127.0.0.1', r));
  const spans = [];
  const provider = new TracerProvider({ spanProcessors: [{ onStart() {}, onEnd: (span) => spans.push(span) }] });
  provider.getTracer('test').startSpan('probe').end();
  const send = () =>
    new Promise((resolve) => otlpExporter(`http://127.0.0.1:${collector.address().port}/v1/traces`).export(spans, resolve));
  try {
    assert.deepEqual(await send(), { code: 0 });
    for (const signal of ['', 'TRACES_']) {
      vi.stubEnv(`OTEL_EXPORTER_OTLP_${signal}ENDPOINT`, 'http://127.0.0.1:1/other');
      vi.stubEnv(`OTEL_EXPORTER_OTLP_${signal}HEADERS`, 'x-from-env=1');
      vi.stubEnv(`OTEL_EXPORTER_OTLP_${signal}COMPRESSION`, 'none');
      vi.stubEnv(`OTEL_EXPORTER_OTLP_${signal}TIMEOUT`, '1');
    }
    assert.deepEqual(await send(), { code: 0 });
    assert.equal(process.env.OTEL_EXPORTER_OTLP_HEADERS, 'x-from-env=1', 'the environment itself was changed');
  } finally {
    vi.unstubAllEnvs();
    collector.close();
    collector.closeAllConnections();
  }
  assert.equal(requests.length, 2);
  assert.equal(requests[0].headers['content-encoding'], 'gzip');
  assert.deepEqual(requests[1], requests[0]);
});
