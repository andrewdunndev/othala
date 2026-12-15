// Invariant: an inbound W3C traceparent continues through the portal's tracing bootstrap (context manager + propagator wired).

import { test } from 'vitest';
import assert from 'node:assert/strict';
import { ROOT_CONTEXT, SpanKind, TraceFlags, context, trace } from '@opentelemetry/api';
import { createRequire } from 'node:module';
import { startTelemetry } from '../src/server/otel.mjs';

const TRACE_ID = '4bf92f3577b34da6a3ce929d0e0e4736';
const PARENT_ID = '00f067aa0ba902b7';

// In-memory exporter (InMemorySpanExporter would do, but reading it needs no flush ordering here).
const spans = [];
const exporter = {
  export: (batch, done) => {
    spans.push(...batch);
    done({ code: 0 });
  },
  shutdown: () => Promise.resolve(),
};
const telemetry = startTelemetry({ OTHALA_OTLP_ENDPOINT: 'unused:4318' }, exporter);
// Required after startTelemetry so the instrumentation patches the module the server below uses.
const http = createRequire(import.meta.url)('node:http');

test('inbound traceparent: server spans continue the caller trace', async () => {
  assert.ok(telemetry, 'telemetry did not start');
  const server = http.createServer((req, res) => {
    if (req.url === '/inner') return res.end('inner');
    // A child span source inside the request: an outbound call made while serving it.
    const out = http.request({ port: server.address().port, path: '/inner', method: 'GET' }, (r) => {
      r.resume();
      r.on('end', () => res.end('ok'));
    });
    out.end();
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  // The caller's span context is an inbound remote parent: the client span below is its child, and the propagator
  // carries the trace to the server as a traceparent header.
  const remote = trace.setSpanContext(ROOT_CONTEXT, {
    traceId: TRACE_ID,
    spanId: PARENT_ID,
    traceFlags: TraceFlags.SAMPLED,
    isRemote: true,
  });
  const body = await context.with(
    remote,
    () =>
      new Promise((resolve, reject) => {
        const req = http.request({ port: server.address().port, path: '/outer' }, (res) => {
          let buf = '';
          res.on('data', (d) => (buf += d));
          res.on('end', () => resolve(`${res.statusCode} ${buf}`));
        });
        req.on('error', reject);
        req.end();
      }),
  );
  assert.equal(body, '200 ok');
  await telemetry.forceFlush();
  server.close();
  const serverTraceIds = spans.filter((x) => x.kind === SpanKind.SERVER).map((x) => x.spanContext().traceId);
  assert.deepEqual(serverTraceIds, [TRACE_ID, TRACE_ID], 'both server spans continue the inbound traceparent');
  // outer client, outer server, inner client, inner server: the count NodeSDK produced on main.
  assert.equal(spans.length, 4, `span count: ${spans.map((x) => x.name).join(',')}`);
  assert.deepEqual([...new Set(spans.map((x) => x.spanContext().traceId))], [TRACE_ID], 'every span continues the caller trace');
});
