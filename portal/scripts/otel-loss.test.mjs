// Invariant: a lost batch is visible (at most one stderr line a minute, with the dropped-span count and no span or
// collector content), and the queue holds 4096 spans while an export is in flight.

import { test, vi } from 'vitest';
import assert from 'node:assert/strict';
import { ROOT_CONTEXT, TraceFlags, trace } from '@opentelemetry/api';
import { LossLoggingExporter, startTelemetry } from '../src/server/otel.mjs';

test('failed exports log at most one line a minute, counting every span dropped since the last line', () => {
  let clock = 0;
  let result;
  const exporter = new LossLoggingExporter({ export: (_, done) => done(result), shutdown: async () => {} }, () => clock);
  const lines = [];
  const stderr = vi.spyOn(process.stderr, 'write').mockImplementation((line) => lines.push(line));
  const send = (count, at, error) => {
    clock = at;
    result = error ? { code: 1, error } : { code: 0 };
    let seen;
    exporter.export(Array(count).fill({ name: 'LEAK(span)' }), (r) => (seen = r));
    assert.equal(seen, result, 'the processor must see the outcome');
  };
  const refused = Object.assign(new Error('LEAK(message)'), { code: 'ECONNREFUSED' });
  const rejected = Object.assign(new Error('LEAK(message)'), { code: 400, data: 'LEAK(response)' });
  try {
    send(3, 0, refused);
    send(4, 1, refused);
    send(100, 2);
    send(5, 59_999, refused);
    send(6, 60_000, rejected);
    send(7, 120_000, new TypeError('LEAK(message)'));
    send(8, 180_000, new Error('Request timed out'));
  } finally {
    stderr.mockRestore();
  }
  assert.deepEqual(lines, [
    '[portal:otel] export failed (ECONNREFUSED), spans dropped since the last report: 3\n',
    '[portal:otel] export failed (HTTP 400), spans dropped since the last report: 15\n',
    '[portal:otel] export failed (TypeError), spans dropped since the last report: 7\n',
    '[portal:otel] export failed (timeout), spans dropped since the last report: 8\n',
  ]);
});

test('while an export stalls, 4096 more spans are queued and the rest are dropped', async () => {
  const batches = [];
  let release;
  const stalled = new Promise((resolve) => (release = resolve));
  const exporter = {
    export: (batch, done) => {
      batches.push(batch.length);
      stalled.then(() => done({ code: 0 }));
    },
    shutdown: async () => {},
  };
  const telemetry = startTelemetry({ OTHALA_OTLP_ENDPOINT: 'unused:4318' }, exporter);
  const sampled = trace.setSpanContext(ROOT_CONTEXT, {
    traceId: '4bf92f3577b34da6a3ce929d0e0e4736',
    spanId: '00f067aa0ba902b7',
    traceFlags: TraceFlags.SAMPLED,
    isRemote: true,
  });
  const tracer = telemetry.getTracer('test');
  for (let i = 0; i < 6000; i++) tracer.startSpan('s', {}, sampled).end();
  assert.deepEqual(batches, [512], 'one full batch in flight');
  release();
  await telemetry.forceFlush();
  assert.equal(batches.reduce((a, b) => a + b), 512 + 4096);
});
