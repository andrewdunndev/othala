// Invariant: SIGTERM flushes then exits within a bound, even when the collector is dead (a held process blocks the container stop).

import { test } from 'vitest';
import assert from 'node:assert/strict';
import net from 'node:net';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const OTEL = fileURLToPath(new URL('../src/server/otel.mjs', import.meta.url));
// A listening server keeps the event loop alive, as the portal does; one self-request leaves a span to flush.
const CHILD = `
const http = require('node:http');
const server = http.createServer((q, r) => r.end('ok')).listen(0, '127.0.0.1', () => {
  http.get({ port: server.address().port, host: '127.0.0.1' }, (r) => r.resume()).on('close', () => console.log('ready'));
});`;

async function sigtermExit(endpoint) {
  const child = spawn(process.execPath, ['--import', OTEL, '-e', CHILD], {
    env: { ...process.env, OTHALA_OTLP_ENDPOINT: endpoint },
    stdio: ['ignore', 'pipe', 'ignore'],
  });
  try {
    await new Promise((resolve, reject) => {
      child.once('error', reject);
      child.stdout.on('data', (d) => String(d).includes('ready') && resolve());
    });
    const exited = new Promise((resolve) => child.once('exit', (code, signal) => resolve({ code, signal })));
    child.kill('SIGTERM');
    const result = await Promise.race([exited, new Promise((r) => setTimeout(() => r('timeout'), 6000))]);
    assert.notEqual(result, 'timeout', 'process did not exit within 6s of SIGTERM');
    return result;
  } finally {
    child.kill('SIGKILL');
  }
}

test('SIGTERM with a refused collector: exits 143 within the bound', async () => {
  // 46949 is in this topic's port block and has no listener.
  assert.deepEqual(await sigtermExit('127.0.0.1:46949'), { code: 143, signal: null });
}, 15000);

test('SIGTERM with a collector that accepts and never answers: still exits 143 within the bound', async () => {
  const stall = net.createServer(() => {}).listen(0, '127.0.0.1');
  await new Promise((r) => stall.once('listening', r));
  try {
    assert.deepEqual(await sigtermExit(`127.0.0.1:${stall.address().port}`), { code: 143, signal: null });
  } finally {
    stall.close();
    stall.closeAllConnections?.();
  }
}, 15000);
