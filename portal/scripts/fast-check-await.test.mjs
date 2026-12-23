// Invariant: every fast-check assertion is awaited. Since fast-check 5 `assert` returns a promise, so a test that
// does not wait for it passes before the property has been tried.

import { test } from 'vitest';
import assert from 'node:assert/strict';
import { readdirSync, readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('../', import.meta.url));
const floating = (text) => [...text.matchAll(/(\S*)\s*\bfc\.(?:assert|check)\(/g)].filter((m) => m[1] !== 'await');

test('no property assertion is left floating', () => {
  const files = ['src', 'scripts'].flatMap((dir) => readdirSync(`${root}${dir}`, { recursive: true }).map((f) => `${dir}/${f}`))
    .filter((f) => /\.test\.(ts|mjs)$/.test(f) && !f.endsWith('fast-check-await.test.mjs'));
  const using = files.map((f) => [f, readFileSync(root + f, 'utf8')]).filter(([, text]) => text.includes("from 'fast-check'"));
  assert.ok(using.length >= 4, `only ${using.length} files use fast-check`);
  for (const [f, text] of using) {
    assert.match(text, /^import \* as fc from 'fast-check';$/m, `${f} imports fast-check under another name, which this test does not read`);
    assert.equal(floating(text).length, 0, `${f} has a property assertion without await`);
  }
});

test('a floating assertion is seen', () => {
  assert.equal(floating('  fc.assert(\n').length, 1);
  assert.equal(floating('  return fc.check(\n').length, 1);
  assert.equal(floating('  await fc.assert(\n').length, 0);
});
