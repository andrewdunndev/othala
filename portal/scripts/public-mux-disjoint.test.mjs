// Invariants: the public mux never exposes admin-listener endpoints (POST or GET), and no test file under src/pages/ is a route.

import { test } from 'vitest';
import assert from 'node:assert/strict';
import { readdirSync, statSync } from 'node:fs';
import { join, dirname, relative, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { ADMIN_GET, ADMIN_POST } from '../src/server/listen.ts';

const here = dirname(fileURLToPath(import.meta.url));
const pagesDir = join(here, '..', 'src', 'pages');


const PAGE_EXT = /\.(astro|ts|js|mjs|md|mdx)$/;

function walk(dir) {
  const out = [];
  for (const name of readdirSync(dir)) {
    const full = join(dir, name);
    if (statSync(full).isDirectory()) {
      out.push(...walk(full));
    } else {
      out.push(full);
    }
  }
  return out;
}

function routeForFile(file) {
  let rel = relative(pagesDir, file).split(sep).join('/');
  rel = rel.replace(PAGE_EXT, '');
  if (rel.endsWith('/index')) rel = rel.slice(0, -'/index'.length);
  if (rel === 'index') rel = '';
  return '/' + rel;
}

test('no src/pages/ file resolves to an admin-listener-only route (GET or POST)', () => {
  const files = walk(pagesDir).filter((f) => PAGE_EXT.test(f));
  assert.ok(files.length > 0, 'expected to find page files under src/pages/');

  const offenders = [];
  for (const file of files) {
    const route = routeForFile(file);
    if (ADMIN_POST.has(route) || ADMIN_GET.has(route)) {
      offenders.push(`${relative(pagesDir, file)} -> ${route}`);
    }
  }

  assert.deepEqual(
    offenders,
    [],
    'A src/pages/ file resolves to an admin-listener-only route (would expose ' +
      'an admin-listener handler on the public port): ' +
      offenders.join(', '),
  );
});

test('every test file under src/pages/ is excluded from routing', () => {
  const tests = walk(pagesDir).map((f) => relative(pagesDir, f)).filter((f) => /\.(test|spec)\.[cm]?[jt]s$/.test(f));
  assert.ok(tests.length > 0, 'expected to find test files under src/pages/');
  // Astro builds a route from every file here unless a path segment starts with "_".
  assert.deepEqual(tests.filter((f) => !f.split(sep).some((s) => s.startsWith('_'))), []);
});

test('the route-mapping helper actually maps the dangerous filenames', () => {
  assert.equal(routeForFile(join(pagesDir, 'admin', 'recovery-gate.ts')), '/admin/recovery-gate');
  assert.equal(
    routeForFile(join(pagesDir, 'admin', 'recovery-gate', 'index.astro')),
    '/admin/recovery-gate',
  );
  assert.equal(
    routeForFile(join(pagesDir, 'admin', 'recovery-gate.astro')),
    '/admin/recovery-gate',
  );
  assert.equal(
    routeForFile(join(pagesDir, 'admin', 'login-code-gate.astro')),
    '/admin/login-code-gate',
  );
  for (const r of ['/admin/recovery-gate', '/admin/login-code-gate']) {
    assert.ok(ADMIN_POST.has(r));
  }
});
