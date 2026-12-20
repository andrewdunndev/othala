// Invariants: the runtime image lets an SBOM generator or image scanner see the packages that dist/ inlines. The build
// bundles every dependency (astro.config.mjs noExternal) and the image prunes node_modules to isomorphic-dompurify's tree,
// so the pruned tree no longer names astro, @astrojs/node, @ory/client-fetch, nodemailer and the rest. Two records ship
// beside package.json instead: the lockfile, and a CycloneDX SBOM of the production and inlined packages
// (scripts/bundled-sbom.mjs) that syft, and grype through it, read as an embedded SBOM. The test reads the Containerfile
// (what lands in the image) and the SBOM source the build feeds from the lockfile.

import { test } from 'vitest';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { parse } from 'yaml';
import { bundledSbom, isTooling } from './bundled-sbom.mjs';

const path = (p) => fileURLToPath(new URL(`../../${p}`, import.meta.url));
const read = (p) => readFileSync(path(p), 'utf8');
const containerfile = read('portal/Containerfile');
const pkg = JSON.parse(read('portal/package.json'));
const lock = JSON.parse(read('portal/package-lock.json'));
const sbom = bundledSbom(pkg, lock);
const listed = new Map(sbom.components.map((c) => [c.name, c.version]));

const stages = containerfile.split(/^FROM /m).slice(1);
const [build, runtime] = [stages[0], stages[stages.length - 1]];
const copies = [...runtime.matchAll(/^COPY\s+(?:--\S+\s+)*(\S+)\s+(\S+)\s*$/gm)].map((m) => ({ src: m[1], dest: m[2] }));

test('the build still bundles the runtime packages and prunes node_modules, so the shipped records are what name them', () => {
  assert.match(read('portal/astro.config.mjs'), /noExternal:\s*true/);
  assert.match(build, /npm prune --omit=dev/);
});

test('the build writes the bundled-package SBOM before the prune, and the runtime stage ships it and the lockfile beside package.json', () => {
  const generate = build.indexOf('node scripts/bundled-sbom.mjs > othala-bundled.cdx.json');
  assert.ok(generate !== -1, 'build stage does not run scripts/bundled-sbom.mjs into othala-bundled.cdx.json');
  assert.ok(generate < build.indexOf('npm prune --omit=dev'), 'the SBOM is generated after the prune, from a tree that lost the packages');
  const dest = (src) => copies.find((c) => c.src === src)?.dest;
  assert.equal(dest('/src/portal/package.json'), './package.json');
  assert.equal(dest('/src/portal/package-lock.json'), './package-lock.json', 'runtime stage lacks the lockfile');
  assert.equal(dest('/src/portal/othala-bundled.cdx.json'), './othala-bundled.cdx.json', 'runtime stage lacks the bundled SBOM');
});

test('the SBOM source lists the bundled runtime packages at their pinned versions', () => {
  for (const name of ['astro', '@astrojs/node', '@ory/client-fetch', 'nodemailer', 'ajv', 'marked', 'yaml', '@opentelemetry/api']) {
    assert.equal(listed.get(name), pkg.devDependencies[name], `${name} is missing from the bundled-package SBOM`);
  }
  for (const name of Object.keys(pkg.devDependencies).filter((n) => !isTooling(n))) {
    assert.equal(listed.get(name), pkg.devDependencies[name], `${name} is missing from the bundled-package SBOM`);
  }
  assert.ok(listed.has('isomorphic-dompurify'), 'the production dependency is listed');
  const entry = sbom.components.find((c) => c.name === '@ory/client-fetch');
  assert.equal(entry.purl, `pkg:npm/%40ory/client-fetch@${pkg.devDependencies['@ory/client-fetch']}`);
  assert.match(entry.hashes[0].content, /^[0-9a-f]{128}$/, 'the lockfile integrity becomes a SHA-512 hash');
});

test('tooling that nothing bundled depends on is left out of the SBOM', () => {
  for (const name of ['typescript', 'vitest', 'fast-check', '@astrojs/check']) assert.ok(!listed.has(name), `${name} is tooling`);
});

test('the script prints the same SBOM the tests read', () => {
  const out = execFileSync(process.execPath, [path('portal/scripts/bundled-sbom.mjs')], { encoding: 'utf8' });
  assert.deepEqual(JSON.parse(out), sbom);
  assert.equal(JSON.parse(out).bomFormat, 'CycloneDX');
});

test('the release SBOM job has syft read the embedded SBOM, which it ignores in an image scan by default', () => {
  const job = parse(read('.gitlab-ci.yml'))['sbom-othala'];
  assert.match(job?.variables?.SYFT_SELECT_CATALOGERS ?? '', /(^|,)\+sbom-cataloger(,|$)/);
});
