// Invariant: no release image is signed, and :latest does not move, before `just image-scan` has passed on that image.
// The scan itself is proved by the recipe, which needs the network; this pins the wiring around it.

import { test } from 'vitest';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { parse } from 'yaml';

const reference = { tag: '!reference', collection: 'seq', resolve: (seq) => ({ $ref: seq.toJSON() }) };
const ci = parse(readFileSync(fileURLToPath(new URL('../../.gitlab-ci.yml', import.meta.url)), 'utf8'), { customTags: [reference] });
const scan = ci['scan-image'];

test('scan-image scans the digest build-othala pushed, in every pipeline that builds it', () => {
  assert.deepEqual(scan.script, ['just image-scan "registry:${CONTAINER_IMAGE_NAME}@${CONTAINER_IMAGE_DIGEST}"']);
  assert.deepEqual(scan.needs, ['build-othala']);
  assert.deepEqual(scan.rules, ci['build-othala'].rules);
});

test('promote-image waits on scan-image, and a failed scan is a failed pipeline', () => {
  const promote = ci.include.find((i) => i.component?.includes('/container-promote@')).inputs;
  assert.ok(ci.stages.indexOf(scan.stage) < ci.stages.indexOf(promote.stage), 'scan-image runs in an earlier stage than promote-image');
  // a needs list would let promote-image start without the earlier stages
  assert.equal(ci['promote-image'].needs, undefined);
  assert.equal(scan.allow_failure, undefined);
  assert.equal(scan.when, undefined);
});

test('the automatic patch tag watches the dependency files the image is built from, and no others', () => {
  const root = new URL('../../', import.meta.url);
  const watched = ci.include.filter((i) => i.inputs?.patch_tag_files);
  assert.deepEqual(watched.map((i) => i.inputs.job_name), ['build-othala']);
  const { containerfile, patch_tag_files } = watched[0].inputs;
  const copied = readFileSync(fileURLToPath(new URL(containerfile, root)), 'utf8')
    .match(/^COPY (.*) portal\/$/m)[1].split(' ').filter((f) => /package(-lock)?\.json$/.test(f));
  assert.deepEqual(patch_tag_files.split(' '), [containerfile, ...copied]);
});

// The patch-tag job refuses an ignored directory that the build could still copy, but it runs only on main.
test('.containerignore keeps every directory the patch tag ignores out of the image', () => {
  const dirs = ci.include.find((i) => i.inputs?.patch_tag_files).inputs.patch_tag_ignore.split(' ');
  const lines = readFileSync(fileURLToPath(new URL('../../.containerignore', import.meta.url)), 'utf8').split('\n').filter((l) => l && !l.startsWith('#'));
  assert.deepEqual(dirs.filter((d) => !lines.includes(`${d}/`)), []);
  assert.deepEqual(lines.filter((l) => l.includes('!')), []);
});
