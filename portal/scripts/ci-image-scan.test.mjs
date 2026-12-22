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
