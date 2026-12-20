// Invariants: the reference-check job runs a tagged reference, never a moving branch, since it executes with CI tokens;
// each toolchain version stated in more than one file agrees across them, including the Node major the pinned
// pipeline images ship (recorded per catalog tag in ci-image-node.json, so the check needs no network).

import { test } from 'vitest';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { parse } from 'yaml';

const read = (path) => readFileSync(fileURLToPath(new URL(`../../${path}`, import.meta.url)), 'utf8');
const ci = read('.gitlab-ci.yml');

test('reference_ref is a release tag', () => {
  assert.match(ci, /^\s+reference_ref: v\d+\.\d+\.\d+$/m);
});

test('the deviation register parses and every entry carries a reason and an owner', () => {
  const entries = parse(readFileSync(fileURLToPath(new URL('../../.deviations.yaml', import.meta.url)), 'utf8'));
  assert.ok(Array.isArray(entries) && entries.length > 0);
  for (const e of entries) {
    for (const k of ['standard', 'assertion', 'reason', 'owner']) assert.ok(String(e[k] ?? '').trim() !== '', k);
  }
});

const major = (v) => Number(String(v).match(/\d+/)[0]);

test('the node major in mise.toml is the one the image, engines and @types/node state', () => {
  const mise = Number(read('mise.toml').match(/^node = "(\d+)/m)[1]);
  const images = [...read('portal/Containerfile').matchAll(/library\/node:(\d+)\./g)].map((m) => Number(m[1]));
  assert.ok(images.length > 0, 'portal/Containerfile names an upstream node image');
  for (const n of images) assert.equal(n, mise);
  assert.equal(major(JSON.parse(read('portal/package.json')).engines.node), mise);
  for (const tree of ['portal', 'e2e', 'site']) {
    assert.equal(major(JSON.parse(read(`${tree}/package.json`)).devDependencies['@types/node']), mise, `${tree} @types/node`);
  }
});

test('every pinned pipeline image ships the Node major mise.toml states', () => {
  const mise = Number(read('mise.toml').match(/^node = "(\d+)/m)[1]);
  const recorded = JSON.parse(read('portal/scripts/ci-image-node.json'));
  const refs = [...(read('.gitlab-ci.yml') + read('portal/Containerfile')).matchAll(/pipeline\/(ci|ci-node|ci-runtime-node):(\d+\.\d+\.\d+)@sha256:[0-9a-f]{64}/g)];
  assert.ok(refs.length > 0, 'a pipeline image is pinned');
  for (const [, image, tag] of refs) {
    const have = recorded[tag]?.[image];
    assert.ok(have !== undefined, `pipeline/${image}:${tag} has no entry in ci-image-node.json; record it with: just pipeline-node ${tag}`);
    assert.equal(have, mise, `pipeline/${image}:${tag} ships node ${have}, mise.toml pins ${mise}`);
  }
  const components = [...read('.gitlab-ci.yml').matchAll(/component: gitlab\.com\/dunn\.dev\/pipeline\/[a-z-]+@(\S+)/g)].map((m) => m[1]);
  const imageTags = new Set(refs.map((m) => m[2]));
  for (const tag of components) assert.ok(imageTags.has(tag), `component tag ${tag} differs from the pinned image tags ${[...imageTags]}`);
});

test('the build stage and the runtime base both carry a Node past CVE-2026-143945 (26.15.1)', () => {
  const containerfile = read('portal/Containerfile');
  const build = containerfile.match(/^FROM mirror\.gcr\.io\/library\/node:(\d+)\.(\d+)\.(\d+)@sha256:[0-9a-f]{64} AS build$/m);
  assert.ok(build, 'the build stage is the upstream node image pinned by version and digest');
  const [major, minor, patch] = build.slice(1).map(Number);
  assert.ok(major > 26 || (major === 26 && (minor > 15 || (minor === 15 && patch >= 1))), `build node ${major}.${minor}.${patch} is below 26.15.1`);
  const runtime = containerfile.match(/pipeline\/ci-runtime-node:(\d+)\.(\d+)\.\d+@sha256:/);
  assert.ok(runtime, 'the runtime base is ci-runtime-node pinned by tag and digest');
  assert.ok(Number(runtime[1]) > 4 || (Number(runtime[1]) === 4 && Number(runtime[2]) >= 23), 'ci-runtime-node 4.23.0 is the first to ship Node 26.15.1');
});

test('the Playwright npm package and the e2e-tester base image are one version', () => {
  const pkg = JSON.parse(read('e2e/package.json')).devDependencies['@playwright/test'];
  const image = read('e2e/Containerfile').match(/^FROM mcr\.microsoft\.com\/playwright:v([\d.]+)-/m);
  assert.ok(image, 'e2e/Containerfile has a pinned playwright base');
  assert.equal(image[1], pkg);
});

test('render and portal pin the identical othala image line in the example and the overlay', () => {
  for (const [file, pattern] of [
    ['deploy/example/compose.yml', /^\s+image: (registry\.gitlab\.com\/dunn\.dev\/othala:\S+)$/gm],
    ['e2e/compose.e2e.yml', /^\s+image: (\$\{AUTH_REGISTRY\}:\$\{AUTH_VERSION\})$/gm],
  ]) {
    const lines = [...read(file).matchAll(pattern)].map((m) => m[1]);
    assert.equal(lines.length, 2, `${file}: render and othala`);
    assert.equal(lines[0], lines[1], file);
  }
});
