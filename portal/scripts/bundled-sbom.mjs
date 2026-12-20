// Prints a CycloneDX 1.5 SBOM, from package-lock.json, of the packages the portal image runs: the production
// dependencies (isomorphic-dompurify and its tree, shipped in node_modules) and the packages the build inlines into
// dist/ (every other devDependency but the tooling below), each with its transitive closure. astro.config.mjs bundles
// them (noExternal), so the image's pruned node_modules no longer names them and an image SBOM or scanner would not
// see them. The Containerfile writes this next to package.json as othala-bundled.cdx.json, which syft (and grype
// through it) read as an embedded SBOM. The closure is the declared dependency graph, so it can list packages that
// Astro or Vite pull in but dist/ does not reach: a superset, never a gap.
//
//   node scripts/bundled-sbom.mjs [package.json] [package-lock.json]   (defaults: next to this script's parent)

import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

// devDependencies that never reach dist/: type packages, the checker, the bundler and the test and dev tooling.
export const TOOLING = new Set(['@astrojs/check', 'esbuild', 'fast-check', 'tsx', 'typescript', 'vitest']);
export const isTooling = (name) => TOOLING.has(name) || name.startsWith('@types/');

// The lockfile path that a require of `name` from the package at `from` resolves to, walking up node_modules.
function resolve(packages, from, name) {
  let dir = from;
  for (;;) {
    const candidate = `${dir ? `${dir}/` : ''}node_modules/${name}`;
    if (packages[candidate]) return candidate;
    if (!dir) return null;
    const i = dir.lastIndexOf('/node_modules/');
    dir = i === -1 ? '' : dir.slice(0, i);
  }
}

export function bundledPaths(pkg, lock) {
  const packages = lock.packages;
  const roots = [...Object.keys(pkg.dependencies ?? {}), ...Object.keys(pkg.devDependencies ?? {}).filter((n) => !isTooling(n))];
  const seen = new Set();
  const queue = roots.map((n) => resolve(packages, '', n)).filter(Boolean);
  while (queue.length > 0) {
    const path = queue.pop();
    if (seen.has(path)) continue;
    seen.add(path);
    const entry = packages[path];
    for (const field of ['dependencies', 'optionalDependencies', 'peerDependencies']) {
      for (const dep of Object.keys(entry[field] ?? {})) {
        const next = resolve(packages, path, dep);
        if (next && !seen.has(next)) queue.push(next);
      }
    }
  }
  return [...seen].filter((p) => !packages[p].link).sort();
}

const nameOf = (path) => path.slice(path.lastIndexOf('node_modules/') + 'node_modules/'.length);

export function bundledSbom(pkg, lock) {
  const components = bundledPaths(pkg, lock).map((path) => {
    const entry = lock.packages[path];
    const name = entry.name ?? nameOf(path);
    const purl = `pkg:npm/${name.replace(/^@/, '%40')}@${entry.version}`;
    const component = { type: 'library', 'bom-ref': purl, name, version: entry.version, purl };
    const m = /^sha(512|256|1)-(.+)$/.exec(entry.integrity ?? '');
    if (m) component.hashes = [{ alg: m[1] === '1' ? 'SHA-1' : `SHA-${m[1]}`, content: Buffer.from(m[2], 'base64').toString('hex') }];
    return component;
  });
  const unique = [...new Map(components.map((c) => [c['bom-ref'], c])).values()];
  return {
    bomFormat: 'CycloneDX',
    specVersion: '1.5',
    version: 1,
    metadata: { component: { type: 'application', name: pkg.name, version: pkg.version } },
    components: unique,
  };
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const [pkgPath = new URL('../package.json', import.meta.url), lockPath = new URL('../package-lock.json', import.meta.url)] = process.argv.slice(2);
  process.stdout.write(`${JSON.stringify(bundledSbom(JSON.parse(readFileSync(pkgPath, 'utf8')), JSON.parse(readFileSync(lockPath, 'utf8'))), null, 2)}\n`);
}
