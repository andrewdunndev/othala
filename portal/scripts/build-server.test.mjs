// The server entries build in one esbuild call with splitting: a module is emitted into exactly one output, never copied into each entry.
import { build } from 'esbuild';
import { describe, expect, it } from 'vitest';
import { serverBuildOptions } from './build-server.mjs';

// In memory: the test never touches dist/.
const built = (options = serverBuildOptions) => build({ ...options, metafile: true, write: false });

/** Source modules (app and node_modules) that more than one output contains, as input path -> outputs. */
function duplicated(outputs) {
  const owners = new Map();
  for (const [out, { inputs }] of Object.entries(outputs)) {
    for (const input of Object.keys(inputs)) owners.set(input, [...(owners.get(input) ?? []), out]);
  }
  return Object.fromEntries([...owners].filter(([, outs]) => outs.length > 1));
}

describe('build-server', () => {
  it('emits every module into one output only', async () => {
    const { metafile } = await built();
    expect(duplicated(metafile.outputs)).toEqual({});
  });

  it('keeps the entries at the paths the image and the runtime load', async () => {
    const { metafile } = await built();
    const entries = [
      'dist/otel.mjs',
      'dist/server/config.mjs',
      'dist/server/listen.mjs',
      'dist/server/manifest-lint.mjs',
      'dist/server/registrar.mjs',
    ];
    const outputs = Object.keys(metafile.outputs);
    for (const entry of entries) expect(outputs).toContain(entry);
    // Every other output is a chunk beside the entries, so the externals ./entry.mjs and ./registrar.mjs resolve from it.
    const chunks = outputs.filter((out) => !entries.includes(out));
    expect(chunks.length).toBeGreaterThan(0);
    for (const chunk of chunks) expect(chunk).toMatch(/^dist\/server\/[^/]+-[A-Z0-9]{8}\.mjs$/);
  });

  it('the old layout (no splitting) duplicates modules, so the check above can fail', async () => {
    const { metafile } = await built({ ...serverBuildOptions, splitting: false, chunkNames: undefined });
    const dup = duplicated(metafile.outputs);
    expect(dup['src/lib/constants.ts']).toEqual(expect.arrayContaining(['dist/server/config.mjs', 'dist/server/registrar.mjs']));
  });
});
