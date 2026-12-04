// Any secret env var K may instead be given as K_FILE, the path of a mounted file. Resolved once at startup.

import { readFileSync } from 'node:fs';

const SECRET_NAME = /_(SECRET|PASS|PASSWORD|URI)(_CURRENT|_PREVIOUS)?$/;

/** Moves each `<K>_FILE` secret in `env` into `K` and deletes `<K>_FILE`. Throws on a conflict or bad file; messages carry names and paths, never contents. */
export function resolveFileEnv(env: Record<string, string | undefined> = process.env): void {
  for (const fileVar of Object.keys(env)) {
    const name = fileVar.slice(0, -'_FILE'.length);
    const path = env[fileVar];
    if (!fileVar.endsWith('_FILE') || !SECRET_NAME.test(name) || !path) continue;
    if (env[name]) throw new Error(`${name} and ${fileVar} are both set; set only one`);
    let value: string;
    try {
      value = readFileSync(path, 'utf8').replace(/\r?\n$/, '');
    } catch {
      throw new Error(`${fileVar}: cannot read ${path}`);
    }
    if (value === '') throw new Error(`${fileVar}: ${path} is empty`);
    env[name] = value;
    delete env[fileVar];
  }
}
