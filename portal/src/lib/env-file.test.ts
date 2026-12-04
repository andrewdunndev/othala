import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterAll, describe, expect, it } from 'vitest';
import { resolveFileEnv } from './env-file';

const dir = mkdtempSync(join(tmpdir(), 'env-file-'));
afterAll(() => rmSync(dir, { recursive: true }));
const SECRET = 'fake-secret-value-0123456789';
function file(content: string): string {
  const p = join(dir, `f${Math.random().toString(36).slice(2)}`);
  writeFileSync(p, content);
  return p;
}
function fails(env: Record<string, string | undefined>): string {
  try {
    resolveFileEnv(env);
  } catch (e) {
    return (e as Error).message;
  }
  throw new Error('expected resolveFileEnv to throw');
}

describe('resolveFileEnv', () => {
  it('leaves a plain variable alone', () => {
    const env = { CSRF_SECRET: SECRET };
    resolveFileEnv(env);
    expect(env).toEqual({ CSRF_SECRET: SECRET });
  });

  it('reads K_FILE into K and drops K_FILE', () => {
    const env: Record<string, string | undefined> = { CSRF_SECRET_FILE: file(SECRET) };
    resolveFileEnv(env);
    expect(env).toEqual({ CSRF_SECRET: SECRET });
  });

  it('covers client secrets and the SMTP URI', () => {
    const env: Record<string, string | undefined> = {
      MEMORY_CLIENT_SECRET_FILE: file('a'),
      OTHALA_SMTP_CONNECTION_URI_FILE: file('smtp://u:p@h:587'),
    };
    resolveFileEnv(env);
    expect(env.MEMORY_CLIENT_SECRET).toBe('a');
    expect(env.OTHALA_SMTP_CONNECTION_URI).toBe('smtp://u:p@h:587');
  });

  it('ignores non-secret _FILE names', () => {
    const env = { SSL_CERT_FILE: '/nonexistent' };
    resolveFileEnv(env);
    expect(env).toEqual({ SSL_CERT_FILE: '/nonexistent' });
  });

  it('fails naming both variables when both are set, without the value', () => {
    const msg = fails({ CSRF_SECRET: SECRET, CSRF_SECRET_FILE: file('other') });
    expect(msg).toContain('CSRF_SECRET');
    expect(msg).toContain('CSRF_SECRET_FILE');
    expect(msg).not.toContain(SECRET);
  });

  it('fails on a missing file, naming the variable and path', () => {
    const msg = fails({ CSRF_SECRET_FILE: '/nonexistent/secret' });
    expect(msg).toContain('CSRF_SECRET_FILE');
    expect(msg).toContain('/nonexistent/secret');
  });

  it('fails on an empty file, including one holding only a newline', () => {
    for (const content of ['', '\n', '\r\n']) {
      const p = file(content);
      const msg = fails({ CSRF_SECRET_FILE: p });
      expect(msg).toContain('CSRF_SECRET_FILE');
      expect(msg).toContain(p);
    }
  });

  it('strips exactly one trailing newline', () => {
    for (const [content, want] of [[`${SECRET}\n`, SECRET], [`${SECRET}\r\n`, SECRET], [`${SECRET}\n\n`, `${SECRET}\n`]]) {
      const env: Record<string, string | undefined> = { CSRF_SECRET_FILE: file(content) };
      resolveFileEnv(env);
      expect(env.CSRF_SECRET).toBe(want);
    }
  });

  it('preserves interior newlines', () => {
    const env: Record<string, string | undefined> = { CSRF_SECRET_FILE: file('a\nb\r\nc\n') };
    resolveFileEnv(env);
    expect(env.CSRF_SECRET).toBe('a\nb\r\nc');
  });

  it('fails on an empty path', () => {
    expect(fails({ CSRF_SECRET_FILE: '' })).toContain('CSRF_SECRET_FILE is set but empty');
  });
});
