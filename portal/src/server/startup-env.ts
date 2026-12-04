// The fail-closed env check boot.ts runs before anything that loads lib/config.ts. Import nothing that reaches config.ts.

import { SECRET_MIN_BYTES } from '../lib/constants';
import { REQUIRED_IN_PRODUCTION } from '../lib/env-names';
import { resolveFileEnv } from '../lib/env-file';

const isProd = () => process.env.NODE_ENV === 'production';
/** The admin bind address: required in production, loopback in dev and test. Read lazily so tests can set it. */
export const adminBindHost = () => process.env.PORTAL_ADMIN_BIND_HOST ?? (isProd() ? '' : '127.0.0.1');

/**
 * Fail-closed startup checks (pure; test helper): a missing or short secret, or a wildcard PORTAL_ADMIN_BIND_HOST, each push a
 * FATAL message. In production PORTAL_ADMIN_BIND_HOST must be set; elsewhere it defaults to loopback.
 */
export function startupEnvErrors(): string[] {
  const errors: string[] = [];
  for (const name of ['RECOVERY_GATE_SECRET', 'CSRF_SECRET']) {
    const value = process.env[name] ?? '';
    if (!value.trim()) {
      errors.push(`[portal] FATAL: ${name} is not set or empty — refusing to start`);
    } else if (Buffer.byteLength(value, 'utf8') < SECRET_MIN_BYTES) {
      errors.push(`[portal] FATAL: ${name} is shorter than ${SECRET_MIN_BYTES} bytes (UTF-8) — refusing to start`);
    }
  }

  // Production only: config.ts throws on these at first import, this surfaces it at boot instead of on the first request.
  if (isProd()) {
    for (const name of REQUIRED_IN_PRODUCTION) {
      if (!(process.env[name] ?? '').trim()) errors.push(`[portal] FATAL: ${name} is not set or empty — refusing to start`);
    }
  }

  const bind = adminBindHost();
  if (isProd() && !bind.trim()) {
    errors.push('[portal] FATAL: PORTAL_ADMIN_BIND_HOST is not set or empty — refusing to start');
  } else if (bind === '0.0.0.0' || bind === '::' || bind === '') {
    errors.push(`[portal] FATAL: PORTAL_ADMIN_BIND_HOST is a wildcard address (${JSON.stringify(bind)}) — the admin port must be bound to an internal-network address, never a wildcard (0.0.0.0, :: or empty)`);
  }

  return errors;
}

/** Fatal-exits if startupEnvErrors() finds anything. Called before binding any socket. */
export function assertStartupEnv(): void {
  let errors: string[];
  try {
    resolveFileEnv();
    errors = startupEnvErrors();
  } catch (e) {
    errors = [`[portal] FATAL: ${(e as Error).message}`];
  }
  if (errors.length > 0) {
    for (const msg of errors) console.error(msg);
    process.exit(1);
  }
}
