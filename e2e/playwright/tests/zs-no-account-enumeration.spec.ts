// ZS — the CONTENT of the answers does not tell a visitor whether an address has an account: recovery by code (ZS-recovery)
// and the login flow (ZS-login) answer a known and an unknown address with the same status, messages and nodes. Login by
// code is off (#30): Kratos answered an unknown address there with 4000035 and the sign-in form, a known one with
// `sent_email`, 1010014 and the code fields. This spec says nothing about timing: Kratos answers an unknown address on
// the password path after a random delay and a known one after an argon2 compare (SECURITY.md, known upstream gap).

import type { APIRequestContext } from '@playwright/test';
import { test, expect } from '../fixtures';
import { createIdentityWithPassword } from '../actions/identity';
import { findCsrfToken } from '../actions/login';

// eslint-disable-next-line @typescript-eslint/no-explicit-any
type Flow = { ui: { action: string; nodes: any[]; messages?: Array<{ id: number }> }; state?: string };

async function requestRecoveryCode(request: APIRequestContext, baseURL: string, email: string) {
  const init = await request.get(`${baseURL}/self-service/recovery/browser`, {
    headers: { Accept: 'application/json' },
    maxRedirects: 5,
  });
  expect(init.ok(), 'recovery flow init').toBe(true);
  const flow = (await init.json()) as Flow;
  const data = { method: 'code', email, csrf_token: findCsrfToken(flow.ui.nodes) };
  const resp = await request.post(flow.ui.action, {
    headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
    data,
    maxRedirects: 0,
  });
  const body = (await resp.json()) as Flow;
  return {
    status: resp.status(),
    state: body.state,
    messages: (body.ui?.messages ?? []).map((m) => m.id),
    fields: body.ui.nodes.map((n) => `${n.group}:${n.attributes?.name ?? n.type}`),
  };
}

test('ZS-recovery — a known and an unknown address get the same status and response shape', async ({ browser, baseURL, kratosAdminURL }) => {
  const username = `enum.recovery.${Date.now()}`;
  const seeded = await createIdentityWithPassword({
    email: `${username}@othala.test`,
    username,
    displayName: 'Enumeration Probe',
    groups: [],
    kratosAdminURL,
  });
  const ctx = await browser.newContext();
  try {
    const known = await requestRecoveryCode(ctx.request, baseURL!, seeded.email);
    const unknown = await requestRecoveryCode(ctx.request, baseURL!, `nobody.${username}@othala.test`);
    expect(unknown, 'ZS-recovery: the answer must not tell whether the address has an account').toEqual(known);
  } finally {
    await ctx.close();
  }
});

// Node values that differ per flow by design: tokens, challenges, nonces, and the echo of the address a client sent.
const VOLATILE = new Set(['csrf_token', 'passkey_challenge', 'passkey_create_data', 'passkey_login', 'webauthn_login', 'identifier', 'address']);

// eslint-disable-next-line @typescript-eslint/no-explicit-any
const shapeOf = (nodes: any[]) =>
  nodes.map((n) => {
    const a = n.attributes ?? {};
    const { value, nonce: _nonce, integrity: _integrity, id: _id, ...rest } = a;
    return {
      group: n.group,
      type: n.type,
      attributes: { ...rest, ...(VOLATILE.has(a.name) || typeof value !== 'string' ? {} : { value }) },
      messages: (n.messages ?? []).map((m: { id: number; type: string }) => [m.id, m.type]),
      label: n.meta?.label?.id,
    };
  });

/** One visitor at a fresh login flow: what the flow offers, then what a code POST and a wrong-password POST answer. */
async function loginProbe(request: APIRequestContext, baseURL: string, address: string) {
  const one = async (method: 'code' | 'password') => {
    const init = await request.get(`${baseURL}/self-service/login/browser`, { headers: { Accept: 'application/json' } });
    expect(init.ok(), 'login flow init').toBe(true);
    const flow = (await init.json()) as Flow;
    const offered = shapeOf(flow.ui.nodes);
    const fields = method === 'code' ? { method, identifier: address } : { method, identifier: address, password: 'not-the-password-0xA' };
    const resp = await request.post(flow.ui.action, {
      headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
      data: { ...fields, csrf_token: findCsrfToken(flow.ui.nodes) },
      maxRedirects: 0,
    });
    const body = (await resp.json()) as Flow;
    return {
      offered,
      status: resp.status(),
      state: body.state,
      messages: (body.ui?.messages ?? []).map((m) => m.id),
      nodes: shapeOf(body.ui?.nodes ?? []),
      redirected: Boolean(resp.headers()['location']),
    };
  };
  return { code: await one('code'), password: await one('password') };
}

test('ZS-login — a known and an unknown address get identical answers on the login flow, and no code method is offered', async ({ browser, baseURL, kratosAdminURL }) => {
  const username = `enum.login.${Date.now()}`;
  const seeded = await createIdentityWithPassword({
    email: `${username}@othala.test`,
    username,
    displayName: 'Enumeration Probe',
    groups: [],
    kratosAdminURL,
  });
  const ctx = await browser.newContext();
  try {
    const known = await loginProbe(ctx.request, baseURL!, seeded.email);
    const unknown = await loginProbe(ctx.request, baseURL!, `nobody.${username}@othala.test`);

    for (const [who, probe] of [['known', known], ['unknown', unknown]] as const) {
      for (const [step, seen] of Object.entries(probe)) {
        const groups = [...seen.offered, ...seen.nodes].map((n) => n.group);
        expect(groups, `ZS-login: ${who} ${step}: no code method may be offered (#30)`).not.toContain('code');
        expect(seen.messages, `ZS-login: ${who} ${step}: no code-sent message`).not.toContain(1010014);
        expect(seen.messages, `ZS-login: ${who} ${step}: no no-code-credentials message`).not.toContain(4000035);
        expect(seen.state, `ZS-login: ${who} ${step}: the flow must not have sent an email`).not.toBe('sent_email');
      }
    }
    expect(unknown.code, 'ZS-login: a code POST answers an unknown address as a known one (status, state, message ids, node names and attributes)').toEqual(known.code);
    expect(unknown.password, 'ZS-login: a password POST answers an unknown address as a known one').toEqual(known.password);
  } finally {
    await ctx.close();
  }
});
