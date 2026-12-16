// Invariant: the shipped Ory templates carry the policy as literals, trace only when OTHALA_OTLP_ENDPOINT is set,
// and derive CORS and WebAuthn from the identity vars; e2e alone turns the breach check off, by overlay.
// Code emails name the household without letting its value inject template actions or HTML.

import { test } from 'vitest';
import assert from 'node:assert/strict';
import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parse } from 'yaml';
import { renderTemplate } from '../src/lib/render.ts';

const root = fileURLToPath(new URL('../../', import.meta.url));

const BASE_ENV = {
  OTHALA_PUBLIC_URL: 'https://auth.example.com',
  OTHALA_APEX: 'example.com',
  OTHALA_INSTANCE_NAME: 'Acme',
  OTHALA_SMTP_CONNECTION_URI: 'smtp://relay:1025',
  KRATOS_PG_PASS: 'kp',
  HYDRA_PG_PASS: 'hp',
  KRATOS_COOKIE_SECRET_CURRENT: 'cookie',
  KRATOS_CIPHER_SECRET_CURRENT: 'c'.repeat(32),
  HYDRA_SYSTEM_SECRET: 'sys',
  HYDRA_COOKIE_SECRET_CURRENT: 'hcookie',
  RECOVERY_GATE_SECRET: 'gate',
  KRATOS_ADMIN_BIND_HOST: '10.0.0.1',
  HYDRA_ADMIN_BIND_HOST: '10.0.0.2',
};

const renderText = (template, extra = {}) =>
  renderTemplate(template, readFileSync(join(root, template), 'utf8'), { ...BASE_ENV, ...extra });

const render = (template, extra) => parse(renderText(template, extra));

test('kratos: passkey and webauthn relying-party names carry the instance name, ids stay the apex', () => {
  const rp = render('kratos/kratos.yml').selfservice.methods;
  for (const m of [rp.passkey, rp.webauthn]) {
    assert.equal(m.config.rp.display_name, 'Acme Single Sign-On');
    assert.equal(m.config.rp.id, 'example.com');
  }
});

test('kratos: breach check on and minimum length 12 are literals', () => {
  const cfg = render('kratos/kratos.yml');
  const pw = cfg.selfservice.methods.password.config;
  assert.equal(pw.haveibeenpwned_enabled, true);
  assert.equal(pw.min_password_length, 12);
  assert.equal(pw.ignore_network_errors, false);
});

test('kratos: golden service hosts are literal and WebAuthn derives from the identity vars', () => {
  const cfg = render('kratos/kratos.yml');
  assert.match(cfg.dsn, /@postgres:5432\/kratos/);
  assert.equal(cfg.serve.admin.base_url, 'http://kratos:4434/');
  assert.equal(cfg.selfservice.methods.passkey.config.rp.id, 'example.com');
  assert.deepEqual(cfg.selfservice.methods.passkey.config.rp.origins, ['https://auth.example.com']);
  const text = JSON.stringify(cfg);
  assert.ok(text.includes('http://othala:4431/admin/recovery-gate'));
});

test('hydra: Postgres host is literal and CORS allows only the public URL', () => {
  const cfg = render('hydra/hydra.yml');
  assert.match(cfg.dsn, /@postgres:5432\/hydra/);
  assert.deepEqual(cfg.serve.public.cors.allowed_origins, ['https://auth.example.com']);
});

test('hydra: the device grant pages are portal pages under the public URL', () => {
  const { device } = render('hydra/hydra.yml').urls;
  for (const url of [device.verification, device.success]) {
    const { origin, pathname } = new URL(url);
    assert.equal(origin, 'https://auth.example.com');
    assert.ok(existsSync(join(root, 'portal/src/pages', `${pathname}.astro`)), `${pathname} has no portal page`);
  }
});

test('tracing blocks are absent unless OTHALA_OTLP_ENDPOINT is set', () => {
  assert.equal('tracing' in render('kratos/kratos.yml'), false);
  assert.equal('tracing' in render('hydra/hydra.yml'), false);
  assert.equal('tracing' in render('kratos/kratos.yml', { OTHALA_OTLP_ENDPOINT: '' }), false);
});

test('tracing blocks use the fixed provider, service name and environment', () => {
  const env = { OTHALA_OTLP_ENDPOINT: 'alloy:4318' };
  for (const [template, service] of [['kratos/kratos.yml', 'kratos'], ['hydra/hydra.yml', 'hydra']]) {
    const t = render(template, env).tracing;
    assert.equal(t.provider, 'otel');
    assert.equal(t.service_name, service);
    assert.equal(t.deployment_environment, 'production');
    assert.equal(t.providers.otlp.server_url, 'alloy:4318');
    assert.equal(t.providers.otlp.sampling.sampling_ratio, 0.1);
  }
});

test('the e2e overlay turns off the breach check and lets every call extend', () => {
  const overlay = parse(readFileSync(join(root, 'e2e/kratos.e2e.yml'), 'utf8'));
  assert.deepEqual(overlay, { selfservice: { methods: { password: { config: { haveibeenpwned_enabled: false } } } }, session: { earliest_possible_extend: '2160h' } });
});

test('render refuses an empty Ory admin bind', () => {
  for (const [template, name] of [['kratos/kratos.yml', 'KRATOS_ADMIN_BIND_HOST'], ['hydra/hydra.yml', 'HYDRA_ADMIN_BIND_HOST']]) {
    for (const bad of ['', '  ']) {
      assert.throws(() => render(template, { [name]: bad }), `${name}=${JSON.stringify(bad)}`);
    }
    assert.doesNotThrow(() => render(template, { [name]: '0.0.0.0' }));
  }
});

const MAIL = {
  recovery_code: { code: '{{ .RecoveryCode }}', subject: /recovery code/i },
  login_code: { code: '{{ .LoginCode }}', subject: /to log in/i },
  verification_code: { code: '{{ .VerificationCode }}', subject: /verif/i },
};
const PARTS = ['subject', 'body.html', 'body.plaintext'];
const mailFiles = () => Object.keys(MAIL).flatMap((id) => PARTS.map((part) => `kratos/courier/${id}.${part}.gotmpl`));

test('kratos: every code email part is a vendored template', () => {
  const templates = render('kratos/kratos.yml').courier.templates;
  assert.deepEqual(Object.keys(templates).sort(), Object.keys(MAIL).sort());
  for (const id of Object.keys(MAIL)) {
    const { subject, body } = templates[id].valid.email;
    for (const [part, uri] of [['subject', subject], ['body.html', body.html], ['body.plaintext', body.plaintext]]) {
      assert.equal(uri, `file:///etc/config/kratos/courier/${id}.${part}.gotmpl`);
      assert.ok(existsSync(join(root, `kratos/courier/${id}.${part}.gotmpl`)), uri);
    }
  }
});

test('mail: subjects match the flow, bodies lead with the code and take the lifetime from Kratos', () => {
  for (const [id, { code, subject }] of Object.entries(MAIL)) {
    assert.match(renderText(`kratos/courier/${id}.subject.gotmpl`), subject);
    for (const part of ['body.html', 'body.plaintext']) {
      const body = renderText(`kratos/courier/${id}.${part}.gotmpl`);
      assert.ok(body.includes(code), `${id}.${part}`);
      assert.ok(body.includes('{{ .ExpiresInMinutes }}'), `${id}.${part}`);
      assert.doesNotMatch(body.slice(0, body.indexOf(code)), /\d/, `${id}.${part}`);
      assert.doesNotMatch(body, /15|code=|href|:\/\//, `${id}.${part}`);
    }
  }
});

test('mail: the household name renders into every part, escaped in HTML only', () => {
  const name = 'Tom & <Jerry>';
  for (const file of mailFiles()) {
    const out = renderText(file, { OTHALA_INSTANCE_NAME: name });
    if (file.endsWith('.html.gotmpl')) {
      assert.ok(out.includes('Tom &amp; &lt;Jerry&gt;'), file);
      assert.ok(!out.includes(name), file);
    } else {
      assert.ok(out.includes(name), file);
    }
  }
});

test('mail: render refuses a value carrying template delimiters', () => {
  for (const file of mailFiles()) {
    for (const bad of ['{{ .Identity }}', 'Acme {{', 'Acme }}']) {
      assert.throws(() => renderText(file, { OTHALA_INSTANCE_NAME: bad }), `${file} ${bad}`);
    }
  }
});

test('mail: no template reads the caller-set transient payload', () => {
  for (const file of mailFiles()) {
    assert.doesNotMatch(readFileSync(join(root, file), 'utf8'), /TransientPayload/, file);
  }
});

test('render refuses a line break in a value', () => {
  for (const bad of ['kp\nmalicious: true', 'kp\rx']) {
    assert.throws(() => renderText('kratos/kratos.yml', { KRATOS_PG_PASS: bad }), /KRATOS_PG_PASS contains a control character/);
  }
});

test('a backslash and a quote round-trip through a double-quoted scalar', () => {
  assert.equal(render('kratos/kratos.yml', { KRATOS_PG_PASS: 'a\\"b' }).dsn, 'postgres://kratos:a\\"b@postgres:5432/kratos?sslmode=disable');
});

test('render refuses DEL and the Unicode line breaks Go yaml honours', () => {
  for (const bad of ['\x7f', '\u0085', ' ', ' ']) {
    assert.throws(() => renderText('kratos/kratos.yml', { KRATOS_PG_PASS: `kp${bad}x: y` }), /KRATOS_PG_PASS contains a control character/);
  }
});

test('the OTLP endpoint is a quoted scalar in both Ory templates', () => {
  for (const file of ['kratos/kratos.yml', 'hydra/hydra.yml']) {
    assert.match(readFileSync(join(root, file), 'utf8'), /server_url: "\$\{OTHALA_OTLP_ENDPOINT\}"/, file);
  }
});

test('kratos: argon2 password hashing is bounded to a memory-hard cost', () => {
  const a = render('kratos/kratos.yml').hashers.argon2;
  assert.ok(parseInt(a.memory, 10) >= 64);
  assert.ok(a.iterations >= 2);
});

test('kratos: the email code is bounded at five tries and fifteen minutes', () => {
  const code = render('kratos/kratos.yml').selfservice.methods.code;
  assert.equal(code.enabled, true);
  assert.ok(code.config.max_submissions <= 5);
  assert.equal(code.config.lifespan, '15m');
});

test('kratos: login by code stays off (#30), recovery and verification by code stay on', () => {
  const code = render('kratos/kratos.yml').selfservice.methods.code;
  assert.notEqual(
    code.passwordless_enabled,
    true,
    'code.passwordless_enabled is true in kratos/kratos.yml: login by code answers an unknown address differently from a known one, ' +
      'so it tells an unauthenticated visitor whether an address has an account (#30). It must stay off until the replacement stack.',
  );
  assert.notEqual(code.mfa_enabled, true, 'code is no second factor');
  assert.equal(code.enabled, true, 'code recovery and verification need methods.code.enabled');
});

test('kratos: the recovery link method is not enabled', () => {
  const methods = render('kratos/kratos.yml').selfservice.methods;
  assert.ok(!methods.link || methods.link.enabled === false);
});

test('hydra: the token hook calls the portal with the hook bearer (unset, refresh chains are uncapped)', () => {
  assert.deepEqual(render('hydra/hydra.yml').oauth2.token_hook, {
    url: 'http://othala:4431/admin/token-hook',
    auth: { type: 'api_key', config: { in: 'header', name: 'Authorization', value: 'Bearer gate' } },
  });
});

test('hydra: subject identifiers are public only', () => {
  const types = render('hydra/hydra.yml').oidc?.subject_identifiers?.supported_types;
  assert.ok(types === undefined || (types.length === 1 && types[0] === 'public'));
});

test('both Postgres DSNs disable TLS and both OTLP exporters are plaintext, as documented', () => {
  const env = { OTHALA_OTLP_ENDPOINT: 'alloy:4318' };
  for (const template of ['kratos/kratos.yml', 'hydra/hydra.yml']) {
    const cfg = render(template, env);
    assert.match(cfg.dsn, /\?sslmode=disable$/, template);
    assert.equal(cfg.tracing.providers.otlp.insecure, true, template);
  }
});
