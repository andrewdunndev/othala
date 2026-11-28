// The Node half of the jose interop (rust/jose/tests/row_node_interop.rs drives it): `node node.mjs <issue|verify> <keys.json> [< bundle.json]`.
// No npm packages, and no jose source read: a token is split, decoded and checked with node:crypto alone.
// verify: stdin is jose's bundle; every token must verify, a tampered one and a wrong-kid one must not.
// issue: stdout is Node's bundle for jose to verify (and a tampered copy of each token).
import crypto from 'node:crypto';
import fs from 'node:fs';

const PAYLOAD = (alg) => JSON.stringify({ iss: 'interop', alg });
const b64u = (buf) => Buffer.from(buf).toString('base64url');
const unb64u = (s) => Buffer.from(s, 'base64url');
const PSS = { padding: crypto.constants.RSA_PKCS1_PSS_PADDING, saltLength: crypto.constants.RSA_PSS_SALTLEN_DIGEST };
const ALGS = {
  RS256: { hash: 'sha256', opts: {} },
  PS256: { hash: 'sha256', opts: PSS },
  ES256: { hash: 'sha256', opts: { dsaEncoding: 'ieee-p1363' } },
  ES384: { hash: 'sha384', opts: { dsaEncoding: 'ieee-p1363' } },
  EdDSA: { hash: null, opts: {} },
  HS256: { hash: 'sha256', mac: true },
};

const sign = (alg, jwk, input) => {
  const a = ALGS[alg];
  if (a.mac) return crypto.createHmac(a.hash, unb64u(jwk.k)).update(input).digest();
  const key = crypto.createPrivateKey({ key: jwk, format: 'jwk' });
  return crypto.sign(a.hash, input, { key, ...a.opts });
};

// verifies with the key a JWKS entry (or the shared oct key) gives; a malformed token is a plain false
const verify = (alg, jwk, input, sig) => {
  const a = ALGS[alg];
  if (a.mac) {
    const mac = crypto.createHmac(a.hash, unb64u(jwk.k)).update(input).digest();
    return mac.length === sig.length && crypto.timingSafeEqual(mac, sig);
  }
  const key = crypto.createPublicKey({ key: jwk, format: 'jwk' });
  return crypto.verify(a.hash, input, { key, ...a.opts }, sig);
};

// the header kid selects the key; the entry's alg, never the header's, selects the algorithm
const check = (entry, keys) => {
  const parts = entry.token.split('.');
  if (parts.length !== 3) return 'not three segments';
  const header = JSON.parse(unb64u(parts[0]).toString());
  if (header.alg !== entry.alg) return `header alg ${header.alg}`;
  const jwk = keys.find((k) => k.kid === header.kid);
  if (!jwk) return `no key for kid ${header.kid}`;
  if (!verify(entry.alg, jwk, `${parts[0]}.${parts[1]}`, unb64u(parts[2]))) return 'bad signature';
  return unb64u(parts[1]).toString() === entry.payload ? null : 'payload differs';
};

const flip = (token) => {
  const [h, p, s] = token.split('.');
  const sig = unb64u(s);
  sig[sig.length >> 1] ^= 1;
  return `${h}.${p}.${b64u(sig)}`;
};

const [mode, keysPath] = process.argv.slice(2);
const secrets = JSON.parse(fs.readFileSync(keysPath, 'utf8'));
let failed = 0;
const report = (ok, text) => {
  console.error(`${ok ? 'PASS' : 'FAIL'} ${text}`);
  if (!ok) failed++;
};

if (mode === 'verify') {
  const bundle = JSON.parse(fs.readFileSync(0, 'utf8'));
  const keys = [...bundle.jwks.keys, secrets.HS256];
  for (const t of bundle.tokens) {
    const why = check(t, keys);
    report(why === null, `node verifies jose ${t.alg}${why ? ` (${why})` : ''}`);
  }
  for (const t of bundle.tampered) {
    const why = check(t, keys);
    report(why === 'bad signature', `node refuses jose ${t.alg} with one signature byte flipped (${why})`);
  }
  for (const t of bundle.wrong_kid) {
    const why = check(t, keys);
    report(why !== null && why.startsWith('no key for kid'), `node lookup fails for jose ${t.alg} with a wrong kid (${why})`);
  }
} else if (mode === 'issue') {
  const out = { tokens: [], tampered: [] };
  for (const [alg, jwk] of Object.entries(secrets)) {
    const payload = PAYLOAD(alg);
    const input = `${b64u(JSON.stringify({ alg, kid: jwk.kid }))}.${b64u(payload)}`;
    const token = `${input}.${b64u(sign(alg, jwk, input))}`;
    out.tokens.push({ alg, kid: jwk.kid, token, payload });
    out.tampered.push({ alg, kid: jwk.kid, token: flip(token), payload });
  }
  process.stdout.write(JSON.stringify(out));
} else {
  console.error('usage: node.mjs <issue|verify> <keys.json>');
  process.exit(2);
}
process.exit(failed ? 1 : 0);
