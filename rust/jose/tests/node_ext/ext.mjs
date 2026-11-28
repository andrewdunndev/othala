// The second Node half of the jose interop (jose/tests/row_node_interop.rs drives it, keys in ext-keys.json beside it):
// `node ext.mjs <issue|verify|jwe-issue|jwe-open> <ext-keys.json> [< bundle.json]`.
// No npm packages, and no jose source read. issue and verify are node.mjs's JWS protocol for the sizes it lacks (ES512,
// PS384, PS512). jwe-issue and jwe-open are compact JWE written from RFC 7516 5.1 and 5.2 and RFC 7518 sections 4 and 5:
// the CEK is wrapped or agreed here (AES-KW through webcrypto, AES-GCM key wrap, ECDH-ES with the section 4.6.2 Concat
// KDF, RSA-OAEP) and the content is sealed here (AES-GCM, or AES-CBC with the section 5.2.2.1 MAC-then-encrypt).
// jwe-open: stdin is jose's bundle; every token must open, and a token with a content tag byte flipped, a ciphertext
// byte flipped, its protected header changed (the additional authenticated data) or a kid no key has must not.
// jwe-issue: stdout is Node's bundle, with the same three damaged copies and a wrong-kid copy of each token.
import crypto from 'node:crypto';
import fs from 'node:fs';

const { subtle } = crypto.webcrypto;
const b64u = (buf) => Buffer.from(buf).toString('base64url');
const unb64u = (s) => Buffer.from(s, 'base64url');
const u32 = (n) => { const b = Buffer.alloc(4); b.writeUInt32BE(n); return b; };

// ---- JWS sizes node.mjs lacks -------------------------------------------------------------------------------------
const PSS = (hash) => ({ padding: crypto.constants.RSA_PKCS1_PSS_PADDING, saltLength: crypto.createHash(hash).digest().length });
const JWS = {
  ES512: { hash: 'sha512', opts: { dsaEncoding: 'ieee-p1363' } },
  PS384: { hash: 'sha384', opts: PSS('sha384') },
  PS512: { hash: 'sha512', opts: PSS('sha512') },
};
const jwsSign = (alg, jwk, input) =>
  crypto.sign(JWS[alg].hash, input, { key: crypto.createPrivateKey({ key: jwk, format: 'jwk' }), ...JWS[alg].opts });
const jwsVerify = (alg, jwk, input, sig) =>
  crypto.verify(JWS[alg].hash, input, { key: crypto.createPublicKey({ key: jwk, format: 'jwk' }), ...JWS[alg].opts }, sig);

const jwsCheck = (entry, keys) => {
  const parts = entry.token.split('.');
  if (parts.length !== 3) return 'not three segments';
  const header = JSON.parse(unb64u(parts[0]).toString());
  if (header.alg !== entry.alg) return `header alg ${header.alg}`;
  const jwk = keys.find((k) => k.kid === header.kid);
  if (!jwk) return `no key for kid ${header.kid}`;
  if (!jwsVerify(entry.alg, jwk, `${parts[0]}.${parts[1]}`, unb64u(parts[2]))) return 'bad signature';
  return unb64u(parts[1]).toString() === entry.payload ? null : 'payload differs';
};
const jwsFlip = (token) => {
  const [h, p, s] = token.split('.');
  const sig = unb64u(s);
  sig[sig.length >> 1] ^= 1;
  return `${h}.${p}.${b64u(sig)}`;
};

// ---- content encryption (RFC 7518 section 5) ----------------------------------------------------------------------
const ENCS = {
  A128GCM: { cek: 16, gcm: 'aes-128-gcm' },
  A192GCM: { cek: 24, gcm: 'aes-192-gcm' },
  A256GCM: { cek: 32, gcm: 'aes-256-gcm' },
  'A128CBC-HS256': { cek: 32, cbc: 'aes-128-cbc', hash: 'sha256', tlen: 16 },
  'A192CBC-HS384': { cek: 48, cbc: 'aes-192-cbc', hash: 'sha384', tlen: 24 },
  'A256CBC-HS512': { cek: 64, cbc: 'aes-256-cbc', hash: 'sha512', tlen: 32 },
};
const CONTENT_FAIL = 'content authentication failed';

// 5.2.2.1: the MAC covers A || IV || E || AL, AL the 64-bit big-endian bit length of A; the tag is its first T_LEN octets
const cbcTag = (e, macKey, aad, iv, ct) => {
  const al = Buffer.alloc(8);
  al.writeBigUInt64BE(BigInt(aad.length) * 8n);
  return crypto.createHmac(e.hash, macKey).update(Buffer.concat([aad, iv, ct, al])).digest().subarray(0, e.tlen);
};
const sealContent = (enc, cek, aad, plaintext) => {
  const e = ENCS[enc];
  if (e.gcm) {
    const iv = crypto.randomBytes(12);
    const c = crypto.createCipheriv(e.gcm, cek, iv, { authTagLength: 16 });
    c.setAAD(aad);
    const ct = Buffer.concat([c.update(plaintext), c.final()]);
    return { iv, ct, tag: c.getAuthTag() };
  }
  const half = e.cek / 2;
  const iv = crypto.randomBytes(16);
  const c = crypto.createCipheriv(e.cbc, cek.subarray(half), iv);
  const ct = Buffer.concat([c.update(plaintext), c.final()]);
  return { iv, ct, tag: cbcTag(e, cek.subarray(0, half), aad, iv, ct) };
};
const openContent = (enc, cek, aad, iv, ct, tag) => {
  const e = ENCS[enc];
  if (cek.length !== e.cek) throw new Error(`cek is ${cek.length} bytes, ${enc} wants ${e.cek}`);
  try {
    if (e.gcm) {
      const d = crypto.createDecipheriv(e.gcm, cek, iv, { authTagLength: 16 });
      d.setAAD(aad);
      d.setAuthTag(tag);
      return Buffer.concat([d.update(ct), d.final()]);
    }
    const half = e.cek / 2;
    const want = cbcTag(e, cek.subarray(0, half), aad, iv, ct);
    if (want.length !== tag.length || !crypto.timingSafeEqual(want, tag)) throw new Error('mac');
    const d = crypto.createDecipheriv(e.cbc, cek.subarray(half), iv);
    return Buffer.concat([d.update(ct), d.final()]);
  } catch {
    throw new Error(CONTENT_FAIL);
  }
};

// ---- key management (RFC 7518 section 4) --------------------------------------------------------------------------
const HMAC = { name: 'HMAC', hash: 'SHA-256' };
const kwKey = (k) => subtle.importKey('raw', k, 'AES-KW', false, ['wrapKey', 'unwrapKey']);
// AES-KW of RFC 3394 through webcrypto; an HMAC key is only a container for arbitrary-length raw bytes
const kwWrap = async (kek, cek) =>
  Buffer.from(await subtle.wrapKey('raw', await subtle.importKey('raw', cek, HMAC, true, ['sign']), await kwKey(kek), 'AES-KW'));
const kwUnwrap = async (kek, ek) =>
  Buffer.from(await subtle.exportKey('raw', await subtle.unwrapKey('raw', ek, await kwKey(kek), 'AES-KW', HMAC, true, ['sign'])));

// 4.6.2 Concat KDF (NIST SP 800-56A one-step, SHA-256): the counter from 1, then Z, then
// AlgorithmID || PartyUInfo || PartyVInfo || SuppPubInfo, each of the first three length-prefixed, SuppPubInfo the
// output length in bits
const lv = (b) => Buffer.concat([u32(b.length), b]);
const concatKdf = (z, bits, algorithmId, apu, apv) => {
  const info = Buffer.concat([lv(Buffer.from(algorithmId)), lv(apu), lv(apv), u32(bits)]);
  const out = [];
  for (let i = 1; out.length * 32 < bits / 8; i++) out.push(crypto.createHash('sha256').update(Buffer.concat([u32(i), z, info])).digest());
  return Buffer.concat(out).subarray(0, bits / 8);
};

const KW_BITS = { A128KW: 128, A192KW: 192, A256KW: 256, 'ECDH-ES+A128KW': 128, 'ECDH-ES+A192KW': 192, 'ECDH-ES+A256KW': 256 };
const GCMKW_BITS = { A128GCMKW: 128, A192GCMKW: 192, A256GCMKW: 256 };
const OAEP = { 'RSA-OAEP': 'sha1', 'RSA-OAEP-256': 'sha256' };
const publicJwk = (k) => { const { kty, crv, x, y } = k; return { kty, crv, x, y }; };

// Returns { cek, ek, extra } for a key; `extra` are header members the algorithm adds
const manage = async (alg, enc, jwk, apu, apv) => {
  if (alg === 'dir') return { cek: unb64u(jwk.k), ek: Buffer.alloc(0), extra: {} };
  const cek = crypto.randomBytes(ENCS[enc].cek);
  if (alg in KW_BITS && !alg.startsWith('ECDH')) return { cek, ek: await kwWrap(unb64u(jwk.k), cek), extra: {} };
  if (alg in GCMKW_BITS) {
    const iv = crypto.randomBytes(12);
    const c = crypto.createCipheriv(`aes-${GCMKW_BITS[alg]}-gcm`, unb64u(jwk.k), iv, { authTagLength: 16 });
    const ek = Buffer.concat([c.update(cek), c.final()]);
    return { cek, ek, extra: { iv: b64u(iv), tag: b64u(c.getAuthTag()) } };
  }
  if (alg in OAEP) {
    const key = crypto.createPublicKey({ key: jwk, format: 'jwk' });
    const ek = crypto.publicEncrypt({ key, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: OAEP[alg] }, cek);
    return { cek, ek, extra: {} };
  }
  if (alg.startsWith('ECDH-ES')) {
    const eph = crypto.generateKeyPairSync('ec', { namedCurve: jwk.crv });
    const z = crypto.diffieHellman({ privateKey: eph.privateKey, publicKey: crypto.createPublicKey({ key: publicJwk(jwk), format: 'jwk' }) });
    const extra = { epk: publicJwk(eph.publicKey.export({ format: 'jwk' })) };
    if (apu) extra.apu = b64u(apu);
    if (apv) extra.apv = b64u(apv);
    const [u, v] = [apu ?? Buffer.alloc(0), apv ?? Buffer.alloc(0)];
    if (alg === 'ECDH-ES') return { cek: concatKdf(z, ENCS[enc].cek * 8, enc, u, v), ek: Buffer.alloc(0), extra };
    const kek = concatKdf(z, KW_BITS[alg], alg, u, v);
    return { cek, ek: await kwWrap(kek, cek), extra };
  }
  throw new Error(`alg ${alg}`);
};

const recover = async (alg, enc, jwk, header, ek) => {
  if (alg === 'dir') return unb64u(jwk.k);
  if (alg in KW_BITS && !alg.startsWith('ECDH')) return kwUnwrap(unb64u(jwk.k), ek);
  if (alg in GCMKW_BITS) {
    const d = crypto.createDecipheriv(`aes-${GCMKW_BITS[alg]}-gcm`, unb64u(jwk.k), unb64u(header.iv), { authTagLength: 16 });
    d.setAuthTag(unb64u(header.tag));
    return Buffer.concat([d.update(ek), d.final()]);
  }
  if (alg in OAEP) {
    const key = crypto.createPrivateKey({ key: jwk, format: 'jwk' });
    return crypto.privateDecrypt({ key, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: OAEP[alg] }, ek);
  }
  if (alg.startsWith('ECDH-ES')) {
    const z = crypto.diffieHellman({
      privateKey: crypto.createPrivateKey({ key: jwk, format: 'jwk' }),
      publicKey: crypto.createPublicKey({ key: publicJwk(header.epk), format: 'jwk' }),
    });
    const [u, v] = [header.apu ? unb64u(header.apu) : Buffer.alloc(0), header.apv ? unb64u(header.apv) : Buffer.alloc(0)];
    if (alg === 'ECDH-ES') return concatKdf(z, ENCS[enc].cek * 8, enc, u, v);
    return kwUnwrap(concatKdf(z, KW_BITS[alg], alg, u, v), ek);
  }
  throw new Error(`alg ${alg}`);
};

// every (alg, key) Node seals and opens; a `dir` key is sized for one content algorithm, so it fixes that `enc`
const KW = ['A128KW', 'A192KW', 'A256KW', 'A128GCMKW', 'A192GCMKW', 'A256GCMKW'];
const CASES = [
  ...Object.keys(ENCS).map((enc) => ({ alg: 'dir', kid: `dir-${enc}`, encs: [enc] })),
  ...KW.map((alg) => ({ alg, kid: alg.toLowerCase(), encs: Object.keys(ENCS) })),
  ...['p256', 'p384', 'p521'].map((kid) => ({ alg: 'ECDH-ES', kid, encs: Object.keys(ENCS) })),
  ...['A128', 'A192', 'A256'].map((n) => ({ alg: `ECDH-ES+${n}KW`, kid: 'p256', encs: Object.keys(ENCS) })),
  ...['p384', 'p521'].map((kid) => ({ alg: 'ECDH-ES+A256KW', kid, encs: Object.keys(ENCS) })),
  ...['RSA-OAEP', 'RSA-OAEP-256'].map((alg) => ({ alg, kid: 'rsa-oaep', encs: Object.keys(ENCS) })),
];
const PAYLOAD = (alg, enc) => JSON.stringify({ iss: 'interop', alg, enc });

// RFC 7516 5.1: the protected header is the AAD as its base64url text; compact form is five dot-joined segments
const seal = async (alg, enc, jwk, kid, payload, apu, apv) => {
  const { cek, ek, extra } = await manage(alg, enc, jwk, apu, apv);
  const protectedText = b64u(JSON.stringify({ alg, enc, kid, ...extra }));
  const { iv, ct, tag } = sealContent(enc, cek, Buffer.from(protectedText, 'ascii'), Buffer.from(payload));
  return [protectedText, b64u(ek), b64u(iv), b64u(ct), b64u(tag)];
};
const open = async (entry, keys) => {
  const parts = entry.token.split('.');
  if (parts.length !== 5) return 'not five segments';
  const header = JSON.parse(unb64u(parts[0]).toString());
  if (header.alg !== entry.alg || header.enc !== entry.enc) return `header ${header.alg}/${header.enc}`;
  const jwk = keys[header.kid];
  if (!jwk) return `no key for kid ${header.kid}`;
  try {
    const cek = await recover(entry.alg, entry.enc, jwk, header, unb64u(parts[1]));
    const plain = openContent(entry.enc, cek, Buffer.from(parts[0], 'ascii'), unb64u(parts[2]), unb64u(parts[3]), unb64u(parts[4]));
    return plain.toString() === entry.payload ? null : 'payload differs';
  } catch (e) {
    // an unwrap that fails (AES-KW, GCM key wrap, OAEP) is a failure of the same kind: the content did not open
    return e.message === CONTENT_FAIL ? CONTENT_FAIL : `${CONTENT_FAIL} (key: ${e.message})`;
  }
};

const damage = {
  tag: (p) => { const t = unb64u(p[4]); t[0] ^= 1; return [p[0], p[1], p[2], p[3], b64u(t)]; },
  ciphertext: (p) => { const c = unb64u(p[3]); c[c.length >> 1] ^= 1; return [p[0], p[1], p[2], b64u(c), p[4]]; },
  // the same JSON with a space after the brace: only the authenticated bytes differ
  aad: (p) => [b64u(` ${unb64u(p[0]).toString()}`), p[1], p[2], p[3], p[4]],
};

const [mode, keysPath] = process.argv.slice(2);
const secrets = JSON.parse(fs.readFileSync(keysPath, 'utf8'));
let failed = 0;
const report = (ok, text) => {
  console.error(`${ok ? 'PASS' : 'FAIL'} ${text}`);
  if (!ok) failed++;
};
const stdin = () => JSON.parse(fs.readFileSync(0, 'utf8'));

if (mode === 'verify') {
  const bundle = stdin();
  const keys = bundle.jwks.keys;
  for (const t of bundle.tokens) {
    const why = jwsCheck(t, keys);
    report(why === null, `node verifies jose ${t.alg}${why ? ` (${why})` : ''}`);
  }
  for (const t of bundle.tampered) {
    const why = jwsCheck(t, keys);
    report(why === 'bad signature', `node refuses jose ${t.alg} with one signature byte flipped (${why})`);
  }
  for (const t of bundle.wrong_kid) {
    const why = jwsCheck(t, keys);
    report(why !== null && why.startsWith('no key for kid'), `node lookup fails for jose ${t.alg} with a wrong kid (${why})`);
  }
} else if (mode === 'issue') {
  const out = { tokens: [], tampered: [] };
  for (const [alg, jwk] of Object.entries(secrets.jws)) {
    const payload = JSON.stringify({ iss: 'interop', alg });
    const input = `${b64u(JSON.stringify({ alg, kid: jwk.kid }))}.${b64u(payload)}`;
    const token = `${input}.${b64u(jwsSign(alg, jwk, input))}`;
    out.tokens.push({ alg, kid: jwk.kid, token, payload });
    out.tampered.push({ alg, kid: jwk.kid, token: jwsFlip(token), payload });
  }
  process.stdout.write(JSON.stringify(out));
} else if (mode === 'jwe-open') {
  const bundle = stdin();
  const keys = secrets.jwe;
  const name = (t) => `${t.alg}/${t.enc} (${t.kid})`;
  for (const t of bundle.tokens) {
    const why = await open(t, keys);
    report(why === null, `node opens jose ${name(t)}${why ? ` (${why})` : ''}`);
  }
  for (const what of Object.keys(damage)) {
    for (const t of bundle[what]) {
      const why = await open(t, keys);
      report(why === CONTENT_FAIL, `node refuses jose ${name(t)} with the ${what} changed (${why})`);
    }
  }
  for (const t of bundle.wrong_kid) {
    const why = await open(t, keys);
    report(why !== null && why.startsWith('no key for kid'), `node lookup fails for jose ${name(t)} with a wrong kid (${why})`);
  }
} else if (mode === 'jwe-issue') {
  const out = { tokens: [], tag: [], ciphertext: [], aad: [], wrong_kid: [] };
  let n = 0;
  for (const { alg, kid, encs } of CASES) {
    for (const enc of encs) {
      const jwk = secrets.jwe[kid];
      const payload = PAYLOAD(alg, enc);
      // PartyUInfo and PartyVInfo on every other token, so ECDH-ES is proved with and without them
      const [apu, apv] = n++ % 2 ? [Buffer.from('Alice'), Buffer.from('Bob')] : [undefined, undefined];
      const parts = await seal(alg, enc, jwk, kid, payload, apu, apv);
      const item = (p, k = kid) => ({ alg, enc, kid: k, token: p.join('.'), payload });
      out.tokens.push(item(parts));
      for (const what of Object.keys(damage)) out[what].push(item(damage[what](parts)));
      out.wrong_kid.push(item(await seal(alg, enc, jwk, 'no-such-kid', payload, apu, apv), 'no-such-kid'));
    }
  }
  process.stdout.write(JSON.stringify(out));
} else {
  console.error('usage: ext.mjs <issue|verify|jwe-issue|jwe-open> <ext-keys.json>');
  process.exit(2);
}
process.exitCode = failed ? 1 : 0;
