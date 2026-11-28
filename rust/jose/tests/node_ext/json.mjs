// The third Node half of the jose interop (jose/tests/row_node_json.rs drives it): the JSON serializations of RFC 7515
// section 7.2 (JWS general and flattened) and RFC 7516 section 7.2 (JWE general and flattened), built and checked from
// node:crypto alone, no npm packages and no jose source read.
// `node json.mjs <issue|check> <jws-keys.json> <jwe-keys.json> [< bundle.json]`
// issue: stdout is Node's bundle, { jws: [{ name, doc, content }], jwe: [{ name, doc, content }] } (content: the payload or
//   the plaintext text): a general JWS over
//   two signatures (ES256 and EdDSA, each with its own kid and per-signature unprotected header), a flattened JWS under
//   each, a general JWE over two recipients (A128KW and ECDH-ES+A128KW, shared and per-recipient unprotected headers,
//   AAD) and two flattened JWEs with the same members (A128KW with A256CBC-HS512, ECDH-ES+A128KW with A128GCM).
// check: stdin is jose's bundle of the same shape; every signature must verify and every recipient must open, and, as
//   the control that these checks refuse anything, so must not a copy with one signature byte or the tag changed.
//   Refusals of what is wrong in the document are asserted on the jose side only.
// The header of an entry is the union of its three headers (protected, shared unprotected, per-recipient or
// per-signature unprotected); a name in two of them is an error here too (7515 7.2.1, 7516 7.2.1).
import crypto from 'node:crypto';
import fs from 'node:fs';

const { subtle } = crypto.webcrypto;
const b64u = (buf) => Buffer.from(buf).toString('base64url');
const unb64u = (s) => Buffer.from(s, 'base64url');
const u32 = (n) => { const b = Buffer.alloc(4); b.writeUInt32BE(n); return b; };

const [mode, jwsKeysPath, jweKeysPath] = process.argv.slice(2);
const jwsKeys = Object.values(JSON.parse(fs.readFileSync(jwsKeysPath, 'utf8')));
const jweKeys = JSON.parse(fs.readFileSync(jweKeysPath, 'utf8')).jwe;
const jwsKey = (kid) => jwsKeys.find((k) => k.kid === kid);

const union = (...headers) => {
  const out = {};
  for (const h of headers) {
    for (const [name, value] of Object.entries(h ?? {})) {
      if (name in out) throw new Error(`${name} is in two headers`);
      out[name] = value;
    }
  }
  return out;
};
const parseProtected = (text) => (text ? JSON.parse(unb64u(text).toString()) : {});

// ---- JWS (RFC 7515 5.1, 7.2) ---------------------------------------------------------------------------------------
const JWS = {
  ES256: (jwk) => ({ hash: 'sha256', key: jwk, opts: { dsaEncoding: 'ieee-p1363' } }),
  EdDSA: (jwk) => ({ hash: null, key: jwk, opts: {} }),
};
const jwsSign = (alg, jwk, input) => {
  const { hash, opts } = JWS[alg](jwk);
  return crypto.sign(hash, Buffer.from(input), { key: crypto.createPrivateKey({ key: jwk, format: 'jwk' }), ...opts });
};
const jwsVerify = (alg, jwk, input, sig) => {
  const { hash, opts } = JWS[alg](jwk);
  return crypto.verify(hash, Buffer.from(input), { key: crypto.createPublicKey({ key: jwk, format: 'jwk' }), ...opts }, sig);
};

// one signature of a JWS: the signing input is the protected text as written, a dot, the payload text
const signEntry = (alg, prot, header, payloadText) => {
  const protectedText = b64u(JSON.stringify(prot));
  const jwk = jwsKey(prot.kid ?? header.kid);
  const signature = b64u(jwsSign(alg, jwk, `${protectedText}.${payloadText}`));
  return { protected: protectedText, header, signature };
};

// the verdicts of a JWS document, one per signature: null when it verifies, else the reason
const jwsCheck = (doc, payload) => {
  if (unb64u(doc.payload).toString() !== payload) return [{ alg: '?', why: 'payload differs' }];
  return (doc.signatures ?? [doc]).map((e) => {
    try {
      const h = union(parseProtected(e.protected), e.header);
      const jwk = jwsKey(h.kid);
      if (!jwk) return { alg: h.alg, why: `no key for kid ${h.kid}` };
      const ok = jwsVerify(h.alg, jwk, `${e.protected ?? ''}.${doc.payload}`, unb64u(e.signature));
      return { alg: h.alg, why: ok ? null : 'bad signature' };
    } catch (err) {
      return { alg: '?', why: err.message };
    }
  });
};

// ---- JWE (RFC 7516 5.1, 7.2; content under RFC 7518 section 5, key management under section 4) --------------------
const ENCS = {
  A128GCM: { cek: 16, gcm: 'aes-128-gcm' },
  'A256CBC-HS512': { cek: 64, cbc: 'aes-256-cbc', hash: 'sha512', tlen: 32 },
};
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
const CONTENT_FAIL = 'content authentication failed';
const openContent = (enc, cek, aad, iv, ct, tag) => {
  try {
    return openContentRaw(enc, cek, aad, iv, ct, tag);
  } catch {
    throw new Error(CONTENT_FAIL);
  }
};
const openContentRaw = (enc, cek, aad, iv, ct, tag) => {
  const e = ENCS[enc];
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
};
// 5.1 step 14 and 5.2 step 14: the AAD is ASCII(protected), then a dot and ASCII(BASE64URL(AAD)) when there is an AAD
const contentAad = (protectedText, aadText) => Buffer.from(aadText === undefined ? protectedText : `${protectedText}.${aadText}`, 'ascii');

// AES-KW (RFC 3394) through webcrypto; an HMAC key is only a container for arbitrary-length raw bytes
const HMAC = { name: 'HMAC', hash: 'SHA-256' };
const kwKey = (k) => subtle.importKey('raw', k, 'AES-KW', false, ['wrapKey', 'unwrapKey']);
const kwWrap = async (kek, cek) =>
  Buffer.from(await subtle.wrapKey('raw', await subtle.importKey('raw', cek, HMAC, true, ['sign']), await kwKey(kek), 'AES-KW'));
const kwUnwrap = async (kek, ek) =>
  Buffer.from(await subtle.exportKey('raw', await subtle.unwrapKey('raw', ek, await kwKey(kek), 'AES-KW', HMAC, true, ['sign'])));
// 4.6.2 Concat KDF (SP 800-56A one-step, SHA-256), the key size 128 bits, no PartyUInfo or PartyVInfo
const lv = (b) => Buffer.concat([u32(b.length), b]);
const kdf128 = (z, algorithmId) =>
  crypto.createHash('sha256').update(Buffer.concat([u32(1), z, lv(Buffer.from(algorithmId)), lv(Buffer.alloc(0)), lv(Buffer.alloc(0)), u32(128)])).digest().subarray(0, 16);
const publicJwk = (k) => { const { kty, crv, x, y } = k; return { kty, crv, x, y }; };

// wraps the CEK for one recipient: { header (the per-recipient unprotected header), ek }
const wrapFor = async (alg, kid, cek) => {
  const jwk = jweKeys[kid];
  if (alg === 'A128KW') return { header: { alg, kid }, ek: await kwWrap(unb64u(jwk.k), cek) };
  const eph = crypto.generateKeyPairSync('ec', { namedCurve: jwk.crv });
  const z = crypto.diffieHellman({ privateKey: eph.privateKey, publicKey: crypto.createPublicKey({ key: publicJwk(jwk), format: 'jwk' }) });
  const epk = publicJwk(eph.publicKey.export({ format: 'jwk' }));
  return { header: { alg, kid, epk }, ek: await kwWrap(kdf128(z, alg), cek) };
};
const unwrapFor = async (header, ek) => {
  const jwk = jweKeys[header.kid];
  if (!jwk) throw new Error(`no key for kid ${header.kid}`);
  if (header.alg === 'A128KW') return kwUnwrap(unb64u(jwk.k), ek);
  if (header.alg !== 'ECDH-ES+A128KW') throw new Error(`alg ${header.alg}`);
  const z = crypto.diffieHellman({
    privateKey: crypto.createPrivateKey({ key: jwk, format: 'jwk' }),
    publicKey: crypto.createPublicKey({ key: publicJwk(header.epk), format: 'jwk' }),
  });
  return kwUnwrap(kdf128(z, header.alg), ek);
};

// a JWE over `recipients` ([{ alg, kid }]): the general form for more than one, the flattened for one
const sealJwe = async (enc, recipients, shared, aad, plaintext) => {
  const cek = crypto.randomBytes(ENCS[enc].cek);
  const wrapped = await Promise.all(recipients.map((r) => wrapFor(r.alg, r.kid, cek)));
  const protectedText = b64u(JSON.stringify({ enc }));
  const aadText = aad === undefined ? undefined : b64u(aad);
  const { iv, ct, tag } = sealContent(enc, cek, contentAad(protectedText, aadText), Buffer.from(plaintext));
  const doc = { protected: protectedText, unprotected: shared, ...(aadText === undefined ? {} : { aad: aadText }) };
  const parts = wrapped.map((w) => ({ header: w.header, encrypted_key: b64u(w.ek) }));
  Object.assign(doc, parts.length === 1 ? parts[0] : { recipients: parts });
  return { ...doc, iv: b64u(iv), ciphertext: b64u(ct), tag: b64u(tag) };
};

// the verdicts of a JWE document, one per recipient: null when it opens to `plaintext`, else the reason
const jweCheck = async (doc, plaintext) => {
  const entries = doc.recipients ?? [doc];
  const out = [];
  for (const e of entries) {
    let h = { alg: '?' };
    try {
      h = union(parseProtected(doc.protected), doc.unprotected, e.header);
      const cek = await unwrapFor(h, unb64u(e.encrypted_key));
      const aad = contentAad(doc.protected, doc.aad);
      const plain = openContent(h.enc, cek, aad, unb64u(doc.iv), unb64u(doc.ciphertext), unb64u(doc.tag));
      out.push({ alg: h.alg, why: plain.toString() === plaintext ? null : 'plaintext differs' });
    } catch (err) {
      out.push({ alg: h.alg, why: err.message });
    }
  }
  return out;
};

const flipByte = (text) => { const b = unb64u(text); b[b.length >> 1] ^= 1; return b64u(b); };

// ---- the modes -------------------------------------------------------------------------------------------------------
let failed = 0;
const report = (ok, text) => {
  console.error(`${ok ? 'PASS' : 'FAIL'} ${text}`);
  if (!ok) failed++;
};

if (mode === 'issue') {
  const payload = JSON.stringify({ iss: 'interop', note: 'json serializations, é' });
  const payloadText = b64u(payload);
  // ES256 keeps its kid in the unprotected header and EdDSA in the protected one, so both places are read
  const es = signEntry('ES256', { alg: 'ES256' }, { kid: jwsKeys.find((k) => k.alg === 'ES256').kid }, payloadText);
  const ed = signEntry('EdDSA', { alg: 'EdDSA', kid: jwsKeys.find((k) => k.alg === 'EdDSA').kid }, { 'x-note': 'unprotected' }, payloadText);
  const jws = [
    { name: 'general', doc: { payload: payloadText, signatures: [es, ed] }, content: payload },
    { name: 'flattened ES256', doc: { payload: payloadText, ...es }, content: payload },
    { name: 'flattened EdDSA', doc: { payload: payloadText, ...ed }, content: payload },
  ];
  const plaintext = 'the plaintext of a JWE JSON serialization';
  const aad = Buffer.from('interop additional authenticated data');
  const shared = { 'x-shared': 'unprotected' };
  const both = [{ alg: 'A128KW', kid: 'a128kw' }, { alg: 'ECDH-ES+A128KW', kid: 'p256' }];
  const jwe = [
    { name: 'general', doc: await sealJwe('A128GCM', both, shared, aad, plaintext), content: plaintext },
    { name: 'flattened A128KW', doc: await sealJwe('A256CBC-HS512', [both[0]], shared, aad, plaintext), content: plaintext },
    { name: 'flattened ECDH-ES+A128KW', doc: await sealJwe('A128GCM', [both[1]], shared, aad, plaintext), content: plaintext },
  ];
  process.stdout.write(JSON.stringify({ jws, jwe }));
} else if (mode === 'check') {
  const bundle = JSON.parse(fs.readFileSync(0, 'utf8'));
  for (const { name, doc, content: payload } of bundle.jws) {
    const signatures = doc.signatures ?? [doc];
    jwsCheck(doc, payload).forEach((v) => report(v.why === null, `node verifies jose jws ${name} ${v.alg}${v.why ? ` (${v.why})` : ''}`));
    signatures.forEach((_, i) => {
      const damaged = structuredClone(doc);
      const target = damaged.signatures ? damaged.signatures[i] : damaged;
      target.signature = flipByte(target.signature);
      const v = jwsCheck(damaged, payload)[i];
      report(v.why === 'bad signature', `node refuses jose jws ${name} ${v.alg} with a signature byte changed (${v.why})`);
    });
  }
  for (const { name, doc, content: plaintext } of bundle.jwe) {
    for (const v of await jweCheck(doc, plaintext)) report(v.why === null, `node opens jose jwe ${name} ${v.alg}${v.why ? ` (${v.why})` : ''}`);
    const damaged = { ...doc, tag: flipByte(doc.tag) };
    for (const v of await jweCheck(damaged, plaintext)) report(v.why === CONTENT_FAIL, `node refuses jose jwe ${name} ${v.alg} with the tag changed (${v.why})`);
  }
} else {
  console.error('usage: json.mjs <issue|check> <jws-keys.json> <jwe-keys.json>');
  process.exit(2);
}
process.exitCode = failed ? 1 : 0;
