//! Black-box interop with Node's crypto, both directions (CONTRACT R68), run by `just interop-jose` (the tests are
//! `#[ignore]`d so `cargo test` on an image without node skips them; the recipe passes `--ignored`).
//!
//! Node is the oracle and shares no code with this crate: `vectors/node-interop/node.mjs` reads only the committed keys
//! of `keys.json` (RFC 7520, RFC 7518, RFC 8037 and a derived P-384 vector, never generated) and the public JWKS this
//! test hands it, and checks with `node:crypto` alone. `INTEROP_NODE` names another Node half, so a seeded fault in a
//! copy of it is provable.
//!
//! Two Node halves run: `node.mjs` (JWS: RS256, PS256, ES256, ES384, EdDSA, HS256) and `ext.mjs` (JWS sizes `node.mjs`
//! lacks: ES512, PS384, PS512; and compact JWE, both directions), with `ext-keys.json` for its keys. `INTEROP_NODE_EXT`
//! names another `ext.mjs`. The second half is a second file because SOURCES.toml pins the first one's bytes.
#![cfg(all(feature = "rsa-sign", feature = "rsa-decrypt", feature = "es512"))]

mod common_jwe;

use std::collections::BTreeMap;
use std::io::Write;
use std::process::{Command, Stdio};

use base::{b64url_decode, b64url_encode};
use jose::{
    A128CbcHs256, A128Gcm, A128GcmKw, A128Kw, A192CbcHs384, A192Gcm, A192GcmKw, A192Kw,
    A256CbcHs512, A256Gcm, A256GcmKw, A256Kw, Alg, BlindedKeyAlg, Dir, EcdhEs, EcdhEsA128Kw,
    EcdhEsA192Kw, EcdhEsA256Kw, EdDsa, Enc, ErrorKind, Es256, Es384, Es512, Header, Hs256, Jwe,
    JwkSet, Jws, KeyAlg, Kid, LocalAlg, Ps256, Ps384, Ps512, Rs256, RsaOaep, RsaOaep256, SecretJwk,
    Unsigned,
};
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;

/// One Node half with the keys it reads and the JWS algorithms it covers.
struct Half {
    /// The environment variable that names another script, for a seeded fault in a copy.
    env: &'static str,
    script: &'static str,
    keys_path: &'static str,
    keys: &'static str,
    /// The member of the keys file that holds the JWS keys, when they are not the top level.
    section: Option<&'static str>,
    algs: &'static [&'static str],
}

const CORE: Half = Half {
    env: "INTEROP_NODE",
    script: concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../vectors/node-interop/node.mjs"
    ),
    keys_path: concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../vectors/node-interop/keys.json"
    ),
    keys: include_str!("../../vectors/node-interop/keys.json"),
    section: None,
    algs: &["RS256", "PS256", "ES256", "ES384", "EdDSA", "HS256"],
};

const EXT: Half = Half {
    env: "INTEROP_NODE_EXT",
    script: concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../vectors/node-interop/ext.mjs"
    ),
    keys_path: concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../vectors/node-interop/ext-keys.json"
    ),
    keys: include_str!("../../vectors/node-interop/ext-keys.json"),
    section: Some("jws"),
    algs: &["ES512", "PS384", "PS512"],
};
/// The members that make a JWK private, dropped to publish it.
const PRIVATE: [&str; 7] = ["d", "p", "q", "dp", "dq", "qi", "k"];

type Fail = Box<dyn std::error::Error>;
type Members = BTreeMap<String, Box<RawValue>>;

/// One token of a bundle; Node's `kid` member is read past.
#[derive(Serialize, Deserialize)]
struct Item {
    alg: String,
    token: String,
    payload: String,
}

#[derive(Serialize)]
struct Jwks {
    keys: Vec<Members>,
}

#[derive(Serialize)]
struct Issued {
    jwks: Jwks,
    tokens: Vec<Item>,
    tampered: Vec<Item>,
    wrong_kid: Vec<Item>,
}

#[derive(Deserialize)]
struct Received {
    tokens: Vec<Item>,
    tampered: Vec<Item>,
}

/// Runs the Node half; returns its exit success and its stderr (the PASS and FAIL lines) and stdout.
fn node(half: &Half, mode: &str, stdin: &str) -> Result<(bool, String, String), Fail> {
    let script = std::env::var(half.env).unwrap_or_else(|_| half.script.to_owned());
    let mut child = Command::new("node")
        .args([script.as_str(), mode, half.keys_path])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let mut pipe = child.stdin.take().ok_or("no stdin")?;
    pipe.write_all(stdin.as_bytes())?;
    drop(pipe);
    let out = child.wait_with_output()?;
    Ok((
        out.status.success(),
        String::from_utf8(out.stderr)?,
        String::from_utf8(out.stdout)?,
    ))
}

fn payload(alg: &str) -> String {
    format!(r#"{{"iss":"interop","alg":"{alg}"}}"#)
}

/// The committed key for `alg`: its `kid` and its JWK text.
fn key(half: &Half, alg: &str) -> Result<(String, Members), Fail> {
    let mut keys: BTreeMap<String, Members> = match half.section {
        None => serde_json::from_str(half.keys)?,
        Some(name) => {
            let root: BTreeMap<String, Box<RawValue>> = serde_json::from_str(half.keys)?;
            serde_json::from_str(root.get(name).ok_or("no such section")?.get())?
        }
    };
    let jwk = keys.remove(alg).ok_or("key missing")?;
    let kid = serde_json::from_str(jwk.get("kid").ok_or("no kid")?.get())?;
    Ok((kid, jwk))
}

fn sign_local<A: LocalAlg>(jwk: &str, kid: &str, payload: &str) -> Result<String, Fail> {
    let key = SecretJwk::decode(jwk.as_bytes())?.signing_key::<A>()?;
    let header = Header::<A>::new().with_kid(Kid::new(kid)?);
    Ok(Unsigned::<A>::jws(header, payload.as_bytes())?
        .sign(&key)?
        .as_str()
        .to_owned())
}

fn sign_rsa<A: jose::BlindedAlg>(jwk: &str, kid: &str, payload: &str) -> Result<String, Fail> {
    let key = SecretJwk::decode(jwk.as_bytes())?.signing_key::<A>()?;
    let header = Header::<A>::new().with_kid(Kid::new(kid)?);
    let mut entropy = testkit::seeded(7);
    let token = Unsigned::<A>::jws(header, payload.as_bytes())?.sign_blinded(&key, &mut entropy)?;
    Ok(token.as_str().to_owned())
}

fn sign(alg: &str, jwk: &str, kid: &str, payload: &str) -> Result<String, Fail> {
    match alg {
        "RS256" => sign_rsa::<Rs256>(jwk, kid, payload),
        "PS256" => sign_rsa::<Ps256>(jwk, kid, payload),
        "PS384" => sign_rsa::<Ps384>(jwk, kid, payload),
        "PS512" => sign_rsa::<Ps512>(jwk, kid, payload),
        "ES512" => sign_local::<Es512>(jwk, kid, payload),
        "ES256" => sign_local::<Es256>(jwk, kid, payload),
        "ES384" => sign_local::<Es384>(jwk, kid, payload),
        "EdDSA" => sign_local::<EdDsa>(jwk, kid, payload),
        "HS256" => sign_local::<Hs256>(jwk, kid, payload),
        other => Err(format!("unknown alg {other}").into()),
    }
}

fn verify_with<A: Alg>(jwk: &str, token: &str) -> Result<Vec<u8>, jose::Error> {
    let key = SecretJwk::decode(jwk.as_bytes())?.verify_key::<A>()?;
    Ok(Jws::parse(token)?.verify(&key)?.bytes().to_vec())
}

fn verify(alg: &str, jwk: &str, token: &str) -> Result<Vec<u8>, jose::Error> {
    match alg {
        "RS256" => verify_with::<Rs256>(jwk, token),
        "PS256" => verify_with::<Ps256>(jwk, token),
        "PS384" => verify_with::<Ps384>(jwk, token),
        "PS512" => verify_with::<Ps512>(jwk, token),
        "ES512" => verify_with::<Es512>(jwk, token),
        "ES256" => verify_with::<Es256>(jwk, token),
        "ES384" => verify_with::<Es384>(jwk, token),
        "EdDSA" => verify_with::<EdDsa>(jwk, token),
        "HS256" => verify_with::<Hs256>(jwk, token),
        _ => Err(ErrorKind::UnsupportedAlg.into()),
    }
}

/// The token with one character of its signature swapped for another.
fn flip(token: &str) -> Result<String, Fail> {
    let (head, signature) = token.rsplit_once('.').ok_or("not compact")?;
    let at = signature.len() / 2;
    let swapped = signature
        .char_indices()
        .map(|(i, c)| {
            if i == at {
                if c == 'A' { 'B' } else { 'A' }
            } else {
                c
            }
        })
        .collect::<String>();
    Ok(format!("{head}.{swapped}"))
}

fn issue(half: &Half) -> Result<Issued, Fail> {
    let mut issued = Issued {
        jwks: Jwks { keys: vec![] },
        tokens: vec![],
        tampered: vec![],
        wrong_kid: vec![],
    };
    for &alg in half.algs {
        let (kid, mut members) = key(half, alg)?;
        let (jwk, payload) = (serde_json::to_string(&members)?, payload(alg));
        let item = |token: String| Item {
            alg: alg.to_owned(),
            token,
            payload: payload.clone(),
        };
        let token = sign(alg, &jwk, &kid, &payload)?;
        let tampered = flip(&token)?;
        assert_ne!(tampered, token, "{alg}: the tamper changed nothing");
        issued.tampered.push(item(tampered));
        issued.tokens.push(item(token));
        // signed with the right key under a kid the JWKS does not hold, so only the lookup can refuse it
        issued
            .wrong_kid
            .push(item(sign(alg, &jwk, "no-such-kid", &payload)?));
        if alg != "HS256" {
            for name in PRIVATE {
                members.remove(name);
            }
            issued.jwks.keys.push(members);
        }
    }
    // the published set is one jose itself accepts as public keys
    let set = jose::JwkSet::decode_public(serde_json::to_string(&issued.jwks)?.as_bytes())?;
    assert_eq!(
        set.entries().len(),
        half.algs.iter().filter(|alg| **alg != "HS256").count(),
        "jose dropped a published key"
    );
    Ok(issued)
}

/// Node verifies every token this crate issues, refuses each with one signature character changed, and finds no key
/// for the wrong `kid`; under every algorithm of both halves.
#[test]
#[ignore = "needs node; run by `just interop-jose`"]
fn node_verifies_what_jose_issues() -> Result<(), Fail> {
    for half in [&CORE, &EXT] {
        let n = half.algs.len();
        let (ok, report, _) = node(half, "verify", &serde_json::to_string(&issue(half)?)?)?;
        assert!(ok, "node refused: {report}");
        for what in [
            "node verifies jose",
            "node refuses jose",
            "node lookup fails for jose",
        ] {
            let got = report
                .lines()
                .filter(|l| l.starts_with("PASS ") && l.contains(what))
                .count();
            assert_eq!(got, n, "{what}: {report}");
        }
        assert!(!report.contains("FAIL"), "{report}");
    }
    Ok(())
}

/// This crate verifies every token Node issues, and refuses each with one signature byte changed as `BadSignature`.
#[test]
#[ignore = "needs node; run by `just interop-jose`"]
fn jose_verifies_what_node_issues() -> Result<(), Fail> {
    for half in [&CORE, &EXT] {
        let (ok, report, out) = node(half, "issue", "")?;
        assert!(ok, "node failed to issue: {report}");
        let bundle: Received = serde_json::from_str(&out)?;
        assert_eq!(bundle.tokens.len(), half.algs.len());
        assert_eq!(bundle.tampered.len(), half.algs.len());
        for (item, &alg) in bundle.tokens.iter().zip(half.algs) {
            assert_eq!(item.alg, alg);
            let jwk = serde_json::to_string(&key(half, &item.alg)?.1)?;
            assert_eq!(
                verify(&item.alg, &jwk, &item.token)?,
                item.payload.as_bytes(),
                "{alg}"
            );
        }
        for (item, &alg) in bundle.tampered.iter().zip(half.algs) {
            let jwk = serde_json::to_string(&key(half, &item.alg)?.1)?;
            let got = verify(&item.alg, &jwk, &item.token).map_err(|e| e.kind());
            assert_eq!(got, Err(ErrorKind::BadSignature), "{alg}");
        }
    }
    Ok(())
}

// ---- compact JWE ---------------------------------------------------------------------------------------------------

/// The content algorithms, each with the `dir` key sized for it.
const ENCS: [&str; 6] = [
    "A128GCM",
    "A192GCM",
    "A256GCM",
    "A128CBC-HS256",
    "A192CBC-HS384",
    "A256CBC-HS512",
];

/// Every (alg, key `kid`) pair that runs under each of `ENCS`. A `dir` key fixes its `enc`, so `dir` is one case per
/// content algorithm (kid `dir-<enc>`), added by `pairs`. RSA-OAEP and RSA-OAEP-256 share one RSA-2048 key, and the
/// ECDH-ES key-wrap algorithms run on P-256 with ECDH-ES+A256KW also on P-384 and P-521. Left out: ECDH-ES on X25519
/// (this crate has no X25519), and RSA1_5 (this crate refuses it, RFC 8725 2.1).
const KEY_CASES: [(&str, &str); 16] = [
    ("A128KW", "a128kw"),
    ("A192KW", "a192kw"),
    ("A256KW", "a256kw"),
    ("A128GCMKW", "a128gcmkw"),
    ("A192GCMKW", "a192gcmkw"),
    ("A256GCMKW", "a256gcmkw"),
    ("ECDH-ES", "p256"),
    ("ECDH-ES", "p384"),
    ("ECDH-ES", "p521"),
    ("ECDH-ES+A128KW", "p256"),
    ("ECDH-ES+A192KW", "p256"),
    ("ECDH-ES+A256KW", "p256"),
    ("ECDH-ES+A256KW", "p384"),
    ("ECDH-ES+A256KW", "p521"),
    ("RSA-OAEP", "rsa-oaep"),
    ("RSA-OAEP-256", "rsa-oaep"),
];

/// A JWE as the halves pass it: the algorithms and `kid` it was made under, the compact text and the payload.
#[derive(Serialize, Deserialize, Clone)]
struct Jwe5 {
    alg: String,
    enc: String,
    kid: String,
    token: String,
    payload: String,
}

/// What a JWE half hands over: the tokens, and each token again with one thing changed.
#[derive(Serialize, Deserialize)]
struct JweBundle {
    tokens: Vec<Jwe5>,
    tag: Vec<Jwe5>,
    ciphertext: Vec<Jwe5>,
    aad: Vec<Jwe5>,
    wrong_kid: Vec<Jwe5>,
}

fn jwe_payload(alg: &str, enc: &str) -> String {
    format!(r#"{{"iss":"interop","alg":"{alg}","enc":"{enc}"}}"#)
}

/// The 102 (alg, enc, kid) pairs: `dir` once per content algorithm, every other case under all six.
fn pairs() -> Vec<(String, String, String)> {
    let mut out: Vec<(String, String, String)> = ENCS
        .iter()
        .map(|enc| ("dir".to_owned(), (*enc).to_owned(), format!("dir-{enc}")))
        .collect();
    for (alg, kid) in KEY_CASES {
        for enc in ENCS {
            out.push((alg.to_owned(), enc.to_owned(), kid.to_owned()));
        }
    }
    out
}

/// The JWE keys of `ext-keys.json` by `kid`, as the JWK text each decodes from.
fn jwe_keys() -> Result<BTreeMap<String, Members>, Fail> {
    let mut root: BTreeMap<String, Box<RawValue>> = serde_json::from_str(EXT.keys)?;
    Ok(serde_json::from_str(
        root.remove("jwe").ok_or("no jwe keys")?.get(),
    )?)
}

fn seal_with<K: KeyAlg, E: Enc>(jwk: &str, plaintext: &str, seed: u64) -> Result<String, Fail> {
    let key = SecretJwk::decode(jwk.as_bytes())?.encrypt_key::<K>()?;
    let mut entropy = testkit::seeded(seed);
    Ok(key
        .encrypt::<E>(plaintext.as_bytes(), &mut entropy)?
        .as_str()
        .to_owned())
}

fn seal_enc<K: KeyAlg>(enc: &str, jwk: &str, plaintext: &str, seed: u64) -> Result<String, Fail> {
    match enc {
        "A128GCM" => seal_with::<K, A128Gcm>(jwk, plaintext, seed),
        "A192GCM" => seal_with::<K, A192Gcm>(jwk, plaintext, seed),
        "A256GCM" => seal_with::<K, A256Gcm>(jwk, plaintext, seed),
        "A128CBC-HS256" => seal_with::<K, A128CbcHs256>(jwk, plaintext, seed),
        "A192CBC-HS384" => seal_with::<K, A192CbcHs384>(jwk, plaintext, seed),
        "A256CBC-HS512" => seal_with::<K, A256CbcHs512>(jwk, plaintext, seed),
        other => Err(format!("unknown enc {other}").into()),
    }
}

/// A compact JWE this crate seals under `alg` and `enc` for the key `jwk`.
fn seal_jwe(alg: &str, enc: &str, jwk: &str, plaintext: &str, seed: u64) -> Result<String, Fail> {
    match alg {
        "dir" => seal_enc::<Dir>(enc, jwk, plaintext, seed),
        "A128KW" => seal_enc::<A128Kw>(enc, jwk, plaintext, seed),
        "A192KW" => seal_enc::<A192Kw>(enc, jwk, plaintext, seed),
        "A256KW" => seal_enc::<A256Kw>(enc, jwk, plaintext, seed),
        "A128GCMKW" => seal_enc::<A128GcmKw>(enc, jwk, plaintext, seed),
        "A192GCMKW" => seal_enc::<A192GcmKw>(enc, jwk, plaintext, seed),
        "A256GCMKW" => seal_enc::<A256GcmKw>(enc, jwk, plaintext, seed),
        "ECDH-ES" => seal_enc::<EcdhEs>(enc, jwk, plaintext, seed),
        "ECDH-ES+A128KW" => seal_enc::<EcdhEsA128Kw>(enc, jwk, plaintext, seed),
        "ECDH-ES+A192KW" => seal_enc::<EcdhEsA192Kw>(enc, jwk, plaintext, seed),
        "ECDH-ES+A256KW" => seal_enc::<EcdhEsA256Kw>(enc, jwk, plaintext, seed),
        "RSA-OAEP" => seal_enc::<RsaOaep>(enc, jwk, plaintext, seed),
        "RSA-OAEP-256" => seal_enc::<RsaOaep256>(enc, jwk, plaintext, seed),
        other => Err(format!("unknown alg {other}").into()),
    }
}

fn open_oaep_with<K: BlindedKeyAlg, E: Enc>(
    jwk: &str,
    token: &str,
) -> Result<Vec<u8>, jose::Error> {
    let key = SecretJwk::decode(jwk.as_bytes())?.decrypt_key::<K>()?;
    let mut entropy = testkit::seeded(9);
    Jwe::parse(token)?
        .decrypt_blinded::<K, E>(&key, &mut entropy)
        .map(|p| p.bytes().to_vec())
}

fn open_oaep<K: BlindedKeyAlg>(enc: &str, jwk: &str, token: &str) -> Result<Vec<u8>, jose::Error> {
    match enc {
        "A128GCM" => open_oaep_with::<K, A128Gcm>(jwk, token),
        "A192GCM" => open_oaep_with::<K, A192Gcm>(jwk, token),
        "A256GCM" => open_oaep_with::<K, A256Gcm>(jwk, token),
        "A128CBC-HS256" => open_oaep_with::<K, A128CbcHs256>(jwk, token),
        "A192CBC-HS384" => open_oaep_with::<K, A192CbcHs384>(jwk, token),
        "A256CBC-HS512" => open_oaep_with::<K, A256CbcHs512>(jwk, token),
        _ => Err(ErrorKind::UnsupportedAlg.into()),
    }
}

/// Opens a compact JWE under `alg` and `enc` with the private key `jwk`.
fn open_jwe(alg: &str, enc: &str, jwk: &str, token: &str) -> Result<Vec<u8>, jose::Error> {
    match alg {
        "RSA-OAEP" => open_oaep::<RsaOaep>(enc, jwk, token),
        "RSA-OAEP-256" => open_oaep::<RsaOaep256>(enc, jwk, token),
        _ => common_jwe::decrypt(alg, enc, jwk, Jwe::parse(token)?),
    }
}

/// The token with the byte `at` of segment `index` (0 is the protected header) replaced by `f` of its decoding.
fn change(token: &str, index: usize, f: impl FnOnce(&mut Vec<u8>)) -> Result<String, Fail> {
    let mut parts: Vec<String> = token.split('.').map(str::to_owned).collect();
    let part = parts.get_mut(index).ok_or("no such segment")?;
    let mut bytes = b64url_decode(part).map_err(|_| "not base64url")?;
    f(&mut bytes);
    *part = b64url_encode(&bytes);
    Ok(parts.join("."))
}

/// One bit of the byte at `at` changed; nothing when there is no such byte (a caller asserts the token differs).
fn xor_at(bytes: &mut [u8], at: usize) {
    if let Some(byte) = bytes.get_mut(at) {
        *byte ^= 1;
    }
}

fn flip_tag(token: &str) -> Result<String, Fail> {
    change(token, 4, |b| xor_at(b, 0))
}

fn flip_ciphertext(token: &str) -> Result<String, Fail> {
    change(token, 3, |b| {
        let at = b.len() / 2;
        xor_at(b, at);
    })
}

/// The same protected-header JSON with a space before it: only the authenticated bytes differ.
fn change_aad(token: &str) -> Result<String, Fail> {
    change(token, 0, |b| b.insert(0, b' '))
}

/// jose seals every pair and Node opens it. Pairs (one case each): `dir` under each of A128GCM, A192GCM, A256GCM,
/// A128CBC-HS256, A192CBC-HS384, A256CBC-HS512; A128KW, A192KW, A256KW, A128GCMKW, A192GCMKW, A256GCMKW, ECDH-ES on
/// P-256, P-384 and P-521, ECDH-ES+A128KW, ECDH-ES+A192KW and ECDH-ES+A256KW on P-256, ECDH-ES+A256KW on P-384 and
/// P-521, RSA-OAEP and RSA-OAEP-256, each under all six content algorithms (`pairs`, 102 in all). Controls: a content
/// tag byte, a ciphertext byte and the protected header (the AAD) changed are refused with Node's content failure, and
/// a token under a `kid` no key has finds no key in Node.
#[test]
#[ignore = "needs node; run by `just interop-jose`"]
fn jose_jwe_opens_in_node() -> Result<(), Fail> {
    let keys = jwe_keys()?;
    let mut bundle = JweBundle {
        tokens: vec![],
        tag: vec![],
        ciphertext: vec![],
        aad: vec![],
        wrong_kid: vec![],
    };
    let all = pairs();
    for (seed, (alg, enc, kid)) in (1_u64..).zip(&all) {
        let members = keys.get(kid).ok_or("key missing")?;
        let jwk = serde_json::to_string(members)?;
        let payload = jwe_payload(alg, enc);
        let token = seal_jwe(alg, enc, &jwk, &payload, seed)?;
        let item = |token: String, kid: &str| Jwe5 {
            alg: alg.clone(),
            enc: enc.clone(),
            kid: kid.to_owned(),
            token,
            payload: payload.clone(),
        };
        for (list, changed) in [
            (&mut bundle.tag, flip_tag(&token)?),
            (&mut bundle.ciphertext, flip_ciphertext(&token)?),
            (&mut bundle.aad, change_aad(&token)?),
        ] {
            assert_ne!(changed, token, "{alg}/{enc}: the change altered nothing");
            list.push(item(changed, kid));
        }
        // the same key under a `kid` Node holds no key for
        let mut other = members.clone();
        other.insert(
            "kid".to_owned(),
            RawValue::from_string("\"no-such-kid\"".to_owned())?,
        );
        let lost = seal_jwe(alg, enc, &serde_json::to_string(&other)?, &payload, seed)?;
        bundle.wrong_kid.push(item(lost, "no-such-kid"));
        bundle.tokens.push(item(token, kid));
    }
    let (ok, report, _) = node(&EXT, "jwe-open", &serde_json::to_string(&bundle)?)?;
    assert!(
        ok,
        "node refused: {}",
        report
            .lines()
            .filter(|l| l.starts_with("FAIL"))
            .take(20)
            .collect::<Vec<_>>()
            .join("\n")
    );
    let n = all.len();
    for (what, want) in [
        ("PASS node opens jose", n),
        ("with the tag changed", n),
        ("with the ciphertext changed", n),
        ("with the aad changed", n),
        ("with a wrong kid", n),
    ] {
        let got = report
            .lines()
            .filter(|l| l.starts_with("PASS ") && l.contains(what))
            .count();
        assert_eq!(got, want, "{what}");
    }
    assert!(!report.contains("FAIL"), "{report}");
    Ok(())
}

/// Node seals every pair and jose opens it, with the same 102 pairs as `jose_jwe_opens_in_node` (ECDH-ES tokens alternate
/// between no PartyUInfo and PartyVInfo and `Alice` and `Bob`). Controls, each asserted by the exact error: a content
/// tag byte, a ciphertext byte and the protected header changed are `Decrypt`; a token whose `kid` names no key of the
/// set finds none, while the same set finds the key of an honest token's `kid`.
#[test]
#[ignore = "needs node; run by `just interop-jose`"]
fn node_jwe_opens_in_jose() -> Result<(), Fail> {
    let keys = jwe_keys()?;
    let (ok, report, out) = node(&EXT, "jwe-issue", "")?;
    assert!(ok, "node failed to issue: {report}");
    let bundle: JweBundle = serde_json::from_str(&out)?;
    let mut want = pairs();
    let mut got: Vec<_> = bundle
        .tokens
        .iter()
        .map(|t| (t.alg.clone(), t.enc.clone(), t.kid.clone()))
        .collect();
    want.sort();
    got.sort();
    // the pairs `common_jwe` opens are the local ones and ECDH-ES; the rest go through the blinded RSA path
    for (alg, ..) in &want {
        assert!(
            alg.starts_with("RSA-OAEP")
                || alg.starts_with("ECDH-ES")
                || common_jwe::LOCAL.contains(&alg.as_str()),
            "{alg}"
        );
    }
    assert_eq!(got, want, "node sealed another set of pairs");
    let set = JwkSet::decode(
        serde_json::to_string(&BTreeMap::from([(
            "keys",
            keys.values().collect::<Vec<_>>(),
        )]))?
        .as_bytes(),
    )?;
    assert_eq!(set.entries().len(), keys.len());
    let jwk_of = |kid: &str| -> Result<String, Fail> {
        Ok(serde_json::to_string(keys.get(kid).ok_or("key missing")?)?)
    };
    let mut with_party_info = 0;
    for t in &bundle.tokens {
        let opened = open_jwe(&t.alg, &t.enc, &jwk_of(&t.kid)?, &t.token)?;
        assert_eq!(opened, t.payload.as_bytes(), "{}/{}", t.alg, t.enc);
        let header = change(&t.token, 0, |_| {})?;
        let header = b64url_decode(header.split('.').next().ok_or("no header")?)?;
        if String::from_utf8(header)?.contains("\"apu\"") {
            with_party_info += 1;
        }
        assert_eq!(
            Jwe::parse(&t.token)?.kids(),
            [Kid::new(&t.kid)?],
            "{}",
            t.kid
        );
        assert!(set.find(&Kid::new(&t.kid)?).is_some(), "{}", t.kid);
    }
    assert!(with_party_info > 0, "no ECDH-ES token carried apu and apv");
    for (list, what) in [
        (&bundle.tag, "tag"),
        (&bundle.ciphertext, "ciphertext"),
        (&bundle.aad, "aad"),
    ] {
        assert_eq!(list.len(), want.len(), "{what}");
        for t in list {
            let got = open_jwe(&t.alg, &t.enc, &jwk_of(&t.kid)?, &t.token).map_err(|e| e.kind());
            assert_eq!(got, Err(ErrorKind::Decrypt), "{what}: {}/{}", t.alg, t.enc);
        }
    }
    assert_eq!(bundle.wrong_kid.len(), want.len());
    for t in &bundle.wrong_kid {
        let kids = Jwe::parse(&t.token)?.kids().to_vec();
        assert_eq!(kids, [Kid::new("no-such-kid")?], "{}/{}", t.alg, t.enc);
        assert!(set.find(&kids[0]).is_none(), "{}/{}", t.alg, t.enc);
    }
    Ok(())
}
