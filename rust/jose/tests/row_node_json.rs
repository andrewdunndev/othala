//! Black-box interop with Node's crypto for the JSON serializations of RFC 7515 7.2 and RFC 7516 7.2, both directions
//! (general and flattened; two signatures of different algorithms and kids; two recipients; shared and per-recipient
//! unprotected headers; AAD), run by `just interop-jose` (the tests are `#[ignore]`d so `cargo test` on an image
//! without node skips them; the recipe passes `--ignored`).
//!
//! Node is the oracle and shares no code with this crate: `tests/node_ext/json.mjs` reads the committed keys of
//! `vectors/node-interop/keys.json` (JWS: ES256, EdDSA) and `tests/node_ext/ext-keys.json` (JWE: a128kw, p256), never
//! generated, and builds and checks the documents with `node:crypto` alone. `INTEROP_NODE_JSON` names another copy of
//! it, so a seeded fault in a copy is provable.
//!
//! This crate writes the general JWS and the flattened JWS and JWE only (`Compact::general` and `Compact::flattened`;
//! no unprotected header, AAD or second recipient, CONTRACT N10), so the test adds an unprotected `header` and
//! `unprotected` member to what it wrote: members outside the signing input and the content AAD, which Node must
//! skip. Every other shape (the general JWE, AAD, header placement) is Node's, read by this crate. The refusals are
//! asserted here only, on Node's documents, each beside a positive control that the unaltered document is accepted.
use std::collections::BTreeMap;
use std::io::Write;
use std::process::{Command, Stdio};

use base::{b64url_decode, b64url_encode};
use jose::{
    A128Gcm, A128Kw, A256CbcHs512, Compact, EcdhEsA128Kw, EdDsa, Enc, ErrorKind, Es256, Header,
    Jwe, Jws, KeyAlg, Kid, LocalAlg, LocalKeyAlg, SecretJwk, Unsigned,
};
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;

type Fail = Box<dyn std::error::Error>;
/// A header: members by name, each value kept as written.
type Members = BTreeMap<String, Box<RawValue>>;

const SCRIPT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/node_ext/json.mjs");
const JWS_KEYS_PATH: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../vectors/node-interop/keys.json"
);
const JWE_KEYS_PATH: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/node_ext/ext-keys.json");
const JWS_KEYS: &str = include_str!("../../vectors/node-interop/keys.json");
const JWE_KEYS: &str = include_str!("node_ext/ext-keys.json");

const AAD: &[u8] = b"interop additional authenticated data";

/// What each direction must have checked, so a check that did not run fails the count. Node's documents: a general JWS
/// over two signatures and a flattened JWS under each (four signatures), a general JWE over two recipients and two
/// flattened JWEs (four recipients). This crate's documents: the same three JWS (four signatures) and four flattened JWEs.
const NODE_CHECKS_JOSE: usize = 4 + 4 + 4 + 4;
const JOSE_CHECKS_NODE: usize = 4 + 4;
/// The refusals of `refusals`: a name in two headers (2 JWS, 3 JWE), a changed or dropped AAD (2 recipients each), one
/// recipient's encrypted_key (2), one of two signatures (2).
const REFUSALS: usize = 5 + 4 + 2 + 2;

/// A JWS JSON document, general (`signatures`) or flattened (`protected`, `header` and `signature` beside `payload`).
#[derive(Clone, Serialize, Deserialize)]
struct JwsDoc {
    payload: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    signatures: Option<Vec<JwsEntry>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    protected: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    header: Option<Members>,
    #[serde(skip_serializing_if = "Option::is_none")]
    signature: Option<String>,
}

#[derive(Clone, Serialize, Deserialize)]
struct JwsEntry {
    #[serde(skip_serializing_if = "Option::is_none")]
    protected: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    header: Option<Members>,
    signature: String,
}

/// A JWE JSON document, general (`recipients`) or flattened (`header` and `encrypted_key` beside the rest).
#[derive(Clone, Serialize, Deserialize)]
struct JweDoc {
    protected: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    unprotected: Option<Members>,
    #[serde(skip_serializing_if = "Option::is_none")]
    header: Option<Members>,
    #[serde(skip_serializing_if = "Option::is_none")]
    encrypted_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    recipients: Option<Vec<Recipient>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    aad: Option<String>,
    iv: String,
    ciphertext: String,
    tag: String,
}

#[derive(Clone, Serialize, Deserialize)]
struct Recipient {
    header: Members,
    encrypted_key: String,
}

/// One document of a bundle with the payload or plaintext it must carry.
#[derive(Serialize, Deserialize)]
struct Item<D> {
    name: String,
    doc: D,
    content: String,
}

#[derive(Serialize, Deserialize)]
struct Bundle {
    jws: Vec<Item<JwsDoc>>,
    jwe: Vec<Item<JweDoc>>,
}

#[derive(Deserialize)]
struct Kidded {
    kid: String,
}

fn members(json: &str) -> Result<Members, Fail> {
    Ok(serde_json::from_str(json)?)
}

/// The committed key `name` of `keys` (under `section`, when the file has one), as its JWK text.
fn jwk(keys: &str, section: Option<&str>, name: &str) -> Result<String, Fail> {
    let mut all: BTreeMap<String, Box<RawValue>> = serde_json::from_str(keys)?;
    if let Some(section) = section {
        let root = all.remove(section).ok_or("no such section")?;
        all = serde_json::from_str(root.get())?;
    }
    Ok(all.remove(name).ok_or("no such key")?.get().to_owned())
}
fn jws_jwk(alg: &str) -> Result<String, Fail> {
    jwk(JWS_KEYS, None, alg)
}
fn jwe_jwk(kid: &str) -> Result<String, Fail> {
    jwk(JWE_KEYS, Some("jwe"), kid)
}

/// Runs the Node half; returns its exit success, stderr (the PASS and FAIL lines) and stdout.
fn node(mode: &str, stdin: &str) -> Result<(bool, String, String), Fail> {
    let script = std::env::var("INTEROP_NODE_JSON").unwrap_or_else(|_| SCRIPT.to_owned());
    let mut child = Command::new("node")
        .args([script.as_str(), mode, JWS_KEYS_PATH, JWE_KEYS_PATH])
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

fn node_issues() -> Result<Bundle, Fail> {
    let (ok, report, out) = node("issue", "")?;
    assert!(ok, "node failed to issue: {report}");
    Ok(serde_json::from_str(&out)?)
}

fn passes(report: &str, what: &str) -> usize {
    report
        .lines()
        .filter(|l| l.starts_with("PASS ") && l.contains(what))
        .count()
}

// ---- what this crate writes ------------------------------------------------------------------------------------------

fn sign<A: LocalAlg>(jwk: &str, payload: &str) -> Result<Compact, Fail> {
    let kid = serde_json::from_str::<Kidded>(jwk)?.kid;
    let key = SecretJwk::decode(jwk.as_bytes())?.signing_key::<A>()?;
    let header = Header::<A>::new().with_kid(Kid::new(&kid)?);
    Ok(Unsigned::<A>::jws(header, payload.as_bytes())?.sign(&key)?)
}

fn seal<K: KeyAlg, E: Enc>(kid: &str, plaintext: &str) -> Result<JweDoc, Fail> {
    let key = SecretJwk::decode(jwe_jwk(kid)?.as_bytes())?.encrypt_key::<K>()?;
    let token = key.encrypt::<E>(plaintext.as_bytes(), &mut testkit::seeded(11))?;
    let mut doc: JweDoc = serde_json::from_str(&token.flattened())?;
    doc.unprotected = Some(members(r#"{"x-shared":"s"}"#)?);
    doc.header = Some(members(r#"{"x-hint":"r"}"#)?);
    Ok(doc)
}

/// This crate's documents, as a bundle for Node.
fn jose_issues() -> Result<Bundle, Fail> {
    let payload = r#"{"iss":"interop","note":"written by jose"}"#;
    let es = sign::<Es256>(&jws_jwk("ES256")?, payload)?;
    let ed = sign::<EdDsa>(&jws_jwk("EdDSA")?, payload)?;
    let mut general: JwsDoc = serde_json::from_str(&Compact::general(&[es.clone(), ed.clone()])?)?;
    for (entry, note) in general
        .signatures
        .iter_mut()
        .flatten()
        .zip(["first", "second"])
    {
        entry.header = Some(members(&format!(r#"{{"x-note":"{note}"}}"#))?);
    }
    let flat = |token: &Compact, note: &str| -> Result<JwsDoc, Fail> {
        let mut doc: JwsDoc = serde_json::from_str(&token.flattened())?;
        doc.header = Some(members(&format!(r#"{{"x-note":"{note}"}}"#))?);
        Ok(doc)
    };
    let item = |name: &str, doc| Item {
        name: name.to_owned(),
        doc,
        content: payload.to_owned(),
    };
    let jws = vec![
        item("general", general),
        item("flattened ES256", flat(&es, "es")?),
        item("flattened EdDSA", flat(&ed, "ed")?),
    ];
    let plaintext = "written by jose, a JWE JSON serialization";
    let docs = [
        (
            "A128KW A128GCM",
            seal::<A128Kw, A128Gcm>("a128kw", plaintext)?,
        ),
        (
            "A128KW A256CBC-HS512",
            seal::<A128Kw, A256CbcHs512>("a128kw", plaintext)?,
        ),
        (
            "ECDH-ES+A128KW A128GCM",
            seal::<EcdhEsA128Kw, A128Gcm>("p256", plaintext)?,
        ),
        (
            "ECDH-ES+A128KW A256CBC-HS512",
            seal::<EcdhEsA128Kw, A256CbcHs512>("p256", plaintext)?,
        ),
    ];
    let jwe = docs
        .into_iter()
        .map(|(name, doc)| Item {
            name: format!("flattened {name}"),
            doc,
            content: plaintext.to_owned(),
        })
        .collect();
    Ok(Bundle { jws, jwe })
}

// ---- what this crate reads --------------------------------------------------------------------------------------------

fn verify_under<A: jose::Alg>(alg: &str, doc: &JwsDoc) -> Result<Vec<u8>, jose::Error> {
    let jwk = jws_jwk(alg).map_err(|_| ErrorKind::Malformed)?;
    let key = SecretJwk::decode(jwk.as_bytes())?.verify_key::<A>()?;
    let text = serde_json::to_string(doc).map_err(|_| ErrorKind::Malformed)?;
    Ok(Jws::parse_json(text.as_bytes())?
        .verify(&key)?
        .bytes()
        .to_vec())
}
/// The payload of `doc`, from the signature whose `alg` is `alg` and verifies under the committed key.
fn verify(alg: &str, doc: &JwsDoc) -> Result<Vec<u8>, jose::Error> {
    match alg {
        "ES256" => verify_under::<Es256>(alg, doc),
        "EdDSA" => verify_under::<EdDsa>(alg, doc),
        _ => Err(ErrorKind::UnsupportedAlg.into()),
    }
}

fn parse_jws(doc: &JwsDoc) -> Option<ErrorKind> {
    let text = serde_json::to_string(doc).ok()?;
    Jws::parse_json(text.as_bytes()).err().map(|e| e.kind())
}
fn parse_jwe(doc: &JweDoc) -> Option<ErrorKind> {
    let text = serde_json::to_string(doc).ok()?;
    Jwe::parse_json(text.as_bytes()).err().map(|e| e.kind())
}

type Opened = (Vec<u8>, Option<Vec<u8>>);

fn open_under<K: LocalKeyAlg, E: Enc>(kid: &str, doc: &JweDoc) -> Result<Opened, jose::Error> {
    let jwk = jwe_jwk(kid).map_err(|_| ErrorKind::Malformed)?;
    let key = SecretJwk::decode(jwk.as_bytes())?.decrypt_key::<K>()?;
    let text = serde_json::to_string(doc).map_err(|_| ErrorKind::Malformed)?;
    let plain = Jwe::parse_json(text.as_bytes())?.decrypt::<K, E>(&key)?;
    Ok((plain.bytes().to_vec(), plain.aad().map(<[u8]>::to_vec)))
}
/// Decrypts `doc` through its recipient of `alg` (key `kid`) under `enc`: the plaintext and the AAD it authenticated.
fn open(alg: &str, enc: &str, kid: &str, doc: &JweDoc) -> Result<Opened, jose::Error> {
    match (alg, enc) {
        ("A128KW", "A128GCM") => open_under::<A128Kw, A128Gcm>(kid, doc),
        ("A128KW", "A256CBC-HS512") => open_under::<A128Kw, A256CbcHs512>(kid, doc),
        ("ECDH-ES+A128KW", "A128GCM") => open_under::<EcdhEsA128Kw, A128Gcm>(kid, doc),
        ("ECDH-ES+A128KW", "A256CBC-HS512") => open_under::<EcdhEsA128Kw, A256CbcHs512>(kid, doc),
        _ => Err(ErrorKind::UnsupportedAlg.into()),
    }
}
fn open_kind(alg: &str, kid: &str, doc: &JweDoc) -> Option<ErrorKind> {
    open(alg, "A128GCM", kid, doc).err().map(|e| e.kind())
}

/// The base64url text with one byte of its decoding changed.
fn flip(b64: &str) -> Result<String, Fail> {
    let mut bytes = b64url_decode(b64).map_err(|_| "not base64url")?;
    let mid = bytes.len() / 2;
    *bytes.get_mut(mid).ok_or("empty")? ^= 1;
    Ok(b64url_encode(&bytes))
}

fn find<'a, D>(items: &'a [Item<D>], name: &str) -> Result<&'a Item<D>, Fail> {
    Ok(items
        .iter()
        .find(|i| i.name == name)
        .ok_or("no such document")?)
}

// ---- the tests --------------------------------------------------------------------------------------------------------

/// Every document this crate writes verifies and opens in Node (and, as Node's own control, a changed signature byte or
/// tag does not), and every document Node writes verifies and opens here, the content equal and the AAD read back;
/// both directions are counted.
#[test]
#[ignore = "needs node; run by `just interop-jose`"]
fn json_serializations_both_ways() -> Result<(), Fail> {
    let (ok, report, _) = node("check", &serde_json::to_string(&jose_issues()?)?)?;
    assert!(ok, "node refused: {report}");
    assert!(!report.contains("FAIL"), "{report}");
    for (what, n) in [
        ("node verifies jose jws", 4),
        ("node refuses jose jws", 4),
        ("node opens jose jwe", 4),
        ("node refuses jose jwe", 4),
    ] {
        assert_eq!(passes(&report, what), n, "{what}: {report}");
    }
    let mut checked = report.lines().filter(|l| l.starts_with("PASS ")).count();
    assert_eq!(checked, NODE_CHECKS_JOSE);

    let bundle = node_issues()?;
    for Item { name, doc, content } in &bundle.jws {
        let algs: &[&str] = match name.as_str() {
            "general" => &["ES256", "EdDSA"],
            "flattened ES256" => &["ES256"],
            _ => &["EdDSA"],
        };
        for alg in algs {
            assert_eq!(verify(alg, doc)?, content.as_bytes(), "{name} {alg}");
            checked += 1;
        }
    }
    for Item { name, doc, content } in &bundle.jwe {
        let (enc, recipients): (&str, &[(&str, &str)]) = match name.as_str() {
            "general" => (
                "A128GCM",
                &[("A128KW", "a128kw"), ("ECDH-ES+A128KW", "p256")],
            ),
            "flattened A128KW" => ("A256CBC-HS512", &[("A128KW", "a128kw")]),
            _ => ("A128GCM", &[("ECDH-ES+A128KW", "p256")]),
        };
        for (alg, kid) in recipients {
            let (plain, aad) = open(alg, enc, kid, doc)?;
            assert_eq!(plain, content.as_bytes(), "{name} {alg}");
            assert_eq!(aad.as_deref(), Some(AAD), "{name} {alg}");
            checked += 1;
        }
    }
    assert_eq!(checked, NODE_CHECKS_JOSE + JOSE_CHECKS_NODE);
    Ok(())
}

/// What this crate refuses of Node's documents, each as its one kind and each beside the unaltered document, which it
/// accepts: a name in two headers, a changed or dropped AAD, one recipient's encrypted key changed (the other still
/// opens), one of two signatures changed (the other still verifies).
#[test]
#[ignore = "needs node; run by `just interop-jose`"]
fn refusals() -> Result<(), Fail> {
    let bundle = node_issues()?;
    let general = &find(&bundle.jws, "general")?.doc;
    let flat = &find(&bundle.jws, "flattened ES256")?.doc;
    let payload = find(&bundle.jws, "general")?.content.as_bytes();
    let jwe = find(&bundle.jwe, "general")?;
    let (doc, plaintext) = (&jwe.doc, jwe.content.as_bytes());
    let who = [("A128KW", "a128kw"), ("ECDH-ES+A128KW", "p256")];
    let mut refused = 0;
    let mut expect = |got: Option<ErrorKind>, want: ErrorKind, what: &str| {
        assert_eq!(got, Some(want), "{what}");
        refused += 1;
    };

    // positive controls: the documents as Node wrote them are accepted
    for alg in ["ES256", "EdDSA"] {
        assert_eq!(verify(alg, general)?, payload, "control {alg}");
    }
    assert_eq!(verify("ES256", flat)?, payload, "control flattened");
    for (alg, kid) in who {
        let (plain, aad) = open(alg, "A128GCM", kid, doc)?;
        assert_eq!(
            (plain.as_slice(), aad.as_deref()),
            (plaintext, Some(AAD)),
            "control {alg}"
        );
    }
    assert_eq!(parse_jwe(doc), None);

    // RFC 7515 7.2.1 and RFC 7516 7.2.1: the names of the headers are disjoint
    let mut d = flat.clone();
    d.header = Some(members(r#"{"alg":"ES256"}"#)?);
    expect(
        parse_jws(&d),
        ErrorKind::DuplicateMember,
        "jws flattened: alg in both",
    );
    let mut d = general.clone();
    if let Some(entry) = d.signatures.iter_mut().flatten().nth(1) {
        entry.header = Some(members(r#"{"kid":"ed25519"}"#)?);
    }
    expect(
        parse_jws(&d),
        ErrorKind::DuplicateMember,
        "jws general: kid in both",
    );
    let mut d = doc.clone();
    d.unprotected = Some(members(r#"{"enc":"A128GCM"}"#)?);
    expect(
        parse_jwe(&d),
        ErrorKind::DuplicateMember,
        "jwe: enc in protected and shared",
    );
    let mut d = doc.clone();
    if let Some(r) = d.recipients.iter_mut().flatten().next() {
        r.header.insert(
            "enc".to_owned(),
            RawValue::from_string(r#""A128GCM""#.to_owned())?,
        );
    }
    expect(
        parse_jwe(&d),
        ErrorKind::DuplicateMember,
        "jwe: enc in protected and per-recipient",
    );
    let mut d = doc.clone();
    d.unprotected = Some(members(r#"{"kid":"a128kw"}"#)?);
    expect(
        parse_jwe(&d),
        ErrorKind::DuplicateMember,
        "jwe: kid in shared and per-recipient",
    );

    // the AAD is authenticated: changed or dropped, no recipient opens
    for (alg, kid) in who {
        let mut d = doc.clone();
        d.aad = Some(b64url_encode(b"other"));
        expect(
            open_kind(alg, kid, &d),
            ErrorKind::Decrypt,
            &format!("aad changed, {alg}"),
        );
        d.aad = None;
        expect(
            open_kind(alg, kid, &d),
            ErrorKind::Decrypt,
            &format!("aad dropped, {alg}"),
        );
    }

    // one recipient's encrypted_key altered: that recipient fails, the other still opens
    for (bad, good) in [(0, 1), (1, 0)] {
        let mut d = doc.clone();
        if let Some(r) = d.recipients.iter_mut().flatten().nth(bad) {
            r.encrypted_key = flip(&r.encrypted_key)?;
        }
        expect(
            open_kind(who[bad].0, who[bad].1, &d),
            ErrorKind::Decrypt,
            &format!("encrypted_key of {} changed", who[bad].0),
        );
        let (plain, _) = open(who[good].0, "A128GCM", who[good].1, &d)?;
        assert_eq!(plain, plaintext, "{} still opens", who[good].0);
    }

    // one of two signatures altered: that one fails, the other still verifies
    for (n, (bad, good)) in [("ES256", "EdDSA"), ("EdDSA", "ES256")]
        .into_iter()
        .enumerate()
    {
        let mut d = general.clone();
        if let Some(entry) = d.signatures.iter_mut().flatten().nth(n) {
            entry.signature = flip(&entry.signature)?;
        }
        expect(
            verify(bad, &d).err().map(|e| e.kind()),
            ErrorKind::BadSignature,
            &format!("{bad} signature changed"),
        );
        assert_eq!(verify(good, &d)?, payload, "{good} still verifies");
    }
    assert_eq!(refused, REFUSALS);
    Ok(())
}
