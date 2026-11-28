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
use std::io::Write;
use std::process::{Command, Stdio};

use base::{b64url_decode, b64url_encode};
use jose::{
    A128Gcm, A128Kw, A256CbcHs512, EcdhEsA128Kw, EdDsa, Enc, ErrorKind, Es256, Header, Jwe, Jws,
    KeyAlg, Kid, LocalAlg, LocalKeyAlg, SecretJwk, Unsigned,
};
use serde_json::{Value, json};

type Fail = Box<dyn std::error::Error>;

const SCRIPT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/node_ext/json.mjs");
const JWS_KEYS_PATH: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../vectors/node-interop/keys.json"
);
const JWE_KEYS_PATH: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/node_ext/ext-keys.json");
const JWS_KEYS: &str = include_str!("../../vectors/node-interop/keys.json");
const JWE_KEYS: &str = include_str!("node_ext/ext-keys.json");

/// What each direction must have checked, so a check that did not run fails the count. Node's documents: a general JWS
/// over two signatures and a flattened JWS under each (four signatures), a general JWE over two recipients and two
/// flattened JWEs (four recipients). This crate's documents: the same three JWS (four signatures) and four flattened JWEs.
const NODE_CHECKS_JOSE: usize = 4 + 4 + 4 + 4;
const JOSE_CHECKS_NODE: usize = 4 + 4;
/// The refusals of `refusals`: a name in two headers (2 JWS, 3 JWE), a changed or dropped AAD (2 recipients each), one
/// recipient's encrypted_key (2), one of two signatures (2).
const REFUSALS: usize = 5 + 4 + 2 + 2;

fn jwk_of(keys: &str, path: &[&str]) -> Result<Value, Fail> {
    let mut v: Value = serde_json::from_str(keys)?;
    for p in path {
        v = v.get_mut(*p).ok_or("no such key")?.take();
    }
    Ok(v)
}
fn jws_jwk(alg: &str) -> Result<Value, Fail> {
    jwk_of(JWS_KEYS, &[alg])
}
fn jwe_jwk(kid: &str) -> Result<Value, Fail> {
    jwk_of(JWE_KEYS, &["jwe", kid])
}
fn text(v: &Value) -> Result<String, Fail> {
    Ok(serde_json::to_string(v)?)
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

/// Node's bundle of documents: (name, document, payload or plaintext) of each kind.
type Docs = Vec<(String, Value, String)>;
fn bundle(v: &Value, kind: &str, content: &str) -> Result<Docs, Fail> {
    v[kind]
        .as_array()
        .ok_or("no such list")?
        .iter()
        .map(|d| {
            Ok((
                d["name"].as_str().ok_or("no name")?.to_owned(),
                d["doc"].clone(),
                d[content].as_str().ok_or("no content")?.to_owned(),
            ))
        })
        .collect()
}
fn node_issues() -> Result<(Docs, Docs), Fail> {
    let (ok, report, out) = node("issue", "")?;
    assert!(ok, "node failed to issue: {report}");
    let v: Value = serde_json::from_str(&out)?;
    Ok((
        bundle(&v, "jws", "payload")?,
        bundle(&v, "jwe", "plaintext")?,
    ))
}

fn passes(report: &str, what: &str) -> usize {
    report
        .lines()
        .filter(|l| l.starts_with("PASS ") && l.contains(what))
        .count()
}

// ---- what this crate writes ------------------------------------------------------------------------------------------

fn sign<A: LocalAlg>(jwk: &Value, payload: &str) -> Result<jose::Compact, Fail> {
    let kid = jwk["kid"].as_str().ok_or("no kid")?;
    let key = SecretJwk::decode(text(jwk)?.as_bytes())?.signing_key::<A>()?;
    let header = Header::<A>::new().with_kid(Kid::new(kid)?);
    Ok(Unsigned::<A>::jws(header, payload.as_bytes())?.sign(&key)?)
}

fn seal<K: KeyAlg, E: Enc>(kid: &str, plaintext: &str) -> Result<jose::Compact, Fail> {
    let key = SecretJwk::decode(text(&jwe_jwk(kid)?)?.as_bytes())?.encrypt_key::<K>()?;
    Ok(key.encrypt::<E>(plaintext.as_bytes(), &mut testkit::seeded(11))?)
}

/// The same members plus a member this crate does not write and that no signature or AAD covers.
fn with(doc: &str, member: &str, value: Value) -> Result<Value, Fail> {
    let mut v: Value = serde_json::from_str(doc)?;
    v[member] = value;
    Ok(v)
}

/// This crate's documents: the JWS payload, the JWS documents, the JWE plaintext and the JWE documents.
fn jose_issues() -> Result<Value, Fail> {
    let payload = r#"{"iss":"interop","note":"written by jose"}"#;
    let es = sign::<Es256>(&jws_jwk("ES256")?, payload)?;
    let ed = sign::<EdDsa>(&jws_jwk("EdDSA")?, payload)?;
    let mut general: Value =
        serde_json::from_str(&jose::Compact::general(&[es.clone(), ed.clone()])?)?;
    for (i, note) in ["first", "second"].into_iter().enumerate() {
        general["signatures"][i]["header"] = json!({ "x-note": note });
    }
    let jws = [
        ("general", general),
        (
            "flattened ES256",
            with(&es.flattened(), "header", json!({"x-note": "es"}))?,
        ),
        (
            "flattened EdDSA",
            with(&ed.flattened(), "header", json!({"x-note": "ed"}))?,
        ),
    ];
    let plaintext = "written by jose, a JWE JSON serialization";
    let mut jwe = Vec::new();
    for (alg, token) in [
        (
            "A128KW",
            [
                seal::<A128Kw, A128Gcm>("a128kw", plaintext)?,
                seal::<A128Kw, A256CbcHs512>("a128kw", plaintext)?,
            ],
        ),
        (
            "ECDH-ES+A128KW",
            [
                seal::<EcdhEsA128Kw, A128Gcm>("p256", plaintext)?,
                seal::<EcdhEsA128Kw, A256CbcHs512>("p256", plaintext)?,
            ],
        ),
    ] {
        for (enc, token) in ["A128GCM", "A256CBC-HS512"].into_iter().zip(token) {
            let doc = with(&token.flattened(), "unprotected", json!({"x-shared": "s"}))?;
            let doc = {
                let mut d = doc;
                d["header"] = json!({"x-hint": "r"});
                d
            };
            jwe.push(json!({"name": format!("flattened {alg} {enc}"), "doc": doc, "plaintext": plaintext}));
        }
    }
    let item = |(name, doc): (&str, Value)| json!({"name": name, "doc": doc, "payload": payload});
    Ok(json!({ "jws": jws.into_iter().map(item).collect::<Vec<_>>(), "jwe": jwe }))
}

// ---- what this crate reads --------------------------------------------------------------------------------------------

fn verify_under<A: jose::Alg>(alg: &str, doc: &Value) -> Result<Vec<u8>, jose::Error> {
    let jwk = jws_jwk(alg).map_err(|_| ErrorKind::Malformed)?;
    let key = SecretJwk::decode(jwk.to_string().as_bytes())?.verify_key::<A>()?;
    Ok(Jws::parse_json(doc.to_string().as_bytes())?
        .verify(&key)?
        .bytes()
        .to_vec())
}
/// The payload of `doc`, from the signature whose `alg` is `alg` and verifies under the committed key.
fn verify(alg: &str, doc: &Value) -> Result<Vec<u8>, jose::Error> {
    match alg {
        "ES256" => verify_under::<Es256>(alg, doc),
        "EdDSA" => verify_under::<EdDsa>(alg, doc),
        _ => Err(ErrorKind::UnsupportedAlg.into()),
    }
}

fn open_under<K: LocalKeyAlg, E: Enc>(
    kid: &str,
    doc: &Value,
) -> Result<(Vec<u8>, Option<Vec<u8>>), jose::Error> {
    let jwk = jwe_jwk(kid).map_err(|_| ErrorKind::Malformed)?;
    let key = SecretJwk::decode(jwk.to_string().as_bytes())?.decrypt_key::<K>()?;
    let plain = Jwe::parse_json(doc.to_string().as_bytes())?.decrypt::<K, E>(&key)?;
    Ok((plain.bytes().to_vec(), plain.aad().map(<[u8]>::to_vec)))
}
/// Decrypts `doc` through its recipient of `alg` (key `kid`) under `enc`: the plaintext and the AAD it authenticated.
fn open(
    alg: &str,
    enc: &str,
    kid: &str,
    doc: &Value,
) -> Result<(Vec<u8>, Option<Vec<u8>>), jose::Error> {
    match (alg, enc) {
        ("A128KW", "A128GCM") => open_under::<A128Kw, A128Gcm>(kid, doc),
        ("A128KW", "A256CBC-HS512") => open_under::<A128Kw, A256CbcHs512>(kid, doc),
        ("ECDH-ES+A128KW", "A128GCM") => open_under::<EcdhEsA128Kw, A128Gcm>(kid, doc),
        ("ECDH-ES+A128KW", "A256CBC-HS512") => open_under::<EcdhEsA128Kw, A256CbcHs512>(kid, doc),
        _ => Err(ErrorKind::UnsupportedAlg.into()),
    }
}

fn kind<T>(r: Result<T, jose::Error>) -> Option<ErrorKind> {
    r.err().map(|e| e.kind())
}

/// The document with the member at `path` (object keys and array indexes) replaced by `to`.
fn set(doc: &Value, path: &[&str], to: Value) -> Value {
    let mut v = doc.clone();
    let mut cur = &mut v;
    for p in path {
        cur = match p.parse::<usize>() {
            Ok(i) => &mut cur[i],
            Err(_) => &mut cur[*p],
        };
    }
    *cur = to;
    v
}
/// The document without its top-level member `name`.
fn without(doc: &Value, name: &str) -> Value {
    let mut v = doc.clone();
    if let Some(o) = v.as_object_mut() {
        o.remove(name);
    }
    v
}
/// The base64url text at `path` with one byte of its decoding changed.
fn flipped(doc: &Value, path: &[&str]) -> Result<Value, Fail> {
    let mut cur = doc;
    for p in path {
        cur = match p.parse::<usize>() {
            Ok(i) => &cur[i],
            Err(_) => &cur[*p],
        };
    }
    let mut bytes =
        b64url_decode(cur.as_str().ok_or("not a string")?).map_err(|_| "not base64url")?;
    let mid = bytes.len() / 2;
    bytes[mid] ^= 1;
    Ok(set(doc, path, json!(b64url_encode(&bytes))))
}
fn find<'a>(docs: &'a Docs, name: &str) -> Result<&'a Value, Fail> {
    Ok(&docs
        .iter()
        .find(|d| d.0 == name)
        .ok_or("no such document")?
        .1)
}

// ---- the tests --------------------------------------------------------------------------------------------------------

const AAD: &[u8] = b"interop additional authenticated data";

/// Every document this crate writes verifies and opens in Node (and, as Node's own control, a changed signature byte or
/// tag does not), and every document Node writes verifies and opens here, the content equal and the AAD read back;
/// both directions are counted.
#[test]
#[ignore = "needs node; run by `just interop-jose`"]
fn json_serializations_both_ways() -> Result<(), Fail> {
    let (ok, report, _) = node("check", &jose_issues()?.to_string())?;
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

    let (jws, jwe) = node_issues()?;
    for (name, doc, payload) in &jws {
        let algs: &[&str] = match name.as_str() {
            "general" => &["ES256", "EdDSA"],
            "flattened ES256" => &["ES256"],
            _ => &["EdDSA"],
        };
        for alg in algs {
            assert_eq!(verify(alg, doc)?, payload.as_bytes(), "{name} {alg}");
            checked += 1;
        }
    }
    for (name, doc, plaintext) in &jwe {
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
            assert_eq!(plain, plaintext.as_bytes(), "{name} {alg}");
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
    let (jws, jwe) = node_issues()?;
    let (general, flat) = (find(&jws, "general")?, find(&jws, "flattened ES256")?);
    let jwe_general = find(&jwe, "general")?;
    let mut refused = 0;
    let mut expect = |got: Option<ErrorKind>, want: ErrorKind, what: &str| {
        assert_eq!(got, Some(want), "{what}");
        refused += 1;
    };
    let plaintext = &jwe
        .iter()
        .find(|d| d.0 == "general")
        .ok_or("no general JWE")?
        .2;
    let is_ok = |alg: &str, doc: &Value| {
        open(
            alg,
            "A128GCM",
            if alg == "A128KW" { "a128kw" } else { "p256" },
            doc,
        )
    };

    // positive controls: the documents as Node wrote them are accepted
    for alg in ["ES256", "EdDSA"] {
        assert!(verify(alg, general).is_ok(), "control {alg}");
    }
    assert!(verify("ES256", flat).is_ok());
    for alg in ["A128KW", "ECDH-ES+A128KW"] {
        let (plain, aad) = is_ok(alg, jwe_general)?;
        assert_eq!(
            (plain, aad.as_deref()),
            (plaintext.as_bytes().to_vec(), Some(AAD)),
            "control {alg}"
        );
    }
    assert!(Jwe::parse_json(jwe_general.to_string().as_bytes()).is_ok());

    // RFC 7515 7.2.1 and RFC 7516 7.2.1: the names of the headers are disjoint
    let jws_parse = |doc: Value| kind(Jws::parse_json(doc.to_string().as_bytes()));
    expect(
        jws_parse(set(flat, &["header"], json!({"alg": "ES256"}))),
        ErrorKind::DuplicateMember,
        "jws flattened: alg in both",
    );
    expect(
        jws_parse(set(
            general,
            &["signatures", "1", "header"],
            json!({"kid": "ed25519"}),
        )),
        ErrorKind::DuplicateMember,
        "jws general: kid in both",
    );
    let jwe_parse = |doc: Value| kind(Jwe::parse_json(doc.to_string().as_bytes()));
    expect(
        jwe_parse(set(
            jwe_general,
            &["unprotected"],
            json!({"enc": "A128GCM"}),
        )),
        ErrorKind::DuplicateMember,
        "jwe: enc in protected and shared",
    );
    expect(
        jwe_parse(set(
            jwe_general,
            &["recipients", "0", "header", "enc"],
            json!("A128GCM"),
        )),
        ErrorKind::DuplicateMember,
        "jwe: enc in protected and per-recipient",
    );
    expect(
        jwe_parse(set(jwe_general, &["unprotected", "kid"], json!("a128kw"))),
        ErrorKind::DuplicateMember,
        "jwe: kid in shared and per-recipient",
    );

    // the AAD is authenticated: changed or dropped, no recipient opens
    for (alg, kid) in [("A128KW", "a128kw"), ("ECDH-ES+A128KW", "p256")] {
        let other = set(jwe_general, &["aad"], json!(b64url_encode(b"other")));
        expect(
            kind(open(alg, "A128GCM", kid, &other)),
            ErrorKind::Decrypt,
            &format!("aad changed, {alg}"),
        );
        expect(
            kind(open(alg, "A128GCM", kid, &without(jwe_general, "aad"))),
            ErrorKind::Decrypt,
            &format!("aad dropped, {alg}"),
        );
    }

    // one recipient's encrypted_key altered: that recipient fails, the other still opens
    for (bad, good) in [(0, 1), (1, 0)] {
        let doc = flipped(
            jwe_general,
            &["recipients", &bad.to_string(), "encrypted_key"],
        )?;
        let who = [("A128KW", "a128kw"), ("ECDH-ES+A128KW", "p256")];
        expect(
            kind(open(who[bad].0, "A128GCM", who[bad].1, &doc)),
            ErrorKind::Decrypt,
            &format!("encrypted_key of {} changed", who[bad].0),
        );
        let (plain, _) = open(who[good].0, "A128GCM", who[good].1, &doc)?;
        assert_eq!(plain, plaintext.as_bytes(), "{} still opens", who[good].0);
    }

    // one of two signatures altered: that one fails, the other still verifies
    for (bad, good) in [("ES256", "EdDSA"), ("EdDSA", "ES256")] {
        let i = if bad == "ES256" { "0" } else { "1" };
        let doc = flipped(general, &["signatures", i, "signature"])?;
        expect(
            kind(verify(bad, &doc)),
            ErrorKind::BadSignature,
            &format!("{bad} signature changed"),
        );
        assert!(verify(good, &doc).is_ok(), "{good} still verifies");
    }
    assert_eq!(refused, REFUSALS);
    Ok(())
}
