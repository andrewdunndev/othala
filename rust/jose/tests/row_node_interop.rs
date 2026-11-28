//! Black-box interop with Node's crypto, both directions (CONTRACT R68), run by `just interop-jose` (the tests are
//! `#[ignore]`d so `cargo test` on an image without node skips them; the recipe passes `--ignored`).
//!
//! Node is the oracle and shares no code with this crate: `vectors/node-interop/node.mjs` reads only the committed keys
//! of `keys.json` (RFC 7520, RFC 7518, RFC 8037 and a derived P-384 vector, never generated) and the public JWKS this
//! test hands it, and checks with `node:crypto` alone. `INTEROP_NODE` names another Node half, so a seeded fault in a
//! copy of it is provable.
#![cfg(feature = "rsa-sign")]

use std::collections::BTreeMap;
use std::io::Write;
use std::process::{Command, Stdio};

use jose::{
    Alg, EdDsa, ErrorKind, Es256, Es384, Header, Hs256, Jws, Kid, LocalAlg, Ps256, Rs256,
    SecretJwk, Unsigned,
};
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;

const KEYS: &str = include_str!("../../vectors/node-interop/keys.json");
const KEYS_PATH: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../vectors/node-interop/keys.json"
);
const NODE_HALF: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../vectors/node-interop/node.mjs"
);
const ALGS: [&str; 6] = ["RS256", "PS256", "ES256", "ES384", "EdDSA", "HS256"];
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
fn node(mode: &str, stdin: &str) -> Result<(bool, String, String), Fail> {
    let half = std::env::var("INTEROP_NODE").unwrap_or_else(|_| NODE_HALF.to_owned());
    let mut child = Command::new("node")
        .args([half.as_str(), mode, KEYS_PATH])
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
fn key(alg: &str) -> Result<(String, Members), Fail> {
    let mut keys: BTreeMap<String, Members> = serde_json::from_str(KEYS)?;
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

#[cfg(feature = "rsa-sign")]
fn sign_rsa<A: jose::BlindedAlg>(jwk: &str, kid: &str, payload: &str) -> Result<String, Fail> {
    let key = SecretJwk::decode(jwk.as_bytes())?.signing_key::<A>()?;
    let header = Header::<A>::new().with_kid(Kid::new(kid)?);
    let mut entropy = testkit::seeded(7);
    let token = Unsigned::<A>::jws(header, payload.as_bytes())?.sign_blinded(&key, &mut entropy)?;
    Ok(token.as_str().to_owned())
}

#[cfg(not(feature = "rsa-sign"))]
fn sign_rsa<A: Alg>(_: &str, _: &str, _: &str) -> Result<String, Fail> {
    Err("RS256 and PS256 signing need `--features rsa-sign`".into())
}

fn sign(alg: &str, jwk: &str, kid: &str, payload: &str) -> Result<String, Fail> {
    match alg {
        "RS256" => sign_rsa::<Rs256>(jwk, kid, payload),
        "PS256" => sign_rsa::<Ps256>(jwk, kid, payload),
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

fn issue() -> Result<Issued, Fail> {
    let mut issued = Issued {
        jwks: Jwks { keys: vec![] },
        tokens: vec![],
        tampered: vec![],
        wrong_kid: vec![],
    };
    for alg in ALGS {
        let (kid, mut members) = key(alg)?;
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
        ALGS.len() - 1,
        "jose dropped a published key"
    );
    Ok(issued)
}

/// Node verifies every token this crate issues, refuses each with one signature character changed, and finds no key
/// for the wrong `kid`.
#[test]
#[ignore = "needs node; run by `just interop-jose`"]
fn node_verifies_what_jose_issues() -> Result<(), Fail> {
    let (ok, report, _) = node("verify", &serde_json::to_string(&issue()?)?)?;
    assert!(ok, "node refused: {report}");
    for (what, lines) in [
        ("node verifies jose", ALGS.len()),
        ("node refuses jose", ALGS.len()),
        ("node lookup fails for jose", ALGS.len()),
    ] {
        let n = report
            .lines()
            .filter(|l| l.starts_with("PASS ") && l.contains(what))
            .count();
        assert_eq!(n, lines, "{what}: {report}");
    }
    assert!(!report.contains("FAIL"), "{report}");
    Ok(())
}

/// This crate verifies every token Node issues, and refuses each with one signature byte changed as `BadSignature`.
#[test]
#[ignore = "needs node; run by `just interop-jose`"]
fn jose_verifies_what_node_issues() -> Result<(), Fail> {
    let (ok, report, out) = node("issue", "")?;
    assert!(ok, "node failed to issue: {report}");
    let bundle: Received = serde_json::from_str(&out)?;
    assert_eq!(bundle.tokens.len(), ALGS.len());
    assert_eq!(bundle.tampered.len(), ALGS.len());
    for (item, alg) in bundle.tokens.iter().zip(ALGS) {
        assert_eq!(item.alg, alg);
        let jwk = serde_json::to_string(&key(&item.alg)?.1)?;
        assert_eq!(
            verify(&item.alg, &jwk, &item.token)?,
            item.payload.as_bytes(),
            "{alg}"
        );
    }
    for (item, alg) in bundle.tampered.iter().zip(ALGS) {
        let jwk = serde_json::to_string(&key(&item.alg)?.1)?;
        let got = verify(&item.alg, &jwk, &item.token).map_err(|e| e.kind());
        assert_eq!(got, Err(ErrorKind::BadSignature), "{alg}");
    }
    Ok(())
}
