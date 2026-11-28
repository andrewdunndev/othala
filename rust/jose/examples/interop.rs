//! The Rust half of the jose and Node interop recipe (`just interop-jose`), run with `--features rsa-sign`.
//!
//! `interop issue` writes, to stdout, the public JWKS, a token per algorithm signed here, a copy of each with one
//! signature character changed, and a token whose `kid` no key has. `interop verify` reads Node's bundle from stdin and
//! prints a PASS or FAIL line per token. It exits non-zero on any FAIL. The keys are the committed test keys of
//! `interop/keys.json` (RFC 7520, RFC 7518, RFC 8037 and a derived P-384 vector), never generated.
use std::io::{Read, Write};
use std::process::ExitCode;

use jose::{
    Alg, EdDsa, ErrorKind, Es256, Es384, Header, Hs256, Jws, Kid, LocalAlg, Ps256, Rs256, SecretJwk, Unsigned,
};
use serde_json::{Value, json};

const KEYS: &str = include_str!("../interop/keys.json");
const ALGS: [&str; 6] = ["RS256", "PS256", "ES256", "ES384", "EdDSA", "HS256"];
/// The members that make a JWK private, dropped to publish it.
const PRIVATE: [&str; 7] = ["d", "p", "q", "dp", "dq", "qi", "k"];

type Fail = Box<dyn std::error::Error>;

fn payload(alg: &str) -> String {
    format!(r#"{{"iss":"interop","alg":"{alg}"}}"#)
}

fn text<'a>(value: &'a Value, name: &str) -> Result<&'a str, Fail> {
    value.get(name).and_then(Value::as_str).ok_or_else(|| format!("no {name}").into())
}

fn sign_local<A: LocalAlg>(jwk: &str, kid: &str, payload: &str) -> Result<String, Fail> {
    let key = SecretJwk::decode(jwk.as_bytes())?.signing_key::<A>()?;
    let header = Header::<A>::new().with_kid(Kid::new(kid)?);
    Ok(Unsigned::<A>::jws(header, payload.as_bytes())?.sign(&key)?.as_str().to_owned())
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
        .map(|(i, c)| if i == at { if c == 'A' { 'B' } else { 'A' } } else { c })
        .collect::<String>();
    Ok(format!("{head}.{swapped}"))
}

fn issue(out: &mut impl Write) -> Result<(), Fail> {
    let keys: Value = serde_json::from_str(KEYS)?;
    let (mut jwks, mut tokens, mut tampered, mut wrong_kid) = (vec![], vec![], vec![], vec![]);
    for alg in ALGS {
        let key = keys.get(alg).ok_or("key missing")?;
        let (kid, jwk, payload) = (text(key, "kid")?, key.to_string(), payload(alg));
        if alg != "HS256" {
            let mut public = key.clone();
            for name in PRIVATE {
                public.as_object_mut().map(|m| m.remove(name));
            }
            jwks.push(public);
        }
        let token = sign(alg, &jwk, kid, &payload)?;
        // a token signed under a kid the JWKS does not hold: the same key, so only the lookup can refuse it
        wrong_kid.push(json!({"alg": alg, "token": sign(alg, &jwk, "no-such-kid", &payload)?, "payload": payload}));
        tampered.push(json!({"alg": alg, "token": flip(&token)?, "payload": payload}));
        tokens.push(json!({"alg": alg, "token": token, "payload": payload}));
    }
    let jwks = json!({"keys": jwks});
    // the published set is one jose itself accepts as public keys
    let set = jose::JwkSet::decode_public(jwks.to_string().as_bytes())?;
    if set.entries().len() != ALGS.len() - 1 {
        return Err("jose dropped a published key".into());
    }
    let bundle = json!({"jwks": jwks, "tokens": tokens, "tampered": tampered, "wrong_kid": wrong_kid});
    out.write_all(bundle.to_string().as_bytes())?;
    Ok(())
}

fn check(out: &mut impl Write) -> Result<bool, Fail> {
    let keys: Value = serde_json::from_str(KEYS)?;
    let mut input = String::new();
    std::io::stdin().read_to_string(&mut input)?;
    let bundle: Value = serde_json::from_str(&input)?;
    let list = |name: &str| bundle.get(name).and_then(Value::as_array).cloned().unwrap_or_default();
    let (mut ok, mut count) = (true, 0);
    let mut line = |pass: bool, text: String| -> Result<(), Fail> {
        ok &= pass;
        count += 1;
        writeln!(out, "{} {text}", if pass { "PASS" } else { "FAIL" })?;
        Ok(())
    };
    for entry in list("tokens") {
        let (alg, token) = (text(&entry, "alg")?, text(&entry, "token")?);
        let jwk = keys.get(alg).ok_or("key missing")?.to_string();
        let got = verify(alg, &jwk, token);
        let pass = got.as_deref().ok() == Some(text(&entry, "payload")?.as_bytes());
        line(pass, format!("jose verifies node {alg}{}", got.err().map_or(String::new(), |e| format!(" ({:?})", e.kind()))))?;
    }
    for entry in list("tampered") {
        let (alg, token) = (text(&entry, "alg")?, text(&entry, "token")?);
        let jwk = keys.get(alg).ok_or("key missing")?.to_string();
        let kind = verify(alg, &jwk, token).err().map(|e| e.kind());
        line(kind == Some(ErrorKind::BadSignature), format!("jose refuses node {alg} with one signature byte flipped ({kind:?})"))?;
    }
    if count != 2 * ALGS.len() {
        return Err("Node's bundle lacks a token".into());
    }
    Ok(ok)
}

fn run(mode: Option<&str>) -> Result<bool, Fail> {
    let mut out = std::io::stdout();
    match mode {
        Some("issue") => issue(&mut out).map(|()| true),
        Some("verify") => check(&mut out),
        _ => Err("usage: interop <issue|verify>".into()),
    }
}

fn main() -> ExitCode {
    match run(std::env::args().nth(1).as_deref()) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(e) => {
            // stderr only: stdout carries the bundle or the PASS lines
            let _ = writeln!(std::io::stderr(), "interop: {e}");
            ExitCode::FAILURE
        }
    }
}
