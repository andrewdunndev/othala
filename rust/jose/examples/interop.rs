//! The Rust half of the jose and Node interop recipe (`just interop-jose`), run with `--features rsa-sign`.
//!
//! `interop issue` writes, to stdout, the public JWKS, a token per algorithm signed here, a copy of each with one
//! signature character changed, and a token whose `kid` no key has. `interop verify` reads Node's bundle from stdin and
//! prints a PASS or FAIL line per token. It exits non-zero on any FAIL. The keys are the committed test keys of
//! `interop/keys.json` (RFC 7520, RFC 7518, RFC 8037 and a derived P-384 vector), never generated.
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::process::ExitCode;

use jose::{
    Alg, EdDsa, ErrorKind, Es256, Es384, Header, Hs256, Jws, Kid, LocalAlg, Ps256, Rs256,
    SecretJwk, Unsigned,
};
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;

const KEYS: &str = include_str!("../interop/keys.json");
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

fn issue(out: &mut impl Write) -> Result<(), Fail> {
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
        issued.tampered.push(item(flip(&token)?));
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
    if set.entries().len() != ALGS.len() - 1 {
        return Err("jose dropped a published key".into());
    }
    out.write_all(serde_json::to_string(&issued)?.as_bytes())?;
    Ok(())
}

fn check(out: &mut impl Write) -> Result<bool, Fail> {
    let mut input = String::new();
    std::io::stdin().read_to_string(&mut input)?;
    let bundle: Received = serde_json::from_str(&input)?;
    if bundle.tokens.len() != ALGS.len() || bundle.tampered.len() != ALGS.len() {
        return Err("Node's bundle lacks a token".into());
    }
    let mut ok = true;
    for item in &bundle.tokens {
        let jwk = serde_json::to_string(&key(&item.alg)?.1)?;
        let got = verify(&item.alg, &jwk, &item.token);
        let pass = got.as_deref().ok() == Some(item.payload.as_bytes());
        ok &= pass;
        let why = got
            .err()
            .map_or(String::new(), |e| format!(" ({:?})", e.kind()));
        writeln!(
            out,
            "{} jose verifies node {}{why}",
            if pass { "PASS" } else { "FAIL" },
            item.alg
        )?;
    }
    for item in &bundle.tampered {
        let jwk = serde_json::to_string(&key(&item.alg)?.1)?;
        let kind = verify(&item.alg, &jwk, &item.token).err().map(|e| e.kind());
        let pass = kind == Some(ErrorKind::BadSignature);
        ok &= pass;
        let verdict = if pass { "PASS" } else { "FAIL" };
        writeln!(
            out,
            "{verdict} jose refuses node {} with one signature byte flipped ({kind:?})",
            item.alg
        )?;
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
