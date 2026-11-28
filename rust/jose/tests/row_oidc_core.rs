//! The example ID Tokens of OpenID Connect Core 1.0 (incorporating errata set 2) Appendix A, from the spec text by
//! vectors/tools/extract_oidc_core.py: each verifies under the A.7 RSA key through the public API, its Claims read
//! back as the spec prints them, and `SigningAlg::half_hash` of each printed access_token and code gives the printed
//! at_hash and c_hash (Core 3.1.3.6, 3.2.2.9, 3.3.2.11).
//!
//! Expiry: the examples' `exp` (1311281970) is long past, so the Claims are read through `Policy::new`, which
//! requires `exp`, at an explicit verification time inside the token's life (`now` 1311281000, after `iat`
//! 1311280970); `Expiry::Unchecked` is not used. The boundary is proved both ways below.
//!
//! Citations are plain text, not `//=` annotations: Core is not among the pinned RFC texts the citation checker reads.
//! - Core 3.1.3.6 (at_hash): "Its value is the base64url encoding of the left-most half of the hash of the octets of
//!   the ASCII representation of the "access_token" value, where the hash algorithm used is the hash algorithm used
//!   in the "alg" Header Parameter of the ID Token's JOSE Header."
//! - Core 3.2.2.9: hash the access_token octets with the alg's hash, take the left-most half, base64url-encode it.
//! - Core 3.3.2.11 (c_hash): the same over the "code" value.
//!
//! Finding: every example token the spec prints (A.2, A.3, A.4, A.6) verifies and every printed hash matches. In this
//! edition the key is A.7 (not A.1) and A.5 carries no ID Token.
use base::UnixTime;
use jose::{
    Audience, Error, ErrorKind, Issuer, Jwk, Jwt, Leeway, Policy, Rs256, SigningAlg, TokenKind,
    Typ, VerifyKey,
};
use serde::Deserialize;
use testkit::vector;
use testkit::vectors::{Json, Outcome, run};

/// The Claims the examples print, every member the spec shows; an unlisted member fails the read, so a claim the
/// spec prints cannot go unchecked.
#[derive(Debug, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
struct Claims {
    iss: String,
    sub: String,
    aud: String,
    nonce: String,
    exp: u64,
    iat: u64,
    at_hash: Option<String>,
    c_hash: Option<String>,
    name: Option<String>,
    given_name: Option<String>,
    family_name: Option<String>,
    gender: Option<String>,
    birthdate: Option<String>,
    email: Option<String>,
    picture: Option<String>,
}

struct IdToken;

impl TokenKind for IdToken {
    const TYP: Typ = Typ::Generic;
    type Claims = Claims;
}

#[derive(Deserialize)]
struct KeyCase {
    jwk: Json,
}

#[derive(Deserialize)]
struct Case {
    id: String,
    section: String,
    id_token: String,
    claims: Json,
    access_token: Option<String>,
    code: Option<String>,
    at_hash: Option<String>,
    c_hash: Option<String>,
}

/// The A.7 key, as `Jwk::decode` takes it.
fn key() -> Result<VerifyKey<Rs256>, Error> {
    let mut text = String::new();
    let tally = run::<KeyCase>(vector!("oidc-core/key.json"), 1, |case| {
        text = case.jwk.text().to_owned();
        Outcome::Checked
    });
    assert_eq!((tally.total(), tally.checked()), (1, 1));
    Jwk::decode(text.as_bytes())?.verify_key()
}

/// The signature check alone, under the A.7 key.
fn verify(token: &str) -> Result<(), ErrorKind> {
    key()
        .and_then(|key| Jwt::parse(token)?.verify(&key))
        .map(|_| ())
        .map_err(|e| e.kind())
}

/// The token's Claims at `now`: the signature under the A.7 key, then the policy of the example (its issuer and
/// audience, no leeway, `exp` required).
fn read(token: &str, now: u64) -> Result<Claims, ErrorKind> {
    let policy = Issuer::new("https://server.example.com")
        .and_then(|iss| Policy::<IdToken>::new(iss, Audience::new("s6BhdRkqt3")?, Leeway::new(0)?));
    key()
        .and_then(|key| Jwt::parse(token)?.verify(&key))
        .and_then(|jwt| jwt.claims(&policy?, UnixTime::new(now)))
        .map_err(|e| e.kind())
}

/// Every case of the file, with a count so a case dropped from the file or skipped here fails.
fn cases(mut each: impl FnMut(&Case)) {
    let tally = run::<Case>(vector!("oidc-core/id-tokens.json"), 4, |case| {
        each(case);
        Outcome::Checked
    });
    assert_eq!((tally.total(), tally.checked()), (4, 4));
}

/// `s` with the character at `at` replaced by the next one of the base64url alphabet.
fn change_one(s: &str, at: usize) -> String {
    const ALPHABET: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let next = |c: char| {
        let i = ALPHABET.find(c).unwrap_or(0);
        ALPHABET.chars().nth((i + 1) % 64).unwrap_or('A')
    };
    let changed: String = s
        .char_indices()
        .map(|(i, c)| if i == at { next(c) } else { c })
        .collect();
    assert_ne!(changed, s, "the character at {at} changed");
    changed
}

#[test]
fn example_tokens_verify_and_read_back() {
    let (mut hashes, mut verified) = (0, 0);
    cases(|case| {
        // inside the token's life: after iat 1311280970, before exp 1311281970
        let claims = read(&case.id_token, 1_311_281_000);
        assert_eq!(
            claims.as_ref().map_err(|e| *e),
            Ok(&case.claims.parse::<Claims>()),
            "{} ({})",
            case.id,
            case.section
        );
        verified += 1;
        for (octets, printed, stated) in [
            (
                &case.access_token,
                &case.at_hash,
                claims.as_ref().map(|c| c.at_hash.clone()),
            ),
            (
                &case.code,
                &case.c_hash,
                claims.as_ref().map(|c| c.c_hash.clone()),
            ),
        ] {
            // the token states a hash exactly when its response carries the value it hashes
            assert_eq!(octets.is_some(), printed.is_some(), "{}", case.id);
            assert_eq!(stated.as_ref().ok(), Some(printed), "{}", case.id);
            if let (Some(octets), Some(printed)) = (octets, printed) {
                assert_eq!(
                    &SigningAlg::Rs256.half_hash(octets.as_bytes()),
                    printed,
                    "{}",
                    case.id
                );
                hashes += 1;
            }
        }
    });
    // A.2 (no hash), A.3 (at_hash), A.4 (c_hash), A.6 (both)
    assert_eq!((verified, hashes), (4, 4));
}

#[test]
fn expiry_is_judged_at_the_time_given() {
    cases(|case| {
        // exp is 1311281970: the last second before it reads, the second of it does not
        assert_eq!(
            read(&case.id_token, 1_311_281_969),
            Ok(case.claims.parse::<Claims>()),
            "{}",
            case.id
        );
        assert_eq!(
            read(&case.id_token, 1_311_281_970).map(|_| ()),
            Err(ErrorKind::Expired),
            "{}",
            case.id
        );
        // the present day, long after exp
        assert_eq!(
            read(&case.id_token, 1_800_000_000).map(|_| ()),
            Err(ErrorKind::Expired),
            "{}",
            case.id
        );
    });
}

#[test]
fn a_changed_signature_is_refused() {
    cases(|case| {
        assert_eq!(
            verify(&case.id_token),
            Ok(()),
            "{}: positive control",
            case.id
        );
        let start = case.id_token.rfind('.').map_or(0, |dot| dot + 1);
        let len = case.id_token.len() - start;
        assert_eq!(
            len, 342,
            "{}: a 2048-bit signature is 342 characters",
            case.id
        );
        // first, middle and next-to-last character (the last one carries two unused bits)
        for at in [0, len / 2, len - 2] {
            assert_eq!(
                verify(&change_one(&case.id_token, start + at)),
                Err(ErrorKind::BadSignature),
                "{} char {at}",
                case.id
            );
        }
    });
}

#[test]
fn a_changed_published_hash_does_not_match() {
    let mut refused = 0;
    cases(|case| {
        for (octets, printed) in [
            (&case.access_token, &case.at_hash),
            (&case.code, &case.c_hash),
        ] {
            let (Some(octets), Some(printed)) = (octets, printed) else {
                continue;
            };
            let computed = SigningAlg::Rs256.half_hash(octets.as_bytes());
            assert_eq!(
                &computed, printed,
                "{}: the unchanged hash matches",
                case.id
            );
            assert_eq!(printed.len(), 22, "{}: 128 bits, base64url", case.id);
            for at in [0, printed.len() / 2, printed.len() - 1] {
                assert_ne!(computed, change_one(printed, at), "{} char {at}", case.id);
                refused += 1;
            }
            // the hash follows the alg: SHA-512's left half is not the RS256 value
            assert_ne!(
                SigningAlg::Rs512.half_hash(octets.as_bytes()),
                *printed,
                "{}",
                case.id
            );
            // and a one-character change of the hashed value changes the hash
            assert_ne!(
                SigningAlg::Rs256.half_hash(change_one(octets, 0).as_bytes()),
                *printed,
                "{}",
                case.id
            );
        }
    });
    // four published hashes, three changed positions each
    assert_eq!(refused, 12);
}
