//! Row `cose`: RFC 9052 7 and RFC 9053 2.1, 7.1 as `CoseKey::parse` reads a COSE_Key map, one rule per test.
//! The reader and parser are compiled into this crate from `src/`, so a mutant of either fails here. Each refusal asserts the exact kind, and the
//! key every test starts from parses, so a parser that refused everything fails.
#![expect(
    dead_code,
    reason = "the parts of the readers the public constructors reach"
)]
extern crate alloc;
use webauthn_rp::{MAX_CBOR_DEPTH, MAX_CBOR_ITEMS};

use alloc::vec;
use alloc::vec::Vec;

use cbor::Value;
use cose::CoseKey;
use error::ErrorKind;

#[path = "../src/cbor.rs"]
mod cbor;
#[path = "../src/cose.rs"]
pub mod cose;
#[path = "../src/error.rs"]
pub mod error;

// the P-256 base point
const X: [u8; 32] = [
    0x6b, 0x17, 0xd1, 0xf2, 0xe1, 0x2c, 0x42, 0x47, 0xf8, 0xbc, 0xe6, 0xe5, 0x63, 0xa4, 0x40, 0xf2,
    0x77, 0x03, 0x7d, 0x81, 0x2d, 0xeb, 0x33, 0xa0, 0xf4, 0xa1, 0x39, 0x45, 0xd8, 0x98, 0xc2, 0x96,
];
const Y: [u8; 32] = [
    0x4f, 0xe3, 0x42, 0xe2, 0xfe, 0x1a, 0x7f, 0x9b, 0x8e, 0xe7, 0xeb, 0x4a, 0x7c, 0x0f, 0x9e, 0x16,
    0x2b, 0xce, 0x33, 0x57, 0x6b, 0x31, 0x5e, 0xce, 0xcb, 0xb6, 0x40, 0x68, 0x37, 0xbf, 0x51, 0xf5,
];

const KTY: u64 = 1;
const ALG: u64 = 3;
const KEY_OPS: u64 = 4;

type Entries<'a> = Vec<(Value<'a>, Value<'a>)>;

// an ES256 public key: kty EC2, alg -7, crv P-256, then x and y
fn es256() -> Entries<'static> {
    vec![
        (Value::Unsigned(KTY), Value::Unsigned(2)),
        (Value::Unsigned(ALG), Value::Negative(6)),
        (Value::Negative(0), Value::Unsigned(1)),
        (Value::Negative(1), Value::Bytes(&X)),
        (Value::Negative(2), Value::Bytes(&Y)),
    ]
}

fn with<'a>(mut entries: Entries<'a>, label: Value<'a>, value: Value<'a>) -> Entries<'a> {
    entries.retain(|(l, _)| *l != label);
    entries.push((label, value));
    entries
}

fn without<'a>(mut entries: Entries<'a>, label: &Value<'a>) -> Entries<'a> {
    entries.retain(|(l, _)| l != label);
    entries
}

fn parse(entries: Entries<'_>) -> Result<CoseKey, ErrorKind> {
    CoseKey::parse(&Value::Map(entries)).map_err(|e| e.kind())
}

fn is_es256(key: Result<CoseKey, ErrorKind>) {
    assert_eq!(key, Ok(CoseKey::Es256 { x: X, y: Y }));
}

//= https://www.rfc-editor.org/rfc/rfc9052#section-7.1
//= type=test
//# This parameter MUST be present in a key object.
//= https://www.rfc-editor.org/rfc/rfc9053#section-2.1
//= type=test
//# * The "kty" field MUST be present, and it MUST be "EC2".
#[test]
fn kty_is_present_and_ec2() {
    is_es256(parse(es256()));
    assert_eq!(
        parse(without(es256(), &Value::Unsigned(KTY))),
        Err(ErrorKind::Malformed)
    );
    assert_eq!(
        parse(with(es256(), Value::Unsigned(KTY), Value::Text("EC2"))),
        Err(ErrorKind::Malformed)
    );
    // OKP and RSA are other key types: not built, so `Algorithm`, never a parse of their labels as EC2's
    for kty in [1, 3, 4] {
        assert_eq!(
            parse(with(es256(), Value::Unsigned(KTY), Value::Unsigned(kty))),
            Err(ErrorKind::Algorithm),
            "kty {kty}"
        );
    }
}

//= https://www.rfc-editor.org/rfc/rfc9052#section-7.1
//= type=test
//# Implementations MUST verify that the key type is appropriate for the algorithm being processed.
//= https://www.rfc-editor.org/rfc/rfc9052#section-7.1
//= type=test
//# If this parameter is present in the key structure, the application MUST verify that this algorithm matches the algorithm for which the key is being used.
//= https://www.rfc-editor.org/rfc/rfc9052#section-7.1
//= type=test
//# If the algorithms do not match, then this key object MUST NOT be used to perform the cryptographic operation.
//= https://www.rfc-editor.org/rfc/rfc9053#section-2.1
//= type=test
//# * If the "alg" field is present, it MUST match the ECDSA signature algorithm being used.
#[test]
fn alg_must_fit_the_key_type_and_the_key() {
    // a key without `alg` is refused (house rule, R5); `alg` of another algorithm on an EC2 key, or ES256 on another key type, is `Algorithm`
    assert_eq!(
        parse(without(es256(), &Value::Unsigned(ALG))),
        Err(ErrorKind::Malformed)
    );
    assert_eq!(
        parse(with(es256(), Value::Unsigned(ALG), Value::Text("ES256"))),
        Err(ErrorKind::Malformed)
    );
    for alg in [34, 7, 256, 0, 5] {
        assert_eq!(
            parse(with(es256(), Value::Unsigned(ALG), Value::Negative(alg))),
            Err(ErrorKind::Algorithm),
            "alg -1 - {alg}"
        );
    }
    assert_eq!(
        parse(with(es256(), Value::Unsigned(ALG), Value::Unsigned(6))),
        Err(ErrorKind::Algorithm)
    );
    let okp_with_es256 = with(es256(), Value::Unsigned(KTY), Value::Unsigned(1));
    assert_eq!(parse(okp_with_es256), Err(ErrorKind::Algorithm));
}

//= https://www.rfc-editor.org/rfc/rfc9053#section-2.1
//= type=test
//# * If the "key_ops" field is present, it MUST include "verify" when verifying an ECDSA signature.
#[test]
fn key_ops_when_present_must_include_verify() {
    let ops = |v: Vec<Value<'static>>| with(es256(), Value::Unsigned(KEY_OPS), Value::Array(v));
    is_es256(parse(ops(vec![Value::Unsigned(2)])));
    is_es256(parse(ops(vec![Value::Unsigned(1), Value::Unsigned(2)])));
    is_es256(parse(ops(vec![Value::Text("verify")])));
    assert_eq!(
        parse(ops(vec![Value::Unsigned(1)])),
        Err(ErrorKind::Malformed),
        "sign only"
    );
    assert_eq!(
        parse(ops(vec![Value::Text("sign")])),
        Err(ErrorKind::Malformed),
        "sign by name"
    );
    assert_eq!(parse(ops(vec![])), Err(ErrorKind::Malformed), "empty");
    assert_eq!(
        parse(ops(vec![Value::Unsigned(3)])),
        Err(ErrorKind::Malformed),
        "encrypt only"
    );
    assert_eq!(
        parse(with(es256(), Value::Unsigned(KEY_OPS), Value::Unsigned(2))),
        Err(ErrorKind::Malformed),
        "not an array"
    );
    // an unbuilt pair is refused as such before its key_ops are read
    let rsa = with(
        with(es256(), Value::Unsigned(KTY), Value::Unsigned(3)),
        Value::Unsigned(KEY_OPS),
        Value::Array(vec![]),
    );
    assert_eq!(parse(rsa), Err(ErrorKind::Algorithm));
}

//= https://www.rfc-editor.org/rfc/rfc9053#section-7.1
//= type=test
//# Applications MUST check that the curve and the key type are consistent and reject a key if they are not.
#[test]
fn curve_and_key_type_are_consistent() {
    let crv = |v: Value<'static>| parse(with(es256(), Value::Negative(0), v));
    for other in [2, 3, 4, 5, 6, 7] {
        assert_eq!(
            crv(Value::Unsigned(other)),
            Err(ErrorKind::Malformed),
            "crv {other}"
        );
    }
    assert_eq!(crv(Value::Negative(0)), Err(ErrorKind::Malformed));
    assert_eq!(crv(Value::Text("P-256")), Err(ErrorKind::Malformed));
    is_es256(crv(Value::Unsigned(1)));
}

//= https://www.rfc-editor.org/rfc/rfc9053#section-7.1.1
//= type=test
//# For public keys, it is REQUIRED that "crv", "x", and "y" be present in the structure.
#[test]
fn crv_x_and_y_are_each_required() {
    for label in 0..3 {
        assert_eq!(
            parse(without(es256(), &Value::Negative(label))),
            Err(ErrorKind::Malformed),
            "label -{}",
            label + 1
        );
    }
    // a private key's `d` is not a public one's `y`
    let private = with(
        without(es256(), &Value::Negative(2)),
        Value::Negative(3),
        Value::Bytes(&Y),
    );
    assert_eq!(parse(private), Err(ErrorKind::Malformed));
    // and an unknown label beside a full key is ignored
    is_es256(parse(with(es256(), Value::Negative(3), Value::Bytes(&Y))));
}

//= https://www.rfc-editor.org/rfc/rfc9053#section-7.1.1
//= type=test
//# Leading-zero octets MUST be preserved.
#[test]
fn coordinates_are_exactly_32_octets() {
    use p256::elliptic_curve::sec1::ToSec1Point;
    // the first multiple of the base point whose x begins with a zero octet: a valid key whose coordinate loses an octet if the zero is dropped
    let found = (1u16..4096).find_map(|k| {
        let mut scalar = [0u8; 32];
        scalar[30..].copy_from_slice(&k.to_be_bytes());
        let sec1 = p256::SecretKey::from_slice(&scalar)
            .ok()?
            .public_key()
            .to_sec1_point(false);
        let x: [u8; 32] = sec1.x()?.as_slice().try_into().ok()?;
        let y: [u8; 32] = sec1.y()?.as_slice().try_into().ok()?;
        (x[0] == 0).then_some((x, y))
    });
    assert!(
        found.is_some(),
        "a point with a leading zero octet in x is among the first 4095 multiples"
    );
    let (x, y) = found.unwrap_or_default();
    let full = |x: &'static [u8], y: &'static [u8]| {
        parse(with(
            with(es256(), Value::Negative(1), Value::Bytes(x)),
            Value::Negative(2),
            Value::Bytes(y),
        ))
    };
    let (x, y) = (&*Vec::leak(x.to_vec()), &*Vec::leak(y.to_vec()));
    // control: the 32 octets, zero included, are read as that key
    assert_eq!(
        full(x, y),
        Ok(CoseKey::Es256 {
            x: x.try_into().unwrap_or([0; 32]),
            y: y.try_into().unwrap_or([0; 32])
        })
    );
    // the same x with its zero octet stripped is on the curve once padded, yet it is refused: it is 31 octets
    assert_eq!(full(&x[1..], y), Err(ErrorKind::Malformed));
    // empty, or padded past 32 octets, is refused too
    assert_eq!(full(&x[..0], y), Err(ErrorKind::Malformed));
    let padded = [&[0][..], x].concat();
    assert_eq!(
        parse(with(es256(), Value::Negative(1), Value::Bytes(&padded))),
        Err(ErrorKind::Malformed)
    );
}
