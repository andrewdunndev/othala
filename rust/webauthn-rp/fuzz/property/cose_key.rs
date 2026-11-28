//! `cose_key`: the input as one CBOR item read as a COSE_Key; an item that reads is its own canonical encoding, and
//! a key that parses is the key its own canonical COSE_Key encoding parses to, which is the input itself when the
//! input has no members beyond the five ES256 defines (R5).
use alloc::vec;
use webauthn_rp::MAX_ATTESTATION_OBJECT;

use crate::canonical::encode;
use crate::cbor::{Order, Value, decode};
use crate::cose::{CoseAlgorithm, CoseKey};
use crate::error::ErrorKind;

pub(crate) fn check(data: &[u8]) -> Result<(), ErrorKind> {
    if data.len() > MAX_ATTESTATION_OBJECT {
        return Err(ErrorKind::TooLarge);
    }
    let value = decode(data, Order::Canonical).map_err(|e| e.kind())?;
    assert!(
        encode(&value) == data,
        "an item that reads is its own canonical encoding"
    );
    let key = CoseKey::parse(&value).map_err(|e| e.kind())?;
    // only ES256 parses before webauthn-08
    assert!(
        matches!(key, CoseKey::Es256 { .. }),
        "a key that parses is ES256"
    );
    let CoseKey::Es256 { x, y } = &key else {
        return Ok(());
    };
    assert!(key.algorithm() == CoseAlgorithm::Es256);
    let canonical = encode(&Value::Map(vec![
        (Value::Unsigned(1), Value::Unsigned(2)),
        (Value::Unsigned(3), Value::Negative(6)),
        (Value::Negative(0), Value::Unsigned(1)),
        (Value::Negative(1), Value::Bytes(x)),
        (Value::Negative(2), Value::Bytes(y)),
    ]));
    assert!(
        decode(&canonical, Order::Canonical)
            .ok()
            .and_then(|v| CoseKey::parse(&v).ok())
            .is_some_and(|again| again == key),
        "a key reads back from its canonical encoding"
    );
    if matches!(&value, Value::Map(entries) if entries.len() == 5) {
        assert!(canonical == data, "five members are the five of the key");
    }
    Ok(())
}
