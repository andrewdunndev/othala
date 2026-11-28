//! `cbor`: the input as one CBOR item through the strict reader; an item that reads is written back, by an encoder
//! that shares nothing with the reader, to the same canonical bytes (R2).
use webauthn_rp::MAX_ATTESTATION_OBJECT;

use crate::canonical::encode;
use crate::cbor::{Order, decode, read};
use crate::error::ErrorKind;

pub(crate) fn check(data: &[u8]) -> Result<(), ErrorKind> {
    // the reader's caller bounds its input first (R1); past the bound is not this target's question
    if data.len() > MAX_ATTESTATION_OBJECT {
        return Err(ErrorKind::TooLarge);
    }
    let tolerant = read(data, Order::TopTolerant);
    let (value, rest) = read(data, Order::Canonical).map_err(|e| e.kind())?;
    let used = data.get(..data.len() - rest.len()).unwrap_or_default();
    assert!(
        encode(&value) == used,
        "an item that reads is its own canonical encoding"
    );
    assert!(
        tolerant.is_ok_and(|(other, _)| other == value),
        "the tolerant reader takes every item the canonical one does, to the same value"
    );
    let whole = decode(data, Order::Canonical);
    if rest.is_empty() {
        assert!(whole.is_ok_and(|v| v == value), "decode is read of all");
        Ok(())
    } else {
        assert!(
            whole.is_err_and(|e| e.kind() == ErrorKind::Malformed),
            "bytes after the item are Malformed"
        );
        Err(ErrorKind::Malformed)
    }
}
