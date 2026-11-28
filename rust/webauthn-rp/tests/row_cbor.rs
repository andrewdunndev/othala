//! Row `cbor`: the oracle's `cbor.json` through the strict reader and the ES256 COSE parser, which no public constructor reaches before webauthn-04.
//! The reader and parser are compiled into this crate from `src/`, so a mutant of either fails here.
#![expect(
    dead_code,
    reason = "the parts of the readers the public constructors reach"
)]
extern crate alloc;
use alloc::vec;
use webauthn_rp::{MAX_CBOR_DEPTH, MAX_CBOR_ITEMS};

#[path = "../src/cbor.rs"]
mod cbor;
#[path = "../src/cose.rs"]
pub mod cose;
#[path = "../src/error.rs"]
pub mod error;
#[path = "support/hex.rs"]
mod hex;
#[path = "support/cbor.rs"]
mod oracle;
#[path = "support/refusal.rs"]
mod refusal;

#[test]
fn cbor() {
    oracle::cases();
}

// RFC 8949 sections 3 and 4.2, one rule per test. Each refusal asserts the exact kind, and a control beside it shows the shortest form is read, so a reader that
// refused everything or accepted everything fails.
use cbor::{Order, Value, decode};
use error::ErrorKind;

fn kind(bytes: &[u8], order: Order) -> Option<ErrorKind> {
    decode(bytes, order).err().map(|e| e.kind())
}

fn refused(bytes: &[u8]) -> Option<ErrorKind> {
    kind(bytes, Order::Canonical)
}

// `head` read as an unsigned integer and, with its major type changed, as a negative one: the item `value` when `shortest`, else `Malformed`
fn majors(head: &[u8], value: u64, shortest: bool) {
    let mut negative = head.to_vec();
    if let Some(first) = negative.first_mut() {
        *first |= 0x20;
    }
    for (bytes, item) in [
        (head.to_vec(), Value::Unsigned(value)),
        (negative, Value::Negative(value)),
    ] {
        let got = decode(&bytes, Order::Canonical);
        if shortest {
            assert_eq!(got, Ok(item), "{bytes:02x?}");
        } else {
            assert_eq!(
                got.err().map(|e| e.kind()),
                Some(ErrorKind::Malformed),
                "{bytes:02x?}"
            );
        }
    }
}

//= https://www.rfc-editor.org/rfc/rfc8949#section-4.2.1
//= type=test
//# * Preferred serialization MUST be used.
//= https://www.rfc-editor.org/rfc/rfc8949#section-4.2.1
//= type=test
//# In particular, this means that arguments (see Section 3) for integers, lengths in major types 2 through 5, and tags MUST be as short as possible, for instance:
//= https://www.rfc-editor.org/rfc/rfc8949#section-4.2.1
//= type=test
//# - 0 to 23 and -1 to -24 MUST be expressed in the same byte as the major type;
#[test]
fn argument_in_the_head_byte_up_to_23() {
    majors(&[0x17], 23, true);
    majors(&[0x18, 0x17], 23, false);
    majors(&[0x18, 0x00], 0, false);
    majors(&[0x18, 0x18], 24, true);
}

//= https://www.rfc-editor.org/rfc/rfc8949#section-4.2.1
//= type=test
//# * Preferred serialization MUST be used.
//= https://www.rfc-editor.org/rfc/rfc8949#section-4.2.1
//= type=test
//# In particular, this means that arguments (see Section 3) for integers, lengths in major types 2 through 5, and tags MUST be as short as possible, for instance:
//= https://www.rfc-editor.org/rfc/rfc8949#section-4.2.1
//= type=test
//# - 24 to 255 and -25 to -256 MUST be expressed only with an additional uint8_t;
#[test]
fn argument_up_to_255_in_one_byte() {
    majors(&[0x18, 0xff], 255, true);
    majors(&[0x19, 0x00, 0xff], 255, false);
    majors(&[0x19, 0x00, 0x18], 24, false);
    majors(&[0x19, 0x01, 0x00], 256, true);
}

//= https://www.rfc-editor.org/rfc/rfc8949#section-4.2.1
//= type=test
//# * Preferred serialization MUST be used.
//= https://www.rfc-editor.org/rfc/rfc8949#section-4.2.1
//= type=test
//# In particular, this means that arguments (see Section 3) for integers, lengths in major types 2 through 5, and tags MUST be as short as possible, for instance:
//= https://www.rfc-editor.org/rfc/rfc8949#section-4.2.1
//= type=test
//# - 256 to 65535 and -257 to -65536 MUST be expressed only with an additional uint16_t;
#[test]
fn argument_up_to_65535_in_two_bytes() {
    majors(&[0x19, 0xff, 0xff], 65_535, true);
    majors(&[0x1a, 0x00, 0x00, 0xff, 0xff], 65_535, false);
    majors(&[0x1a, 0x00, 0x00, 0x01, 0x00], 256, false);
    majors(&[0x1a, 0x00, 0x01, 0x00, 0x00], 65_536, true);
}

//= https://www.rfc-editor.org/rfc/rfc8949#section-4.2.1
//= type=test
//# * Preferred serialization MUST be used.
//= https://www.rfc-editor.org/rfc/rfc8949#section-4.2.1
//= type=test
//# In particular, this means that arguments (see Section 3) for integers, lengths in major types 2 through 5, and tags MUST be as short as possible, for instance:
//= https://www.rfc-editor.org/rfc/rfc8949#section-4.2.1
//= type=test
//# - 65536 to 4294967295 and -65537 to -4294967296 MUST be expressed only with an additional uint32_t.
#[test]
fn argument_up_to_4294967295_in_four_bytes() {
    majors(&[0x1a, 0xff, 0xff, 0xff, 0xff], 4_294_967_295, true);
    majors(
        &[0x1b, 0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff],
        4_294_967_295,
        false,
    );
    majors(&[0x1b, 0, 0, 0, 0, 0, 0, 0, 0x18], 24, false);
    majors(&[0x1b, 0, 0, 0, 1, 0, 0, 0, 0], 4_294_967_296, true);
}

//= https://www.rfc-editor.org/rfc/rfc8949#section-4.2.1
//= type=test
//# In particular, this means that arguments (see Section 3) for integers, lengths in major types 2 through 5, and tags MUST be as short as possible, for instance:
#[test]
fn lengths_of_strings_arrays_and_maps_are_shortest() {
    // a length of one, written long, for each of the four major types that carry one
    for (long, short) in [
        (&[0x58, 0x01, 0xaa][..], &[0x41, 0xaa][..]),
        (&[0x78, 0x01, b'a'], &[0x61, b'a']),
        (&[0x98, 0x01, 0x00], &[0x81, 0x00]),
        (&[0xb8, 0x01, 0x00, 0x00], &[0xa1, 0x00, 0x00]),
        (&[0x59, 0x00, 0x01, 0xaa], &[0x41, 0xaa]),
    ] {
        assert_eq!(refused(long), Some(ErrorKind::Malformed), "{long:02x?}");
        assert_eq!(refused(short), None, "{short:02x?}");
    }
}

//= https://www.rfc-editor.org/rfc/rfc8949#section-4.2.1
//= type=test
//# * Indefinite-length items MUST NOT appear.
#[test]
fn indefinite_length_items_are_refused() {
    // the opener of a byte string, text string, array and map, each with its break, then a break and the reserved information 28 to 30 alone
    for bytes in [
        &[0x5f, 0xff][..],
        &[0x7f, 0xff],
        &[0x9f, 0xff],
        &[0xbf, 0xff],
        &[0x5f, 0x41, 0xaa, 0xff],
        &[0x9f, 0x01, 0xff],
        &[0xff],
        &[0x1f],
        &[0x3f],
        &[0x1c],
        &[0x1e],
    ] {
        assert_eq!(refused(bytes), Some(ErrorKind::Malformed), "{bytes:02x?}");
    }
    assert_eq!(
        refused(&[0x40]),
        None,
        "an empty definite byte string is read"
    );
    assert_eq!(refused(&[0x80]), None, "an empty definite array is read");
}

//= https://www.rfc-editor.org/rfc/rfc8949#section-3
//= type=test
//# A decoder MUST NOT return a decoded data item when it encounters input that is not a well-formed encoded CBOR data item (this does not detract from the usefulness of diagnostic and recovery tools that might make available some information from a damaged encoded CBOR data item).
#[test]
fn input_that_is_not_well_formed_returns_no_item() {
    for bytes in [
        &[][..],
        &[0x18],
        &[0x19, 0x01],
        &[0x42, 0x01],
        &[0x82, 0x01],
        &[0xa1, 0x01],
        &[0x62, 0xc3, 0x28],
        &[0xc0, 0x00],
        &[0xf9, 0x3e, 0x00],
        &[0x01, 0x02],
    ] {
        assert_eq!(refused(bytes), Some(ErrorKind::Malformed), "{bytes:02x?}");
    }
    assert_eq!(
        decode(&[0x62, b'h', b'i'], Order::Canonical),
        Ok(Value::Text("hi"))
    );
}

//= https://www.rfc-editor.org/rfc/rfc8949#section-5.6
//= type=test
//# A CBOR-based protocol MUST define what to do when a receiving application sees multiple identical keys in a map.
//= https://www.rfc-editor.org/rfc/rfc8949#section-5.6
//= type=test
//# The resulting rule in the protocol MUST respect the CBOR data model: it cannot prescribe a specific handling of the entries with the identical keys, except that it might have a rule that having identical keys in a map indicates a malformed map and that the decoder has to stop with an error.
#[test]
fn a_map_with_a_repeated_key_is_malformed() {
    // the same key twice, apart or adjacent, at the top, nested, and under the tolerant top order
    for bytes in [
        &[0xa2, 0x01, 0x00, 0x01, 0x01][..],
        &[0xa3, 0x02, 0x00, 0x01, 0x00, 0x02, 0x01],
        &[0xa1, 0x01, 0xa2, 0x01, 0x00, 0x01, 0x01],
        &[0xa2, 0x61, b'a', 0x00, 0x61, b'a', 0x00],
    ] {
        for order in [Order::Canonical, Order::TopTolerant] {
            assert_eq!(
                kind(bytes, order),
                Some(ErrorKind::Malformed),
                "{bytes:02x?}"
            );
        }
    }
    assert_eq!(
        decode(&[0xa2, 0x01, 0x00, 0x02, 0x01], Order::TopTolerant),
        Ok(Value::Map(vec![
            (Value::Unsigned(1), Value::Unsigned(0)),
            (Value::Unsigned(2), Value::Unsigned(1))
        ])),
        "two keys are read"
    );
}

//= https://www.rfc-editor.org/rfc/rfc8949#section-4.2.3
//= type=test
//# A CBOR encoding satisfies the "length-first core deterministic encoding requirements" if it satisfies the core deterministic encoding requirements except that the keys in every map MUST be sorted such that:
//= https://www.rfc-editor.org/rfc/rfc8949#section-5.6
//= type=test
//# Thus, a CBOR-based protocol MUST NOT specify that changing the key/value pair order in a map changes the semantics, except to specify that some orders are disallowed, for example, where they would not meet the requirements of a deterministic encoding (Section 4.2).
#[test]
fn map_keys_are_sorted_length_first_not_bytewise() {
    // 24 is `18 18` and -1 is `20`: bytewise lexicographic order puts 24 first, the CTAP2 length-first order puts -1 first
    assert_eq!(
        decode(&[0xa2, 0x20, 0x00, 0x18, 0x18, 0x00], Order::Canonical),
        Ok(Value::Map(vec![
            (Value::Negative(0), Value::Unsigned(0)),
            (Value::Unsigned(24), Value::Unsigned(0))
        ]))
    );
    assert_eq!(
        refused(&[0xa2, 0x18, 0x18, 0x00, 0x20, 0x00]),
        Some(ErrorKind::Malformed)
    );
    // same length: bytewise
    assert_eq!(refused(&[0xa2, 0x01, 0x00, 0x02, 0x00]), None);
    assert_eq!(
        refused(&[0xa2, 0x02, 0x00, 0x01, 0x00]),
        Some(ErrorKind::Malformed)
    );
}
