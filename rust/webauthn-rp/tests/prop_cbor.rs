//! Property `prop_cbor`: the strict reader and canonical form agree (R2, R5).
//! - decode then encode is the identity on every canonical encoding, and decode reads back the value;
//! - every non-canonical encoding of that value (a head wider than shortest, map entries out of order, a duplicate
//!   key) is `Malformed`;
//! - the `cbor` and `cose_key` fuzz properties hold on the committed corpora, each seed's outcome named in its file
//!   name (`fuzz_corpus.rs` replays the other targets').
//!
//! The reader and parser are compiled into this crate from `src/`, as in `row_cbor.rs`.
#![expect(
    dead_code,
    reason = "the parts of the readers the public constructors reach"
)]
extern crate alloc;
use proptest::prelude::*;
use proptest::test_runner::{RngSeed, TestCaseError, TestRunner};
use webauthn_rp::{MAX_CBOR_DEPTH, MAX_CBOR_ITEMS};

#[path = "../fuzz/property/canonical.rs"]
mod canonical;
#[path = "../src/cbor.rs"]
mod cbor;
#[path = "../fuzz/property/cbor.rs"]
mod cbor_property;
#[path = "../src/cose.rs"]
pub mod cose;
#[path = "../fuzz/property/cose_key.rs"]
mod cose_key_property;
#[path = "../src/error.rs"]
pub mod error;

use canonical::{Quirk, encode, encode_with};
use cbor::{Order, Value, decode};
use error::ErrorKind;

static ZEROS: [u8; 65_536] = [0; 65_536];
const TEXT: &str = "the quick brown fox jumps over the lazy dog, then again: é, ü, 日本語, and so on past 255 bytes. the quick brown fox jumps over the lazy dog, then again: é, ü, 日本語, and so on past 255 bytes. the quick brown fox jumps over the lazy dog, then again: é, ü, 日本語, and so on past 255 bytes.";

/// An argument at or near each head width's edge, or anything.
fn argument() -> impl Strategy<Value = u64> {
    prop_oneof![
        0..30u64,
        Just(0xff),
        Just(0x100),
        Just(0xffff),
        Just(0x1_0000),
        Just(0xffff_ffff),
        Just(0x1_0000_0000),
        Just(u64::MAX),
        any::<u64>(),
    ]
}

fn leaf() -> impl Strategy<Value = Value<'static>> {
    let lengths = prop_oneof![0..30usize, Just(255), Just(256), Just(65_535), Just(65_536)];
    prop_oneof![
        argument().prop_map(Value::Unsigned),
        argument().prop_map(Value::Negative),
        lengths
            .clone()
            .prop_map(|n| Value::Bytes(ZEROS.get(..n).unwrap_or_default())),
        // a char boundary at or before `n`
        (0..TEXT.len()).prop_map(|n| Value::Text(
            (0..=n)
                .rev()
                .find_map(|m| TEXT.get(..m))
                .unwrap_or_default()
        )),
        Just(Value::False),
        Just(Value::True),
        Just(Value::Null),
    ]
}

/// Values inside the reader's depth and item bounds, maps with unique keys in canonical order.
fn value() -> impl Strategy<Value = Value<'static>> {
    leaf().prop_recursive(6, 40, 4, |inner| {
        prop_oneof![
            prop::collection::vec(inner.clone(), 0..4).prop_map(Value::Array),
            prop::collection::vec((inner.clone(), inner), 0..4).prop_map(|mut entries| {
                entries.sort_by_cached_key(|(key, _)| {
                    let bytes = encode(key);
                    (bytes.len(), bytes)
                });
                entries.dedup_by_key(|(key, _)| encode(key));
                Value::Map(entries)
            }),
        ]
    })
}

fn runner(seed: u64) -> TestRunner {
    TestRunner::new(ProptestConfig {
        cases: 256,
        rng_seed: RngSeed::Fixed(seed),
        failure_persistence: None,
        ..ProptestConfig::default()
    })
}

fn fail(message: String) -> TestCaseError {
    TestCaseError::fail(message)
}

fn kind(bytes: &[u8]) -> Option<ErrorKind> {
    decode(bytes, Order::Canonical).err().map(|e| e.kind())
}

#[test]
fn decode_then_encode_is_the_identity_on_canonical_encodings() {
    let outcome = runner(0x5eed_c0de).run(&value(), |value| {
        let bytes = encode(&value);
        let decoded = decode(&bytes, Order::Canonical)
            .map_err(|e| fail(format!("canonical bytes refused: {:?}", e.kind())))?;
        prop_assert_eq!(&decoded, &value);
        prop_assert_eq!(encode(&decoded), bytes);
        Ok(())
    });
    assert_eq!(outcome, Ok(()));
}

/// The three non-canonical writings, each at a site chosen by `pick`, of a value that has one.
fn refused(quirk: fn(usize) -> Quirk, sites: fn(canonical::Sites) -> usize) {
    let tried = std::cell::Cell::new(0_u32);
    let outcome = runner(0x5eed_0bad).run(&(value(), any::<usize>()), |(value, pick)| {
        let count = sites(encode_with(&value, Quirk::None).1);
        let Some(site) = pick.checked_rem(count) else {
            return Ok(());
        };
        tried.set(tried.get() + 1);
        let (bytes, _) = encode_with(&value, quirk(site));
        prop_assert_ne!(&bytes, &encode(&value));
        prop_assert_eq!(kind(&bytes), Some(ErrorKind::Malformed));
        Ok(())
    });
    assert_eq!(outcome, Ok(()));
    assert!(
        tried.get() > 64,
        "{} cases had a site to depart at",
        tried.get()
    );
}

#[test]
fn a_head_wider_than_shortest_is_refused() {
    refused(Quirk::Widen, |s| s.widen);
}

#[test]
fn map_entries_out_of_order_are_refused() {
    refused(Quirk::Swap, |s| s.swap);
}

#[test]
fn a_duplicate_key_is_refused() {
    refused(Quirk::Duplicate, |s| s.duplicate);
}

/// Each quirk's smallest instance, with the departure in the bytes: the control that the property above cannot
/// pass by refusing everything, and that the writer departs where it says.
#[test]
fn the_quirks_write_what_they_name() {
    let map = Value::Map(vec![
        (Value::Unsigned(1), Value::Null),
        (Value::Unsigned(2), Value::Null),
    ]);
    let cases = [
        (Value::Unsigned(5), Quirk::Widen(0), &[0x18, 5][..]),
        (
            Value::Unsigned(300),
            Quirk::Widen(0),
            &[0x1a, 0, 0, 1, 0x2c],
        ),
        (
            Value::Unsigned(1 << 32),
            Quirk::None,
            &[0x1b, 0, 0, 0, 1, 0, 0, 0, 0],
        ),
        (Value::Text("a"), Quirk::Widen(0), &[0x78, 1, b'a']),
        (map.clone(), Quirk::None, &[0xa2, 1, 0xf6, 2, 0xf6]),
        (map.clone(), Quirk::Swap(0), &[0xa2, 2, 0xf6, 1, 0xf6]),
        (map, Quirk::Duplicate(0), &[0xa3, 1, 0xf6, 1, 0xf6, 2, 0xf6]),
    ];
    for (value, quirk, want) in cases {
        assert_eq!(encode_with(&value, quirk).0, want, "{value:?} {quirk:?}");
    }
    // positive control: the canonical forms read, the departures do not
    assert!(kind(&[0xa2, 1, 0xf6, 2, 0xf6]).is_none());
    assert_eq!(kind(&[0x18, 5]), Some(ErrorKind::Malformed));
    assert_eq!(kind(&[0xa2, 2, 0xf6, 1, 0xf6]), Some(ErrorKind::Malformed));
    assert_eq!(
        kind(&[0xa3, 1, 0xf6, 1, 0xf6, 2, 0xf6]),
        Some(ErrorKind::Malformed)
    );
}

/// The bound a generated value stays inside is the reader's, so a refusal above is never `TooLarge`.
#[test]
fn generated_values_stay_inside_the_reader_bounds() {
    let outcome = runner(0x5eed_b0d5).run(&value(), |value| {
        prop_assert!(
            kind(&encode(&value)).is_none(),
            "depth {MAX_CBOR_DEPTH} and {MAX_CBOR_ITEMS} items"
        );
        Ok(())
    });
    assert_eq!(outcome, Ok(()));
}

/// Replays `target`'s corpus through its property: no input panics, and a seed named `<outcome>-NN` has that outcome.
fn replay(target: &str, check: fn(&[u8]) -> Result<(), ErrorKind>) -> usize {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("fuzz/corpus")
        .join(target);
    let mut named = 0;
    for (name, data) in testkit::fixture::files(&dir) {
        let outcome = testkit::fixture::replay(&format!("{target}/{name}"), || check(&data));
        if let Some((want, _)) = name.split_once('-') {
            let got = outcome.map_or_else(|kind| format!("{kind:?}"), |()| String::from("ok"));
            assert_eq!(got, want, "{target}/{name}");
            named += 1;
        }
    }
    named
}

#[test]
fn cbor_corpus() {
    assert_eq!(replay("cbor", cbor_property::check), 19);
}

#[test]
fn cose_key_corpus() {
    assert_eq!(replay("cose_key", cose_key_property::check), 22);
}

/// The empty input, which no corpus file holds (an empty file is an unread scan to `just purity`).
#[test]
fn the_empty_input_is_malformed() {
    assert_eq!(cbor_property::check(&[]), Err(ErrorKind::Malformed));
    assert_eq!(cose_key_property::check(&[]), Err(ErrorKind::Malformed));
}
