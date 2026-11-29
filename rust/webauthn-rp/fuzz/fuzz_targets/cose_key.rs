#![no_main]
extern crate alloc;
use webauthn_rp::{MAX_CBOR_DEPTH, MAX_CBOR_ITEMS};

// the reader and the COSE parser are crate-private: compiled in from `src/`, as `tests/row_cbor.rs` does
#[path = "../../src/cbor.rs"]
mod cbor;
#[path = "../../src/cose.rs"]
mod cose;
#[path = "../../src/error.rs"]
mod error;
#[path = "../property/canonical.rs"]
mod canonical;
#[path = "../property/cose_key.rs"]
mod property;

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let _outcome = property::check(data);
});
