#![no_main]

use libfuzzer_sys::fuzz_target;
use pass_sworm::crypto::Key;
use pass_sworm::sync::wire::{WireOp, open_op};

// A sync peer controls every byte it sends. Decoding an envelope and trying to
// open it must never panic, and random bytes must never authenticate.
fuzz_target!(|data: &[u8]| {
    let Ok(wire) = ciborium::from_reader::<WireOp, _>(data) else {
        return;
    };
    let key = Key::from_bytes([7u8; 32]);
    assert!(open_op(&key, &wire).is_err());
});
