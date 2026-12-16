#![no_main]

use libfuzzer_sys::fuzz_target;

// Whole-file entry point. Inputs whose header carries valid KDF parameters would
// run Argon2id, so only files that fail header validation (the overwhelming
// majority) are exercised here; the goal is "never panic, always Err".
fuzz_target!(|data: &[u8]| {
    if pass_sworm::format::Header::from_bytes(data).is_err() {
        assert!(pass_sworm::format::unlock(data, "pw").is_err());
    }
});
