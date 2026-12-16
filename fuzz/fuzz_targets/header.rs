#![no_main]

use libfuzzer_sys::fuzz_target;

// The vault file is untrusted input: the header parser must never panic, and
// anything it accepts must re-serialize to the same bytes.
fuzz_target!(|data: &[u8]| {
    if let Ok(header) = pass_sworm::format::Header::from_bytes(data) {
        let again = header.to_bytes();
        assert_eq!(&data[..again.len()], &again[..]);
    }
});
