#![no_main]
use libfuzzer_sys::fuzz_target;

// Arbitrary titles, samples and template text through the message builder
// and MIME renderer: either a valid message under the cap or a clean error.
fuzz_target!(|data: &[u8]| {
    let text = String::from_utf8_lossy(data).into_owned();
    sentinel::messages::fuzz_render(&text);
});
