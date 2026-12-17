#![no_main]
use libfuzzer_sys::fuzz_target;

// JSON app lines, plain/syslog lines and the redactor that every line passes.
fuzz_target!(|data: &[u8]| {
    let s = String::from_utf8_lossy(data);
    let ts = std::time::UNIX_EPOCH;
    let _ = sentinel::event::parse_app_json(&s, "app", ts);
    let _ = sentinel::event::parse_plain(&s, "app", ts);
    let r = sentinel::redact::Redactor::new(vec![0; 32], &[]).unwrap();
    let _ = r.redact(&s);
});
