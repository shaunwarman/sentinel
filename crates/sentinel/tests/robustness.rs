//! Stable-toolchain stand-in for the cargo-fuzz targets in `fuzz/`: the same
//! entry points on a few thousand pseudo-random and adversarial inputs.

use sentinel::event::{parse_app_json, parse_journal_record, parse_plain, Level};
use sentinel::redact::Redactor;
use sentinel::templates::Miner;

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn text(&mut self, max: usize) -> String {
        const PIECES: &[&str] = &[
            "{",
            "}",
            "[",
            "]",
            "\"",
            ":",
            ",",
            "\\",
            "\\u0000",
            "\\ud800",
            "MESSAGE",
            "level",
            "msg",
            "err",
            "code",
            "50",
            "1e999",
            "-1",
            "null",
            "true",
            "10.0.0.1",
            "::1",
            "a@b.co",
            "josé@exämple.com",
            "password=",
            "Bearer ",
            "é",
            "日本",
            "\u{202e}",
            "\n",
            " ",
            "<*>",
            "<ip>",
            "0x",
            "ffffffffffffffffffff",
            "999999999999",
            "__REALTIME_TIMESTAMP",
            "PRIORITY",
            "_SYSTEMD_UNIT",
        ];
        let n = (self.next() % max as u64) as usize;
        (0..n)
            .map(|_| PIECES[(self.next() % PIECES.len() as u64) as usize])
            .collect()
    }
}

#[test]
fn parsers_and_redactor_never_panic() {
    let mut rng = Rng(0x9e3779b97f4a7c15);
    let red = Redactor::new(vec![1; 32], &["10.0.0.1".into()]).unwrap();
    let ts = std::time::UNIX_EPOCH;
    for _ in 0..5000 {
        let s = rng.text(64);
        let _ = parse_journal_record(&s);
        let _ = parse_journal_record(&format!("{{\"MESSAGE\":{}}}", serde_json::json!(s)));
        let _ = parse_app_json(&s, "u", ts);
        let _ = parse_plain(&s, "u", ts);
        let r = red.redact(&s);
        // Adjacent pieces can glue addresses together; what must never survive
        // is a real local part still attached to its domain.
        assert!(!r.contains("josé@"), "email survived redaction: {r}");
    }
}

#[test]
fn miner_stays_bounded_on_noise() {
    let mut rng = Rng(42);
    let mut m = Miner::new(4, 0.5, 200, 0);
    for i in 0..20_000 {
        let line = rng.text(40);
        m.add("u", &line, Level::Warn, i, 1);
        assert!(m.len() <= 200);
    }
    let mut r = Miner::new(4, 0.5, 200, 0);
    assert!(r.load(&m.save()));
    assert_eq!(r.len(), m.len());
}

#[test]
fn mime_builder_handles_hostile_text() {
    let mut rng = Rng(7);
    for _ in 0..200 {
        sentinel::messages::fuzz_render(&rng.text(400));
    }
    sentinel::messages::fuzz_render(&"x".repeat(200_000));
    sentinel::messages::fuzz_render("\r\nBcc: victim@example.com\r\n");
}
