//! Resource budget checks for CI. Run with optimizations:
//!
//!     cargo test --release --test budget -- --nocapture
//!
//! Budgets (spec): < 10% of one core during a 5 000 lines/s storm, so the
//! pipeline must handle at least 50 000 lines/s; learned state must stay
//! within the 64 MB resident target. Debug builds only report, never fail.

use std::time::{Duration, Instant, UNIX_EPOCH};

use sentinel::config::Config;
use sentinel::event::{Event, Level};
use sentinel::incident::Book;
use sentinel::pipeline::Pipeline;

const CONFIG: &str =
    "host = \"budget\"\n[transport.maildir]\npath = \"/x\"\nfrom = \"a@b.c\"\nto = \"d@e.f\"\n";

fn line(i: u64) -> (Level, String) {
    // A realistic mix: a few hundred templates with variable fields.
    match i % 10 {
        0..=5 => (
            Level::Info,
            format!(
                "message {:016x} accepted from <ip> size={}",
                i * 7919,
                i % 5000
            ),
        ),
        6 => (
            Level::Info,
            format!("connection closed after {} commands", i % 40),
        ),
        7 => (
            Level::Warn,
            format!(
                "slow query took {}ms on collection {}",
                i % 900,
                ["emails", "aliases", "domains"][(i % 3) as usize]
            ),
        ),
        8 => (
            Level::Warn,
            format!(
                "handler {} rejected request kind {} code {}",
                i % 211,
                i % 13,
                400 + i % 30
            ),
        ),
        _ => (
            Level::Error,
            format!(
                "send failed: connect ECONNREFUSED 10.0.{}.{}:27017",
                i % 4,
                i % 200
            ),
        ),
    }
}

#[test]
fn pipeline_throughput_and_state_size() {
    let cfg = Config::parse(CONFIG).unwrap();
    let t0 = 1_764_547_200i64;
    let mut p = Pipeline::new(&cfg, Book::default(), t0 - 8 * 86400).unwrap();
    let n = 300_000u64;
    let per_tick = 50_000; // 5 000 lines/s × 10 s
    let start = Instant::now();
    let mut now = t0;
    for i in 0..n {
        let (level, msg) = line(i);
        let ev = Event {
            ts: UNIX_EPOCH + Duration::from_secs(now as u64),
            unit: format!("app{}", i % 3),
            level,
            msg,
            fields: Default::default(),
            weight: 1,
        };
        p.on_event(&ev, now);
        if i % per_tick == per_tick - 1 {
            now += 10;
            p.record_rates(now);
            p.detect(now);
        }
    }
    let elapsed = start.elapsed();
    let rate = n as f64 / elapsed.as_secs_f64();
    let state = p.templates.miner.save().len();
    eprintln!(
        "{n} lines in {elapsed:?}: {rate:.0} lines/s; {} templates, {} KB template state",
        p.templates.miner.len(),
        state / 1024
    );
    assert!(
        p.templates.miner.len() < 5000,
        "template explosion on a realistic mix"
    );
    if cfg!(debug_assertions) {
        eprintln!("debug build: budgets reported, not enforced");
        return;
    }
    assert!(
        rate > 50_000.0,
        "pipeline too slow for the storm budget: {rate:.0} lines/s"
    );
    assert!(
        state < 16 * 1024 * 1024,
        "template state too large: {state} bytes"
    );
}

#[test]
fn template_cap_bounds_memory_and_time() {
    // Worst case: every line is a new template, spread over many leaves and
    // piling into one. The caps hold, work per line stays bounded, and the
    // saved state of 5 000 templates stays small.
    let mut m = sentinel::templates::Miner::new(4, 0.5, 5000, 0);
    let start = Instant::now();
    for i in 0..30_000u64 {
        let words: Vec<String> = (0..12)
            .map(|k| format!("w{}x{}", (i * 31 + k) % 9973, k))
            .collect();
        let lead = ["alpha", "bravo", "charlie", "delta", "echo", "foxtrot"][(i % 6) as usize];
        let line = if i % 2 == 0 {
            format!(
                "{lead} {} {}",
                ["one", "two", "three", "four"][(i / 6 % 4) as usize],
                words.join(" ")
            )
        } else {
            format!("unique{i} {}", words.join(" "))
        };
        m.add("u", &line, Level::Warn, i as i64, 1);
    }
    let elapsed = start.elapsed();
    let state = m.save().len();
    eprintln!(
        "30 000 novel lines in {elapsed:?}: {} templates kept, {} KB saved",
        m.len(),
        state / 1024
    );
    assert!(m.len() <= 5000);
    assert!(state < 8 * 1024 * 1024);
    if !cfg!(debug_assertions) {
        assert!(
            elapsed < Duration::from_secs(3),
            "novel-line storm too slow: {elapsed:?}"
        );
    }
}
