#![no_main]
use libfuzzer_sys::fuzz_target;
use sentinel::event::Level;
use sentinel::templates::Miner;

// Many lines into a small miner: no panics, bounded size, state round-trips.
fuzz_target!(|data: &[u8]| {
    let mut m = Miner::new(4, 0.5, 64, 0);
    for (i, line) in String::from_utf8_lossy(data).lines().enumerate() {
        m.add("u", line, Level::Warn, i as i64, 1);
    }
    assert!(m.len() <= 64);
    let mut r = Miner::new(4, 0.5, 64, 0);
    assert!(r.load(&m.save()));
});
