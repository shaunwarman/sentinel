//! Log template mining: an in-house Drain (He et al., ICWS 2017).
//!
//! Lines are masked (IPs, address tags, ids, long numbers), split into
//! tokens, and routed through a fixed-depth tree keyed by unit, token count
//! and the first `depth - 2` tokens. In the leaf, a line joins the most
//! similar template if at least `similarity` of its tokens agree; tokens that
//! differ become `<*>`. So
//!
//! ```text
//! connect ECONNREFUSED 10.0.0.5:27017
//! connect ECONNREFUSED 10.0.0.6:27017
//! ```
//!
//! become one template, `connect ECONNREFUSED <ip>:<num>`.
//!
//! Each template keeps per-minute counts for an hour and hourly counts for 7
//! days (about 1 KB per template). At most `max_templates` are kept; when
//! full, the least recently seen 5% are evicted in one pass.

use std::collections::HashMap;

use regex::Regex;
use serde::{Deserialize, Serialize};

use crate::event::Level;

const MINUTES: usize = 60;
const HOURS: usize = 168;
const MAX_TOKENS: usize = 96;
const MAX_TOKEN_LEN: usize = 64;
const MAX_CHILDREN: usize = 100;
/// Most templates compared per line: a leaf over this drops its least recently seen.
const MAX_LEAF: usize = 64;
const WILD: &str = "<*>";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Template {
    pub id: String,
    pub unit: String,
    pub tokens: Vec<String>,
    /// Highest level seen for this template.
    pub level: Level,
    pub first_seen: i64,
    pub last_seen: i64,
    pub total: u64,
    /// Route through the tree, fixed at creation.
    path: Vec<String>,
    minutes: Ring,
    hours: Ring,
}

/// Counts per bucket (minute or hour) for the last `slots.len()` buckets
/// ending at `head`.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Ring {
    head: i64,
    slots: Vec<u32>,
}

impl Ring {
    fn new(len: usize, head: i64) -> Self {
        Self {
            head,
            slots: vec![0; len],
        }
    }

    fn idx(&self, b: i64) -> usize {
        b.rem_euclid(self.slots.len() as i64) as usize
    }

    fn add(&mut self, b: i64, w: u32) {
        let len = self.slots.len() as i64;
        if b > self.head {
            for x in (self.head + 1).max(b - len + 1)..=b {
                let i = self.idx(x);
                self.slots[i] = 0;
            }
            self.head = b;
        }
        if b > self.head - len {
            let i = self.idx(b);
            self.slots[i] = self.slots[i].saturating_add(w);
        }
    }

    /// Sum of buckets in `from..=to` that are still held.
    fn sum(&self, from: i64, to: i64) -> u64 {
        let lo = from.max(self.head - self.slots.len() as i64 + 1);
        let hi = to.min(self.head);
        (lo..=hi).map(|b| self.slots[self.idx(b)] as u64).sum()
    }

    fn valid(&self, len: usize) -> bool {
        self.slots.len() == len
    }
}

impl Template {
    pub fn text(&self) -> String {
        self.tokens.join(" ")
    }

    fn add(&mut self, ts: i64, w: u32) {
        self.minutes.add(ts.div_euclid(60), w);
        self.hours.add(ts.div_euclid(3600), w);
        self.total += w as u64;
        self.last_seen = self.last_seen.max(ts);
    }

    /// Lines in the last `minutes` minutes, the current one included.
    pub fn count_last(&self, now: i64, minutes: i64) -> u64 {
        let cur = now.div_euclid(60);
        self.minutes.sum(cur - minutes + 1, cur)
    }

    /// Mean lines per minute over the complete hours of history (up to 7 days,
    /// excluding the current hour), and how many hours that covers.
    pub fn baseline_per_min(&self, now: i64) -> (f64, i64) {
        let cur = now.div_euclid(3600);
        let first = self.first_seen.div_euclid(3600);
        // Hours fully observed: after the creation hour, before the current one.
        let from = (first + 1).max(cur - HOURS as i64 + 1);
        let hours = (cur - from).max(0);
        if hours == 0 {
            return (0.0, 0);
        }
        let sum = self.hours.sum(from, cur - 1);
        (sum as f64 / (hours as f64 * 60.0), hours)
    }
}

#[derive(Default, Debug)]
struct Node {
    children: HashMap<String, Node>,
    templates: Vec<String>,
}

/// Masks applied before tokenizing. The line is already redacted, so these
/// mostly normalize the redactor's own tags.
struct Masker {
    rules: Vec<(Regex, &'static str)>,
}

impl Masker {
    fn new() -> Self {
        let r = |p: &str, to: &'static str| (Regex::new(p).expect("static regex"), to);
        Self {
            rules: vec![
                // Redacted IPs (203.0.113.0/24#1a2b3c4d, 2001:db8:1::/48#…) and plain ones.
                r(r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.0/24#[0-9a-f]{8}\b", "<ip>"),
                r(r"(?i)\b[0-9a-f:]+::/48#[0-9a-f]{8}\b", "<ip>"),
                r(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", "<ip>"),
                r(r"<ip>:\d+\b", "<ip>:<num>"),
                r(r"\be:[0-9a-f]{12}\b", "<email>"),
                r(
                    r"(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b",
                    "<id>",
                ),
                r(r"(?i)\b(?:0x)?[0-9a-f]{16,}\b", "<hex>"),
                r(r"\b\d{5,}\b", "<num>"),
            ],
        }
    }

    fn tokens(&self, line: &str) -> Vec<String> {
        let mut s = std::borrow::Cow::Borrowed(line);
        for (re, to) in &self.rules {
            if re.is_match(&s) {
                s = std::borrow::Cow::Owned(re.replace_all(&s, *to).into_owned());
            }
        }
        let mut toks: Vec<String> = s
            .split_whitespace()
            .take(MAX_TOKENS)
            .map(|t| {
                let mut t = t.to_string();
                if t.len() > MAX_TOKEN_LEN {
                    t = WILD.to_string();
                }
                t
            })
            .collect();
        if s.split_whitespace().count() > MAX_TOKENS {
            toks.push(WILD.into());
        }
        toks
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Matched {
    pub id: String,
    pub created: bool,
}

#[derive(Serialize, Deserialize)]
struct Saved {
    started: i64,
    templates: Vec<Template>,
}

pub struct Miner {
    depth: usize,
    similarity: f64,
    max: usize,
    /// When this miner first ran (persisted): warm-up is measured from here.
    pub started: i64,
    templates: HashMap<String, Template>,
    roots: HashMap<(String, usize), Node>,
    masker: Masker,
    pub evicted: u64,
}

fn find_leaf<'a>(
    roots: &'a HashMap<(String, usize), Node>,
    unit: &str,
    len: usize,
    path: &[String],
) -> Option<&'a Node> {
    let mut node = roots.get(&(unit.to_string(), len))?;
    for p in path {
        node = node.children.get(p)?;
    }
    Some(node)
}

fn routing_token(t: &str) -> &str {
    if t.chars().any(|c| c.is_ascii_digit()) || t.starts_with('<') {
        WILD
    } else {
        t
    }
}

/// Share of positions where template and line agree (`<*>` agrees with anything).
fn similarity(tpl: &[String], toks: &[String]) -> f64 {
    if tpl.is_empty() {
        return 1.0;
    }
    let same = tpl
        .iter()
        .zip(toks)
        .filter(|(a, b)| a.as_str() == WILD || a == b)
        .count();
    same as f64 / tpl.len() as f64
}

impl Miner {
    pub fn new(depth: usize, similarity: f64, max: usize, now: i64) -> Self {
        Self {
            depth: depth.max(3),
            similarity,
            max: max.max(1),
            started: now,
            templates: HashMap::new(),
            roots: HashMap::new(),
            masker: Masker::new(),
            evicted: 0,
        }
    }

    pub fn len(&self) -> usize {
        self.templates.len()
    }

    pub fn is_empty(&self) -> bool {
        self.templates.is_empty()
    }

    pub fn get(&self, id: &str) -> Option<&Template> {
        self.templates.get(id)
    }

    pub fn iter(&self) -> impl Iterator<Item = &Template> {
        self.templates.values()
    }

    fn leaf_mut(&mut self, unit: &str, len: usize, path: &[String]) -> &mut Node {
        let mut node = self.roots.entry((unit.to_string(), len)).or_default();
        for p in path {
            node = node.children.entry(p.clone()).or_default();
        }
        node
    }

    /// Route `toks` to a leaf path, following existing children where possible.
    fn path_for(&self, unit: &str, toks: &[String]) -> Vec<String> {
        let mut path = Vec::new();
        let mut node = self.roots.get(&(unit.to_string(), toks.len()));
        for t in toks.iter().take(self.depth - 2) {
            let mut key = routing_token(t).to_string();
            if let Some(n) = node {
                if !n.children.contains_key(&key) && n.children.len() >= MAX_CHILDREN {
                    key = WILD.to_string();
                }
                node = n.children.get(&key);
            }
            path.push(key);
        }
        path
    }

    pub fn add(&mut self, unit: &str, msg: &str, level: Level, ts: i64, weight: u32) -> Matched {
        let toks = self.masker.tokens(msg);
        let path = self.path_for(unit, &toks);
        let sim_th = self.similarity;
        let leaf = find_leaf(&self.roots, unit, toks.len(), &path);
        let best = leaf.and_then(|n| {
            n.templates
                .iter()
                .filter_map(|id| {
                    self.templates
                        .get(id)
                        .map(|t| (id, similarity(&t.tokens, &toks)))
                })
                .filter(|(_, s)| *s >= sim_th)
                .max_by(|a, b| a.1.total_cmp(&b.1))
                .map(|(id, _)| id.clone())
        });
        if let Some(id) = best {
            let t = self
                .templates
                .get_mut(&id)
                .expect("indexed template exists");
            for (a, b) in t.tokens.iter_mut().zip(&toks) {
                if a != b {
                    *a = WILD.to_string();
                }
            }
            t.level = t.level.max(level);
            t.add(ts, weight);
            return Matched { id, created: false };
        }

        let id = self.new_id(unit, &toks);
        let mut t = Template {
            id: id.clone(),
            unit: unit.to_string(),
            tokens: toks.clone(),
            level,
            first_seen: ts,
            last_seen: ts,
            total: 0,
            path: path.clone(),
            minutes: Ring::new(MINUTES, ts.div_euclid(60)),
            hours: Ring::new(HOURS, ts.div_euclid(3600)),
        };
        t.add(ts, weight);
        self.templates.insert(id.clone(), t);
        let victim = find_leaf(&self.roots, unit, toks.len(), &path)
            .filter(|n| n.templates.len() >= MAX_LEAF)
            .and_then(|n| {
                n.templates
                    .iter()
                    .filter_map(|i| self.templates.get(i).map(|t| (t.last_seen, i)))
                    .min()
                    .map(|(_, i)| i.clone())
            });
        {
            if let Some(v) = victim {
                self.templates.remove(&v);
                self.leaf_mut(unit, toks.len(), &path)
                    .templates
                    .retain(|i| *i != v);
                self.evicted += 1;
            }
        }
        self.leaf_mut(unit, toks.len(), &path)
            .templates
            .push(id.clone());
        if self.templates.len() > self.max {
            self.evict_lru(&id);
        }
        debug_assert!(self.templates.len() <= self.max);
        Matched { id, created: true }
    }

    fn new_id(&self, unit: &str, toks: &[String]) -> String {
        let mut h = blake3::Hasher::new();
        h.update(unit.as_bytes());
        h.update(&[0]);
        h.update(toks.join(" ").as_bytes());
        let base = format!("t_{}", &h.finalize().to_hex()[..8]);
        let mut id = base.clone();
        let mut n = 1;
        while self.templates.contains_key(&id) {
            n += 1;
            id = format!("{base}_{n}");
        }
        id
    }

    /// Evict the least recently seen 5% (at least one), never `keep`.
    fn evict_lru(&mut self, keep: &str) {
        let n = (self.max / 20).max(self.templates.len() - self.max).max(1);
        let mut by_age: Vec<(i64, String)> = self
            .templates
            .values()
            .filter(|t| t.id != keep)
            .map(|t| (t.last_seen, t.id.clone()))
            .collect();
        let n = n.min(by_age.len());
        if n == 0 {
            return;
        }
        by_age.select_nth_unstable(n - 1);
        for (_, victim) in by_age.into_iter().take(n) {
            if let Some(t) = self.templates.remove(&victim) {
                let (unit, len, path) = (t.unit.clone(), t.tokens.len(), t.path.clone());
                self.leaf_mut(&unit, len, &path)
                    .templates
                    .retain(|i| *i != victim);
                self.evicted += 1;
            }
        }
    }

    pub fn save(&self) -> Vec<u8> {
        let saved = Saved {
            started: self.started,
            templates: self.templates.values().cloned().collect(),
        };
        serde_json::to_vec(&saved).expect("templates serialise")
    }

    /// Restore saved templates; unreadable state starts fresh.
    pub fn load(&mut self, bytes: &[u8]) -> bool {
        let Ok(saved) = serde_json::from_slice::<Saved>(bytes) else {
            return false;
        };
        self.started = saved.started;
        self.templates.clear();
        self.roots.clear();
        for t in saved.templates.into_iter().take(self.max) {
            if !t.minutes.valid(MINUTES) || !t.hours.valid(HOURS) {
                continue;
            }
            let (unit, len, path, id) =
                (t.unit.clone(), t.tokens.len(), t.path.clone(), t.id.clone());
            self.leaf_mut(&unit, len, &path).templates.push(id.clone());
            self.templates.insert(id, t);
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn miner() -> Miner {
        Miner::new(4, 0.5, 5000, 0)
    }

    #[test]
    fn spec_example_templates() {
        let mut m = miner();
        let a = m.add(
            "mx",
            "connect ECONNREFUSED 10.0.0.5:27017",
            Level::Error,
            0,
            1,
        );
        let b = m.add(
            "mx",
            "connect ECONNREFUSED 10.0.0.0/24#1a2b3c4d:27018",
            Level::Error,
            1,
            1,
        );
        assert!(a.created && !b.created);
        assert_eq!(a.id, b.id);
        assert_eq!(
            m.get(&a.id).unwrap().text(),
            "connect ECONNREFUSED <ip>:<num>"
        );

        let x = m.add(
            "smtp",
            "451 4.7.650 e:0123456789ab temporarily rate limited due to IP reputation",
            Level::Warn,
            2,
            1,
        );
        let y = m.add(
            "smtp",
            "451 4.7.650 e:ba9876543210 temporarily rate limited due to IP reputation",
            Level::Warn,
            3,
            1,
        );
        assert_eq!(x.id, y.id);
        assert_eq!(
            m.get(&x.id).unwrap().text(),
            "451 4.7.650 <email> temporarily rate limited due to IP reputation"
        );
    }

    #[test]
    fn variable_tokens_generalize_but_different_messages_stay_apart() {
        let mut m = miner();
        let a = m.add("app", "user login ok for account 17", Level::Info, 0, 1);
        let b = m.add("app", "user login ok for account 42", Level::Info, 0, 1);
        let c = m.add(
            "app",
            "disk quota exceeded on volume data",
            Level::Warn,
            0,
            1,
        );
        assert_eq!(a.id, b.id);
        assert_ne!(a.id, c.id);
        assert_eq!(
            m.get(&a.id).unwrap().text(),
            "user login ok for account <*>"
        );
        // Same text in another unit is another template.
        let d = m.add("other", "user login ok for account 17", Level::Info, 0, 1);
        assert_ne!(a.id, d.id);
        assert_eq!(m.len(), 3);
    }

    #[test]
    fn counts_and_baseline() {
        let mut m = miner();
        let id = m.add("a", "tick", Level::Info, 0, 1).id;
        // One line a minute for 3 hours, then 30 in the current minute.
        for t in (60..3 * 3600).step_by(60) {
            m.add("a", "tick", Level::Info, t, 1);
        }
        let now = 3 * 3600 + 30;
        m.add("a", "tick", Level::Info, now, 30);
        let t = m.get(&id).unwrap();
        assert_eq!(t.count_last(now, 1), 30);
        let (base, hours) = t.baseline_per_min(now);
        assert_eq!(
            hours, 2,
            "hours 1 and 2 are complete; 0 is the creation hour"
        );
        assert!((base - 1.0).abs() < 0.01, "{base}");
    }

    #[test]
    fn lru_eviction_and_persistence() {
        let mut m = Miner::new(4, 0.5, 3, 0);
        for (i, w) in ["alpha one", "bravo two words", "charlie three words here"]
            .iter()
            .enumerate()
        {
            m.add("u", w, Level::Info, i as i64, 1);
        }
        m.add("u", "alpha one", Level::Info, 10, 1); // touch alpha
        m.add("u", "delta four words here now", Level::Info, 11, 1);
        assert_eq!(m.len(), 3);
        assert_eq!(m.evicted, 1);
        assert!(
            m.iter().all(|t| t.text() != "bravo two words"),
            "least recently seen went first"
        );

        let bytes = m.save();
        let mut r = Miner::new(4, 0.5, 3, 999);
        assert!(r.load(&bytes));
        assert_eq!(r.started, 0);
        assert_eq!(r.len(), 3);
        // The restored tree still routes to the same template.
        assert!(!r.add("u", "alpha one", Level::Info, 12, 1).created);
    }

    #[test]
    fn hostile_lines_are_bounded() {
        let mut m = miner();
        let long = "x ".repeat(10_000);
        let a = m.add("u", &long, Level::Info, 0, 1);
        assert!(m.get(&a.id).unwrap().tokens.len() <= MAX_TOKENS + 1);
        m.add("u", &"y".repeat(100_000), Level::Info, 0, 1);
        m.add("u", "", Level::Info, 0, 1);
    }
}
