//! Host metrics from /proc and statvfs. Each reader is a small pure parser so
//! it can be tested on any OS; on hosts without /proc the series are absent.

use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;

use crate::metrics::{key, MetricStore};

const LOCAL_FS: &[&str] = &[
    "ext2", "ext3", "ext4", "xfs", "btrfs", "zfs", "f2fs", "vfat", "apfs",
];

pub struct ProcCollector {
    proc_root: PathBuf,
    mounts: Vec<PathBuf>,
    prev_cpu: Option<(u64, u64)>,
    prev_net: HashMap<String, (i64, u64, u64)>,
}

impl ProcCollector {
    pub fn new(mounts: Vec<PathBuf>) -> Self {
        Self {
            proc_root: PathBuf::from("/proc"),
            mounts,
            prev_cpu: None,
            prev_net: HashMap::new(),
        }
    }

    pub fn set_mounts(&mut self, mounts: Vec<PathBuf>) {
        self.mounts = mounts;
    }

    fn read(&self, rel: &str) -> Option<String> {
        fs::read_to_string(self.proc_root.join(rel)).ok()
    }

    pub fn collect(&mut self, store: &mut MetricStore, now: i64) {
        if let Some((busy, total)) = self.read("stat").as_deref().and_then(parse_cpu) {
            if let Some((pb, pt)) = self.prev_cpu {
                if total > pt {
                    store.record(
                        "cpu.used_ratio",
                        now,
                        (busy - pb.min(busy)) as f64 / (total - pt) as f64,
                    );
                }
            }
            self.prev_cpu = Some((busy, total));
        }
        if let Some(m) = self.read("meminfo").as_deref().map(parse_meminfo) {
            if let (Some(total), Some(avail)) = (m.get("MemTotal"), m.get("MemAvailable")) {
                if *total > 0 {
                    store.record("mem.used_ratio", now, 1.0 - *avail as f64 / *total as f64);
                }
            }
            if let (Some(total), Some(free)) = (m.get("SwapTotal"), m.get("SwapFree")) {
                if *total > 0 {
                    store.record("swap.used_ratio", now, 1.0 - *free as f64 / *total as f64);
                }
            }
        }
        for res in ["cpu", "memory", "io"] {
            if let Some(p) = self.read(&format!("pressure/{res}")) {
                for (kind, avg60) in parse_psi(&p) {
                    store.record(&format!("psi.{res}.{kind}_avg60"), now, avg60);
                }
            }
        }
        if let Some(l) = self.read("loadavg").as_deref().and_then(parse_loadavg) {
            store.record("load.1", now, l[0]);
            store.record("load.5", now, l[1]);
            store.record("load.15", now, l[2]);
        }
        if let Some(u) = self
            .read("uptime")
            .and_then(|s| s.split_whitespace().next()?.parse::<f64>().ok())
        {
            store.record("host.uptime_s", now, u.floor());
        }
        if let Some((alloc, max)) = self
            .read("sys/fs/file-nr")
            .as_deref()
            .and_then(parse_file_nr)
        {
            if max > 0 {
                store.record("fd.used_ratio", now, alloc as f64 / max as f64);
            }
        }
        if let Some(net) = self.read("net/dev").as_deref().map(parse_net_dev) {
            for (iface, errs, drops) in net {
                if let Some((pt, pe, pd)) = self.prev_net.get(&iface) {
                    let dt = (now - pt) as f64;
                    if dt > 0.0 && errs >= *pe && drops >= *pd {
                        store.record(
                            &key("net.errors_per_s", &[("iface", &iface)]),
                            now,
                            (errs - pe) as f64 / dt,
                        );
                        store.record(
                            &key("net.drops_per_s", &[("iface", &iface)]),
                            now,
                            (drops - pd) as f64 / dt,
                        );
                    }
                }
                self.prev_net.insert(iface, (now, errs, drops));
            }
        }
        if let Some(rss) = self.read("self/status").as_deref().and_then(parse_rss) {
            store.record("sentinel.rss_bytes", now, rss as f64);
        }
        for m in self.mount_points() {
            if let Ok(s) = rustix::fs::statvfs(&m) {
                let label = m.to_string_lossy();
                let used = s.f_blocks.saturating_sub(s.f_bfree);
                let denom = used + s.f_bavail;
                if denom > 0 {
                    store.record(
                        &key("disk.used_ratio", &[("mount", &label)]),
                        now,
                        used as f64 / denom as f64,
                    );
                }
                if s.f_files > 0 {
                    let iused = s.f_files.saturating_sub(s.f_ffree);
                    store.record(
                        &key("disk.inode_used_ratio", &[("mount", &label)]),
                        now,
                        iused as f64 / s.f_files as f64,
                    );
                }
            }
        }
    }

    fn mount_points(&self) -> Vec<PathBuf> {
        if !self.mounts.is_empty() {
            return self.mounts.clone();
        }
        match self.read("self/mounts") {
            Some(m) => parse_mounts(&m),
            None => vec![PathBuf::from("/")],
        }
    }
}

/// Current RSS of this process, for the heartbeat.
pub fn self_rss() -> Option<u64> {
    fs::read_to_string("/proc/self/status")
        .ok()
        .as_deref()
        .and_then(parse_rss)
}

fn parse_cpu(stat: &str) -> Option<(u64, u64)> {
    let line = stat.lines().find(|l| l.starts_with("cpu "))?;
    let v: Vec<u64> = line
        .split_whitespace()
        .skip(1)
        .filter_map(|x| x.parse().ok())
        .collect();
    if v.len() < 4 {
        return None;
    }
    // user nice system idle iowait irq softirq steal (guest is inside user)
    let total: u64 = v.iter().take(8).sum();
    let idle = v[3] + v.get(4).copied().unwrap_or(0);
    Some((total - idle, total))
}

fn parse_meminfo(s: &str) -> HashMap<String, u64> {
    s.lines()
        .filter_map(|l| {
            let (k, rest) = l.split_once(':')?;
            Some((
                k.to_string(),
                rest.split_whitespace().next()?.parse::<u64>().ok()? * 1024,
            ))
        })
        .collect()
}

fn parse_psi(s: &str) -> Vec<(&'static str, f64)> {
    s.lines()
        .filter_map(|l| {
            let kind = if l.starts_with("some ") {
                "some"
            } else if l.starts_with("full ") {
                "full"
            } else {
                return None;
            };
            let v = l
                .split_whitespace()
                .find_map(|f| f.strip_prefix("avg60="))?
                .parse()
                .ok()?;
            Some((kind, v))
        })
        .collect()
}

fn parse_loadavg(s: &str) -> Option<[f64; 3]> {
    let mut it = s.split_whitespace().map(|x| x.parse::<f64>().ok());
    Some([it.next()??, it.next()??, it.next()??])
}

fn parse_file_nr(s: &str) -> Option<(u64, u64)> {
    let v: Vec<u64> = s
        .split_whitespace()
        .filter_map(|x| x.parse().ok())
        .collect();
    Some((v.first()?.saturating_sub(*v.get(1)?), *v.get(2)?))
}

fn parse_net_dev(s: &str) -> Vec<(String, u64, u64)> {
    s.lines()
        .skip(2)
        .filter_map(|l| {
            let (iface, rest) = l.split_once(':')?;
            let iface = iface.trim();
            if iface == "lo" {
                return None;
            }
            let v: Vec<u64> = rest
                .split_whitespace()
                .filter_map(|x| x.parse().ok())
                .collect();
            if v.len() < 12 {
                return None;
            }
            // rx: bytes packets errs drop ... (8 fields); tx: bytes packets errs drop ...
            Some((iface.to_string(), v[2] + v[10], v[3] + v[11]))
        })
        .collect()
}

fn parse_rss(s: &str) -> Option<u64> {
    let l = s.lines().find(|l| l.starts_with("VmRSS:"))?;
    Some(l.split_whitespace().nth(1)?.parse::<u64>().ok()? * 1024)
}

fn parse_mounts(s: &str) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = s
        .lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            let (dev, mnt, fstype) = (f.first()?, f.get(1)?, f.get(2)?);
            (LOCAL_FS.contains(fstype) && dev.starts_with('/'))
                .then(|| PathBuf::from(unescape_mount(mnt)))
        })
        .collect();
    out.sort();
    out.dedup();
    if out.is_empty() {
        out.push(PathBuf::from("/"));
    }
    out
}

/// /proc/self/mounts escapes space, tab, newline and backslash as octal.
fn unescape_mount(s: &str) -> String {
    s.replace("\\040", " ")
        .replace("\\011", "\t")
        .replace("\\012", "\n")
        .replace("\\134", "\\")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parsers() {
        assert_eq!(
            parse_cpu("cpu  10 0 10 70 10 0 0 0 0 0\ncpu0 1 2 3 4\n"),
            Some((20, 100))
        );
        let m = parse_meminfo("MemTotal:       1000 kB\nMemAvailable:    250 kB\n");
        assert_eq!(m["MemAvailable"], 250 * 1024);
        assert_eq!(
            parse_psi("some avg10=1.00 avg60=2.50 avg300=0 total=1\nfull avg10=0 avg60=0.10 avg300=0 total=1\n"),
            vec![("some", 2.5), ("full", 0.1)]
        );
        assert_eq!(
            parse_loadavg("3.20 1.5 0.9 1/200 999\n"),
            Some([3.2, 1.5, 0.9])
        );
        assert_eq!(parse_file_nr("2000\t0\t100000\n"), Some((2000, 100000)));
        let dev = "Inter-|   Receive\n face |bytes packets errs drop fifo frame compressed multicast|bytes\n    lo: 1 2 0 0 0 0 0 0 1 2 0 0 0 0 0 0\n  eth0: 100 10 3 4 0 0 0 0 200 20 5 6 0 0 0 0\n";
        assert_eq!(parse_net_dev(dev), vec![("eth0".to_string(), 8, 10)]);
        assert_eq!(parse_rss("Name: x\nVmRSS:\t  2048 kB\n"), Some(2048 * 1024));
        let mounts = "/dev/sda1 / ext4 rw 0 0\nproc /proc proc rw 0 0\n/dev/sdb1 /var/my\\040data xfs rw 0 0\ntmpfs /run tmpfs rw 0 0\n";
        assert_eq!(
            parse_mounts(mounts),
            vec![PathBuf::from("/"), PathBuf::from("/var/my data")]
        );
    }

    #[test]
    fn collects_disk_anywhere() {
        let mut c = ProcCollector::new(vec![PathBuf::from("/")]);
        let mut m = MetricStore::default();
        c.collect(&mut m, 100);
        assert!(m.latest("disk.used_ratio{mount=/}").is_some());
    }
}
