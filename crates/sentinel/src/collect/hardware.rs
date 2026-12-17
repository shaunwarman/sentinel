//! Hardware health from files the sentinel user can read:
//!
//! * `/proc/mdstat`: RAID arrays degraded or rebuilding.
//! * EDAC: corrected and uncorrected memory error counters.
//! * hwmon: temperatures and the sensor's own high mark.
//! * Network links that are administratively up but have no carrier.
//! * SMART/NVMe: JSON that a separate root oneshot timer writes with
//!   `smartctl --json` (the agent itself never runs as root).

use std::fs;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use serde_json::Value;

use crate::metrics::{key, MetricStore};

pub struct HardwareCollector {
    pub proc_root: PathBuf,
    pub sysfs: PathBuf,
    pub root_facts: PathBuf,
}

fn read(p: &Path) -> Option<String> {
    fs::read_to_string(p).ok().map(|s| s.trim().to_string())
}

fn num(p: &Path) -> Option<f64> {
    read(p)?.parse().ok()
}

fn dirs(p: &Path, prefix: &str) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = fs::read_dir(p)
        .into_iter()
        .flatten()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().starts_with(prefix))
        .map(|e| e.path())
        .collect();
    v.sort();
    v
}

fn name_of(p: &Path) -> String {
    p.file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default()
}

impl HardwareCollector {
    pub fn collect(&self, store: &mut MetricStore, now: i64) {
        if let Some(md) = read(&self.proc_root.join("mdstat")) {
            for a in parse_mdstat(&md) {
                store.record(
                    &key("raid.degraded", &[("md", &a.name)]),
                    now,
                    a.degraded as u8 as f64,
                );
                store.record(
                    &key("raid.recovering", &[("md", &a.name)]),
                    now,
                    a.recovering as u8 as f64,
                );
            }
        }
        for mc in dirs(&self.sysfs.join("devices/system/edac/mc"), "mc") {
            let label = name_of(&mc);
            if let Some(v) = num(&mc.join("ce_count")) {
                store.record(&key("edac.ce_count", &[("mc", &label)]), now, v);
            }
            if let Some(v) = num(&mc.join("ue_count")) {
                store.record(&key("edac.ue_count", &[("mc", &label)]), now, v);
            }
        }
        for (sensor, temp, high) in read_hwmon(&self.sysfs.join("class/hwmon")) {
            store.record(&key("hwmon.temp_c", &[("sensor", &sensor)]), now, temp);
            if let Some(h) = high {
                store.record(
                    &key("hwmon.temp_over_high", &[("sensor", &sensor)]),
                    now,
                    temp - h,
                );
            }
        }
        for iface in dirs(&self.sysfs.join("class/net"), "") {
            // Virtual interfaces have no `device`; links an admin set down are intended.
            if !iface.join("device").exists() {
                continue;
            }
            let admin_up = read(&iface.join("flags"))
                .and_then(|f| u32::from_str_radix(f.trim_start_matches("0x"), 16).ok())
                .is_some_and(|f| f & 0x1 != 0);
            if !admin_up {
                continue;
            }
            let up = read(&iface.join("operstate")).is_some_and(|s| s == "up");
            store.record(
                &key("net.link_down", &[("iface", &name_of(&iface))]),
                now,
                (!up) as u8 as f64,
            );
        }
        self.collect_root_facts(store, now);
    }

    fn collect_root_facts(&self, store: &mut MetricStore, now: i64) {
        let Ok(rd) = fs::read_dir(&self.root_facts) else {
            return;
        };
        let mut newest: Option<SystemTime> = None;
        for e in rd.filter_map(|e| e.ok()) {
            let p = e.path();
            if p.extension().and_then(|x| x.to_str()) != Some("json") {
                continue;
            }
            if let Ok(m) = e.metadata().and_then(|m| m.modified()) {
                newest = Some(newest.map_or(m, |n| n.max(m)));
            }
            // Bounded read: smartctl output is a few tens of KB.
            let Ok(text) = fs::read(&p) else { continue };
            if text.len() > 1 << 20 {
                continue;
            }
            let Ok(v) = serde_json::from_slice::<Value>(&text) else {
                continue;
            };
            for (series, dev, val) in parse_smart(&v) {
                store.record(&key(series, &[("dev", &dev)]), now, val);
            }
        }
        if let Some(t) = newest {
            let age = SystemTime::now()
                .duration_since(t)
                .map_or(0, |d| d.as_secs());
            store.record("root_facts.age_s", now, age as f64);
        }
    }
}

#[derive(Debug, PartialEq)]
pub struct MdArray {
    pub name: String,
    pub degraded: bool,
    pub recovering: bool,
}

pub fn parse_mdstat(s: &str) -> Vec<MdArray> {
    let mut out: Vec<MdArray> = Vec::new();
    for line in s.lines() {
        if let Some((name, rest)) = line.split_once(" : ") {
            let name = name.trim();
            if name.starts_with("md") {
                out.push(MdArray {
                    name: name.to_string(),
                    // "inactive" arrays and arrays with a failed member (F) count as degraded.
                    degraded: rest.contains("inactive") || rest.contains("(F)"),
                    recovering: false,
                });
            }
            continue;
        }
        let Some(cur) = out.last_mut() else { continue };
        // "... [2/1] [U_]": an underscore is a missing member.
        if let Some(status) = line
            .split_whitespace()
            .rev()
            .find(|w| w.starts_with('[') && w.ends_with(']'))
        {
            if status.chars().all(|c| matches!(c, '[' | ']' | 'U' | '_')) && status.contains('_') {
                cur.degraded = true;
            }
        }
        if line.contains("recovery") || line.contains("resync") || line.contains("reshape") {
            cur.recovering = true;
        }
    }
    out
}

/// (sensor label, temperature °C, high mark °C)
fn read_hwmon(dir: &Path) -> Vec<(String, f64, Option<f64>)> {
    let mut out = Vec::new();
    for hw in dirs(dir, "hwmon") {
        let chip = read(&hw.join("name")).unwrap_or_else(|| name_of(&hw));
        let Ok(rd) = fs::read_dir(&hw) else { continue };
        let mut inputs: Vec<String> = rd
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n.starts_with("temp") && n.ends_with("_input"))
            .collect();
        inputs.sort();
        for input in inputs {
            let base = input.trim_end_matches("_input");
            let Some(milli) = num(&hw.join(&input)) else {
                continue;
            };
            let label = read(&hw.join(format!("{base}_label"))).unwrap_or_else(|| base.to_string());
            let high = num(&hw.join(format!("{base}_max")))
                .or_else(|| num(&hw.join(format!("{base}_crit"))))
                .filter(|h| *h > 0.0)
                .map(|h| h / 1000.0);
            out.push((format!("{chip}/{label}"), milli / 1000.0, high));
        }
    }
    out
}

/// Series from one `smartctl --json -a` document.
pub fn parse_smart(v: &Value) -> Vec<(&'static str, String, f64)> {
    let dev = v
        .pointer("/device/name")
        .and_then(Value::as_str)
        .unwrap_or("unknown")
        .trim_start_matches("/dev/")
        .to_string();
    let mut out = Vec::new();
    if let Some(passed) = v.pointer("/smart_status/passed").and_then(Value::as_bool) {
        out.push(("smart.health_failed", dev.clone(), (!passed) as u8 as f64));
    }
    if let Some(table) = v
        .pointer("/ata_smart_attributes/table")
        .and_then(Value::as_array)
    {
        for attr in table {
            let id = attr.get("id").and_then(Value::as_u64);
            let raw = attr.pointer("/raw/value").and_then(Value::as_f64);
            match (id, raw) {
                (Some(5), Some(r)) => out.push(("smart.reallocated", dev.clone(), r)),
                (Some(197), Some(r)) => out.push(("smart.pending", dev.clone(), r)),
                _ => {}
            }
        }
    }
    if let Some(log) = v.get("nvme_smart_health_information_log") {
        if let Some(m) = log.get("media_errors").and_then(Value::as_f64) {
            out.push(("smart.media_errors", dev.clone(), m));
        }
        if let Some(w) = log.get("percentage_used").and_then(Value::as_f64) {
            out.push(("smart.wear_pct", dev.clone(), w));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mdstat() {
        let s = "Personalities : [raid1]\nmd0 : active raid1 sdb1[1] sda1[0]\n      976630464 blocks super 1.2 [2/2] [UU]\n      bitmap: 1/8 pages\n\nmd1 : active raid1 sdc1[1](F) sdd1[0]\n      100 blocks [2/1] [_U]\n      [==>..........]  recovery = 12.6% (1/2) finish=1min\n\nunused devices: <none>\n";
        assert_eq!(
            parse_mdstat(s),
            vec![
                MdArray {
                    name: "md0".into(),
                    degraded: false,
                    recovering: false
                },
                MdArray {
                    name: "md1".into(),
                    degraded: true,
                    recovering: true
                },
            ]
        );
    }

    #[test]
    fn smart_ata_and_nvme() {
        let ata: Value = serde_json::json!({
            "device": {"name": "/dev/sda"},
            "smart_status": {"passed": true},
            "ata_smart_attributes": {"table": [
                {"id": 5, "raw": {"value": 8}}, {"id": 9, "raw": {"value": 4000}}, {"id": 197, "raw": {"value": 1}}
            ]}
        });
        assert_eq!(
            parse_smart(&ata),
            vec![
                ("smart.health_failed", "sda".into(), 0.0),
                ("smart.reallocated", "sda".into(), 8.0),
                ("smart.pending", "sda".into(), 1.0),
            ]
        );
        let nvme: Value = serde_json::json!({
            "device": {"name": "/dev/nvme0"},
            "smart_status": {"passed": false},
            "nvme_smart_health_information_log": {"media_errors": 2, "percentage_used": 93}
        });
        assert_eq!(
            parse_smart(&nvme),
            vec![
                ("smart.health_failed", "nvme0".into(), 1.0),
                ("smart.media_errors", "nvme0".into(), 2.0),
                ("smart.wear_pct", "nvme0".into(), 93.0),
            ]
        );
    }

    #[test]
    fn sysfs_tree() {
        let d = tempfile::tempdir().unwrap();
        let sys = d.path().join("sys");
        let w = |p: &str, s: &str| {
            let p = sys.join(p);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(p, s).unwrap();
        };
        w("devices/system/edac/mc/mc0/ce_count", "3\n");
        w("devices/system/edac/mc/mc0/ue_count", "0\n");
        w("class/hwmon/hwmon0/name", "coretemp\n");
        w("class/hwmon/hwmon0/temp1_input", "91000\n");
        w("class/hwmon/hwmon0/temp1_max", "85000\n");
        w("class/hwmon/hwmon0/temp1_label", "Package id 0\n");
        w("class/net/eth0/device/vendor", "x");
        w("class/net/eth0/flags", "0x1003\n");
        w("class/net/eth0/operstate", "down\n");
        w("class/net/eth1/device/vendor", "x");
        w("class/net/eth1/flags", "0x1002\n"); // admin down: ignored
        w("class/net/eth1/operstate", "down\n");
        w("class/net/lo/flags", "0x9\n"); // virtual: ignored
        let facts = d.path().join("facts");
        fs::create_dir_all(&facts).unwrap();
        fs::write(
            facts.join("sda.json"),
            r#"{"device":{"name":"/dev/sda"},"smart_status":{"passed":true}}"#,
        )
        .unwrap();

        let c = HardwareCollector {
            proc_root: d.path().join("proc"),
            sysfs: sys,
            root_facts: facts,
        };
        let mut m = MetricStore::default();
        c.collect(&mut m, 100);
        assert_eq!(m.latest("edac.ce_count{mc=mc0}"), Some((100, 3.0)));
        assert_eq!(
            m.latest("hwmon.temp_c{sensor=coretemp/Package id 0}"),
            Some((100, 91.0))
        );
        assert_eq!(
            m.latest("hwmon.temp_over_high{sensor=coretemp/Package id 0}"),
            Some((100, 6.0))
        );
        assert_eq!(m.latest("net.link_down{iface=eth0}"), Some((100, 1.0)));
        assert!(m.latest("net.link_down{iface=eth1}").is_none());
        assert!(m.latest("net.link_down{iface=lo}").is_none());
        assert_eq!(m.latest("smart.health_failed{dev=sda}"), Some((100, 0.0)));
        assert!(m.latest("root_facts.age_s").unwrap().1 < 60.0);
    }
}
