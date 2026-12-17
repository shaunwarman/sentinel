//! Remove personal data before anything is stored, even locally.
//!
//! * Email addresses become `e:` + 12 hex chars of HMAC-SHA256 under the fleet
//!   key, so the brain can match one address across hosts without seeing it.
//! * Client IPs are masked to /24 (v4) or /48 (v6) plus an 8-hex HMAC tag. The
//!   fleet's own IPs and loopback are kept.
//! * Bearer tokens, API keys, passwords (also in URLs) and Authorization
//!   values are removed by pattern.
//!
//! Only the `regex` crate is used, which runs in linear time.

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use hmac::{Hmac, Mac};
use regex::{Captures, Regex};
use sha2::Sha256;

pub struct Redactor {
    key: Vec<u8>,
    keep: HashSet<IpAddr>,
    secrets: Vec<(Regex, &'static str)>,
    email: Regex,
    ipv6: Regex,
    ipv4: Regex,
}

impl Redactor {
    pub fn new(key: Vec<u8>, keep_ips: &[String]) -> anyhow::Result<Self> {
        anyhow::ensure!(key.len() >= 16, "redaction key must be at least 16 bytes");
        let keep = keep_ips
            .iter()
            .map(|s| {
                s.parse::<IpAddr>()
                    .map_err(|e| anyhow::anyhow!("redact.keep_ips {s:?}: {e}"))
            })
            .collect::<anyhow::Result<_>>()?;
        let secrets = vec![
            (
                Regex::new(
                    r#"(?i)\b((?:proxy-)?authorization)(\s*[:=]\s*)(?:(?:bearer|basic|token|digest)\s+)?[^\s,;"']+"#,
                )?,
                "${1}${2}[redacted]",
            ),
            (
                Regex::new(r"(?i)\b(bearer)\s+[A-Za-z0-9\-._~+/]+=*")?,
                "${1} [redacted]",
            ),
            (
                Regex::new(
                    r#"(?i)\b(api[_-]?key|access[_-]?token|refresh[_-]?token|id[_-]?token|token|secret|client[_-]?secret|password|passwd|pwd|pass)("?\s*[:=]\s*"?)[^\s"'&,;]+"#,
                )?,
                "${1}${2}[redacted]",
            ),
            (
                Regex::new(r"(?i)\b([a-z][a-z0-9+.\-]*://)[^/\s@:]+:[^/\s@]+@")?,
                "${1}[redacted]@",
            ),
        ];
        Ok(Self {
            key,
            keep,
            secrets,
            email: Regex::new(
                // Unicode letters and digits too: internationalized addresses
                // (RFC 6531) such as josé@bücher.de must not slip through.
                // Unbounded repeats keep the compiled Unicode classes small.
                r"[\p{L}\p{N}.!#$%&'*+/=?^_`{|}~\-]+@[\p{L}\p{N}][\p{L}\p{N}\-]*(?:\.[\p{L}\p{N}][\p{L}\p{N}\-]*)*\.\p{L}{2,}",
            )?,
            ipv6: Regex::new(r"(?i)(?:[0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4}")?,
            ipv4: Regex::new(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")?,
        })
    }

    fn tag(&self, domain: &str, input: &[u8], hex_len: usize) -> String {
        let mut mac =
            Hmac::<Sha256>::new_from_slice(&self.key).expect("hmac accepts any key length");
        mac.update(domain.as_bytes());
        mac.update(b"\0");
        mac.update(input);
        let out = hex::encode(mac.finalize().into_bytes());
        out[..hex_len].to_string()
    }

    fn keep_ip(&self, ip: IpAddr) -> bool {
        ip.is_loopback() || ip.is_unspecified() || self.keep.contains(&ip)
    }

    pub fn redact(&self, input: &str) -> String {
        let mut s = input.to_string();
        // Secrets first: URL credentials contain '@' and would look like addresses.
        for (re, rep) in &self.secrets {
            if re.is_match(&s) {
                s = re.replace_all(&s, *rep).into_owned();
            }
        }
        if s.contains('@') {
            s = self
                .email
                .replace_all(&s, |c: &Captures| {
                    format!(
                        "e:{}",
                        self.tag("email", c[0].to_ascii_lowercase().as_bytes(), 12)
                    )
                })
                .into_owned();
        }
        if s.contains(':') {
            s = self
                .ipv6
                .replace_all(&s, |c: &Captures| {
                    let m = &c[0];
                    match m.parse::<Ipv6Addr>() {
                        Ok(ip) if !self.keep_ip(IpAddr::V6(ip)) => self.mask_v6(ip),
                        _ => m.to_string(),
                    }
                })
                .into_owned();
        }
        if s.contains('.') {
            s = self
                .ipv4
                .replace_all(&s, |c: &Captures| {
                    let m = &c[0];
                    match m.parse::<Ipv4Addr>() {
                        Ok(ip) if !self.keep_ip(IpAddr::V4(ip)) => self.mask_v4(ip),
                        _ => m.to_string(),
                    }
                })
                .into_owned();
        }
        s
    }

    fn mask_v4(&self, ip: Ipv4Addr) -> String {
        let o = ip.octets();
        format!("{}.{}.{}.0/24#{}", o[0], o[1], o[2], self.tag("ip", &o, 8))
    }

    fn mask_v6(&self, ip: Ipv6Addr) -> String {
        let s = ip.segments();
        let net = Ipv6Addr::new(s[0], s[1], s[2], 0, 0, 0, 0, 0);
        format!("{net}/48#{}", self.tag("ip", &ip.octets(), 8))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn r() -> Redactor {
        Redactor::new(
            b"0123456789abcdef0123456789abcdef".to_vec(),
            &["203.0.113.10".into()],
        )
        .unwrap()
    }

    #[test]
    fn emails_are_hashed_consistently() {
        let r = r();
        let a = r.redact("from Alice.Smith@Example.com to bob@example.org");
        assert!(!a.contains("example"), "{a}");
        let b = r.redact("alice.smith@example.com");
        let tag = b.clone();
        assert!(a.contains(&tag), "{a} / {b}");
        assert_eq!(tag.len(), 2 + 12);
    }

    #[test]
    fn ips_masked_fleet_kept() {
        let r = r();
        let s = r.redact("conn from 198.51.100.77 via 203.0.113.10 and 127.0.0.1 at 21:04:11");
        assert!(s.contains("198.51.100.0/24#"), "{s}");
        assert!(!s.contains("198.51.100.77"));
        assert!(s.contains("203.0.113.10 "));
        assert!(s.contains("127.0.0.1"));
        assert!(s.contains("21:04:11"));
        let v6 = r.redact("client 2001:db8:abcd:12::1 mac aa:bb:cc:dd:ee:ff");
        assert!(v6.contains("2001:db8:abcd::/48#"), "{v6}");
        assert!(v6.contains("aa:bb:cc:dd:ee:ff"));
    }

    #[test]
    fn internationalized_emails_are_hashed() {
        let r = Redactor::new(vec![9; 32], &[]).unwrap();
        for addr in [
            "josé@example.com",
            "user@bücher.de",
            "用户@例子.广告",
            "ÄNDERS@Example.COM",
        ] {
            let out = r.redact(&format!("to=<{addr}> status=sent"));
            assert!(!out.contains(addr), "{addr} leaked: {out}");
            assert!(
                out.starts_with("to=<e:") && out.ends_with("> status=sent"),
                "{out}"
            );
        }
    }

    #[test]
    fn secrets_removed() {
        let r = r();
        let s = r.redact(
            "Authorization: Bearer abc.def.ghi url=https://user:hunter2@mx.example.net/x?token=s3cr3t&x=1 password=\"pw\" api_key: KEY123",
        );
        for bad in ["abc.def", "hunter2", "s3cr3t", "KEY123", "\"pw\"", "user:"] {
            assert!(!s.contains(bad), "{bad} leaked in {s}");
        }
        assert!(s.contains("x=1"));
    }

    #[test]
    fn hostile_input_is_fine() {
        let r = r();
        let long = "a@".repeat(5000) + &":".repeat(5000) + &"1.".repeat(5000);
        let _ = r.redact(&long);
    }
}
