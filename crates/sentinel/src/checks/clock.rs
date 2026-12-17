//! Clock offset by SNTP (RFC 4330). DKIM, TLS and TOTP all depend on it.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tokio::net::UdpSocket;

/// Seconds between the NTP era (1900) and the Unix epoch.
const NTP_UNIX: f64 = 2_208_988_800.0;

fn ntp_ts(b: &[u8]) -> f64 {
    let secs = u32::from_be_bytes([b[0], b[1], b[2], b[3]]) as f64;
    let frac = u32::from_be_bytes([b[4], b[5], b[6], b[7]]) as f64 / 4_294_967_296.0;
    secs + frac - NTP_UNIX
}

fn unix_f64(t: SystemTime) -> f64 {
    t.duration_since(UNIX_EPOCH)
        .map_or(0.0, |d| d.as_secs_f64())
}

/// Offset of the server's clock from ours, in ms (positive: we are behind),
/// from a 48-byte reply and our send (t1) and receive (t4) times.
pub fn offset_ms(reply: &[u8], t1: f64, t4: f64) -> Result<f64, String> {
    if reply.len() < 48 {
        return Err("short NTP reply".into());
    }
    let mode = reply[0] & 0x7;
    let stratum = reply[1];
    if mode != 4 || stratum == 0 || stratum > 15 {
        return Err(format!(
            "unusable NTP reply (mode {mode}, stratum {stratum})"
        ));
    }
    let t2 = ntp_ts(&reply[32..40]);
    let t3 = ntp_ts(&reply[40..48]);
    Ok(((t2 - t1) + (t3 - t4)) / 2.0 * 1000.0)
}

pub async fn measure(server: &str, timeout: Duration) -> Result<f64, String> {
    let addr = tokio::net::lookup_host(server)
        .await
        .map_err(|e| format!("resolve {server}: {e}"))?
        .next()
        .ok_or_else(|| format!("{server} has no address"))?;
    let bind = if addr.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let sock = UdpSocket::bind(bind).await.map_err(|e| e.to_string())?;
    sock.connect(addr).await.map_err(|e| e.to_string())?;
    let mut req = [0u8; 48];
    req[0] = 0x23; // LI 0, version 4, mode 3 (client)
    let t1 = unix_f64(SystemTime::now());
    sock.send(&req).await.map_err(|e| e.to_string())?;
    let mut buf = [0u8; 64];
    let n = tokio::time::timeout(timeout, sock.recv(&mut buf))
        .await
        .map_err(|_| format!("no NTP reply from {server}"))?
        .map_err(|e| e.to_string())?;
    let t4 = unix_f64(SystemTime::now());
    offset_ms(&buf[..n], t1, t4)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn put(b: &mut [u8], unix: f64) {
        let ntp = unix + NTP_UNIX;
        b[..4].copy_from_slice(&(ntp.floor() as u32).to_be_bytes());
        b[4..8].copy_from_slice(&(((ntp.fract()) * 4_294_967_296.0) as u32).to_be_bytes());
    }

    #[test]
    fn offset_math() {
        let mut r = [0u8; 48];
        r[0] = 0x24;
        r[1] = 2;
        // Server is 0.75 s ahead; 100 ms round trip.
        put(&mut r[32..40], 1000.05 + 0.75);
        put(&mut r[40..48], 1000.05 + 0.75);
        let off = offset_ms(&r, 1000.0, 1000.1).unwrap();
        assert!((off - 750.0).abs() < 1.0, "{off}");
        r[1] = 0; // kiss-of-death
        assert!(offset_ms(&r, 0.0, 0.0).is_err());
    }
}
