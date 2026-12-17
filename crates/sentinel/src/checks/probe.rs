//! Protocol probes: connect, greet, and (for SMTP) EHLO + STARTTLS, the way a
//! remote sender would. Every TLS handshake records the certificate's expiry,
//! and, when a server name is configured, whether its chain verifies.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::WebPkiServerVerifier;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

const MAX_LINE: usize = 1024;
const MAX_REPLY_LINES: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Proto {
    Smtp,
    Imap,
    Pop3,
    /// TLS handshake only (HTTPS and other endpoints).
    Tls,
}

impl Proto {
    pub fn name(self) -> &'static str {
        match self {
            Proto::Smtp => "smtp",
            Proto::Imap => "imap",
            Proto::Pop3 => "pop3",
            Proto::Tls => "tls",
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct CertInfo {
    pub not_after: i64,
    /// None when no server name was configured to verify against.
    pub verified: Option<bool>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ProbeResult {
    pub ok: bool,
    pub latency_ms: f64,
    pub error: Option<String>,
    pub cert: Option<CertInfo>,
}

/// Accepts any certificate (a probe sends no secrets) but records it, and
/// records whether real verification would have passed.
#[derive(Debug)]
struct Capture {
    inner: Option<Arc<WebPkiServerVerifier>>,
    provider: Arc<CryptoProvider>,
    seen: Mutex<Option<(Vec<u8>, Option<bool>)>>,
}

impl ServerCertVerifier for Capture {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let verified = self.inner.as_ref().map(|v| {
            v.verify_server_cert(end_entity, intermediates, server_name, ocsp, now)
                .is_ok()
        });
        *self.seen.lock().expect("capture lock") = Some((end_entity.to_vec(), verified));
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

fn host_of(target: &str) -> &str {
    let host = target.rsplit_once(':').map_or(target, |(h, _)| h);
    host.trim_start_matches('[').trim_end_matches(']')
}

fn port_of(target: &str) -> Option<u16> {
    target.rsplit_once(':').and_then(|(_, p)| p.parse().ok())
}

pub fn implicit_tls(proto: Proto, port: u16) -> bool {
    proto == Proto::Tls || matches!(port, 465 | 993 | 995)
}

pub fn cert_not_after(der: &[u8]) -> Option<i64> {
    let (_, cert) = x509_parser::parse_x509_certificate(der).ok()?;
    Some(cert.validity().not_after.timestamp())
}

struct Tls {
    connector: TlsConnector,
    capture: Arc<Capture>,
    name: ServerName<'static>,
}

/// ring, not aws-lc-rs: no C toolchain or cmake in the static musl build.
/// rustls deprecates ring's provider for lacking post-quantum key exchange;
/// acceptable for a monitoring probe that sends no secrets.
#[allow(deprecated)]
pub fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

fn tls_setup(target: &str, server_name: Option<&str>) -> Result<Tls, String> {
    let provider = provider();
    let inner = match server_name {
        Some(_) => {
            let roots = rustls::RootCertStore {
                roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
            };
            Some(
                WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider.clone())
                    .build()
                    .map_err(|e| e.to_string())?,
            )
        }
        None => None,
    };
    let capture = Arc::new(Capture {
        inner,
        provider: provider.clone(),
        seen: Mutex::new(None),
    });
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .dangerous()
        .with_custom_certificate_verifier(capture.clone())
        .with_no_client_auth();
    let name = ServerName::try_from(server_name.unwrap_or(host_of(target)).to_string())
        .map_err(|e| e.to_string())?;
    Ok(Tls {
        connector: TlsConnector::from(Arc::new(config)),
        capture,
        name,
    })
}

/// Run one probe against `target` (host:port) within `timeout`.
pub async fn probe(
    proto: Proto,
    target: &str,
    server_name: Option<&str>,
    require_starttls: bool,
    timeout: Duration,
) -> ProbeResult {
    let started = Instant::now();
    let tls = match tls_setup(target, server_name) {
        Ok(t) => t,
        Err(e) => {
            return ProbeResult {
                ok: false,
                latency_ms: 0.0,
                error: Some(e),
                cert: None,
            }
        }
    };
    let res = tokio::time::timeout(timeout, run(proto, target, require_starttls, &tls)).await;
    let error = match res {
        Ok(Ok(())) => None,
        Ok(Err(e)) => Some(e),
        Err(_) => Some(format!("timed out after {timeout:?}")),
    };
    let cert = tls
        .capture
        .seen
        .lock()
        .expect("capture lock")
        .take()
        .and_then(|(der, verified)| {
            cert_not_after(&der).map(|not_after| CertInfo {
                not_after,
                verified,
            })
        });
    ProbeResult {
        ok: error.is_none(),
        latency_ms: started.elapsed().as_secs_f64() * 1000.0,
        error,
        cert,
    }
}

async fn run(proto: Proto, target: &str, require_starttls: bool, tls: &Tls) -> Result<(), String> {
    let port = port_of(target).ok_or("target must be host:port")?;
    let tcp = TcpStream::connect(target)
        .await
        .map_err(|e| format!("connect: {e}"))?;
    if implicit_tls(proto, port) {
        let mut s = tls
            .connector
            .connect(tls.name.clone(), tcp)
            .await
            .map_err(|e| format!("TLS handshake: {e}"))?;
        return dialog(proto, &mut s, false).await;
    }
    let mut tcp = tcp;
    if proto != Proto::Smtp {
        return dialog(proto, &mut tcp, false).await;
    }
    // SMTP on 25/587: greet, EHLO, STARTTLS, EHLO again.
    expect_smtp(&mut tcp, 220, "greeting").await?;
    send(&mut tcp, "EHLO sentinel.probe\r\n").await?;
    let caps = expect_smtp(&mut tcp, 250, "EHLO").await?;
    let offers = caps.iter().any(|l| {
        l.get(4..)
            .is_some_and(|c| c.trim().eq_ignore_ascii_case("STARTTLS"))
    });
    if !offers {
        if require_starttls {
            return Err("STARTTLS not offered".into());
        }
        let _ = send(&mut tcp, "QUIT\r\n").await;
        return Ok(());
    }
    send(&mut tcp, "STARTTLS\r\n").await?;
    expect_smtp(&mut tcp, 220, "STARTTLS").await?;
    let mut s = tls
        .connector
        .connect(tls.name.clone(), tcp)
        .await
        .map_err(|e| format!("STARTTLS handshake: {e}"))?;
    dialog(proto, &mut s, true).await
}

/// The protocol exchange after any TLS is up.
async fn dialog<S: AsyncRead + AsyncWrite + Unpin>(
    proto: Proto,
    s: &mut S,
    after_starttls: bool,
) -> Result<(), String> {
    match proto {
        Proto::Smtp => {
            if !after_starttls {
                expect_smtp(s, 220, "greeting").await?;
            }
            send(s, "EHLO sentinel.probe\r\n").await?;
            expect_smtp(s, 250, "EHLO").await?;
            let _ = send(s, "QUIT\r\n").await;
        }
        Proto::Imap => {
            let g = read_line(s).await?;
            if !g.starts_with("* OK") && !g.starts_with("* PREAUTH") {
                return Err(format!("unexpected IMAP greeting: {}", clip(&g)));
            }
            let _ = send(s, "a1 LOGOUT\r\n").await;
        }
        Proto::Pop3 => {
            let g = read_line(s).await?;
            if !g.starts_with("+OK") {
                return Err(format!("unexpected POP3 greeting: {}", clip(&g)));
            }
            let _ = send(s, "QUIT\r\n").await;
        }
        Proto::Tls => {}
    }
    Ok(())
}

async fn send<S: AsyncWrite + Unpin>(s: &mut S, line: &str) -> Result<(), String> {
    s.write_all(line.as_bytes())
        .await
        .map_err(|e| format!("write: {e}"))?;
    s.flush().await.map_err(|e| format!("write: {e}"))
}

/// Read one CRLF line, byte by byte so nothing is buffered across STARTTLS.
async fn read_line<S: AsyncRead + Unpin>(s: &mut S) -> Result<String, String> {
    let mut line = Vec::new();
    loop {
        let b = s.read_u8().await.map_err(|e| format!("read: {e}"))?;
        if b == b'\n' {
            break;
        }
        if line.len() >= MAX_LINE {
            return Err("server line too long".into());
        }
        line.push(b);
    }
    if line.last() == Some(&b'\r') {
        line.pop();
    }
    Ok(String::from_utf8_lossy(&line).into_owned())
}

/// Read a (multi-line) SMTP reply and check its code.
async fn expect_smtp<S: AsyncRead + Unpin>(
    s: &mut S,
    code: u16,
    what: &str,
) -> Result<Vec<String>, String> {
    let mut lines = Vec::new();
    loop {
        let l = read_line(s).await?;
        let more = l.as_bytes().get(3) == Some(&b'-');
        let got: Option<u16> = l.get(..3).and_then(|c| c.parse().ok());
        if got != Some(code) {
            return Err(format!("{what}: expected {code}, got {}", clip(&l)));
        }
        lines.push(l);
        if !more {
            return Ok(lines);
        }
        if lines.len() > MAX_REPLY_LINES {
            return Err(format!("{what}: reply too long"));
        }
    }
}

fn clip(s: &str) -> String {
    s.chars().take(120).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncBufReadExt, BufReader};
    use tokio::net::TcpListener;

    /// A fake SMTP server without STARTTLS.
    async fn fake_smtp(offer_starttls: bool) -> String {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap().to_string();
        tokio::spawn(async move {
            let (s, _) = l.accept().await.unwrap();
            let (r, mut w) = s.into_split();
            let mut r = BufReader::new(r);
            w.write_all(b"220 fake ESMTP\r\n").await.unwrap();
            let mut line = String::new();
            while r.read_line(&mut line).await.unwrap_or(0) > 0 {
                if line.starts_with("EHLO") {
                    let caps = if offer_starttls {
                        "250-fake\r\n250-SIZE 1000\r\n250 STARTTLS\r\n"
                    } else {
                        "250-fake\r\n250 SIZE 1000\r\n"
                    };
                    w.write_all(caps.as_bytes()).await.unwrap();
                } else if line.starts_with("QUIT") {
                    w.write_all(b"221 bye\r\n").await.unwrap();
                    return;
                } else if line.starts_with("STARTTLS") {
                    w.write_all(b"454 TLS not available\r\n").await.unwrap();
                }
                line.clear();
            }
        });
        addr
    }

    #[tokio::test]
    async fn smtp_without_starttls() {
        let t = fake_smtp(false).await;
        let r = probe(Proto::Smtp, &t, None, false, Duration::from_secs(5)).await;
        assert!(r.ok, "{r:?}");
        let t = fake_smtp(false).await;
        let r = probe(Proto::Smtp, &t, None, true, Duration::from_secs(5)).await;
        assert_eq!(r.error.as_deref(), Some("STARTTLS not offered"));
        let t = fake_smtp(true).await;
        let r = probe(Proto::Smtp, &t, None, true, Duration::from_secs(5)).await;
        assert!(r.error.unwrap().contains("expected 220, got 454"));
    }

    #[tokio::test]
    async fn connection_refused_and_timeout() {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap().to_string();
        drop(l);
        let r = probe(Proto::Smtp, &addr, None, true, Duration::from_secs(5)).await;
        assert!(!r.ok && r.error.unwrap().starts_with("connect"));
        // Accepts but never speaks.
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap().to_string();
        tokio::spawn(async move {
            let _s = l.accept().await;
            tokio::time::sleep(Duration::from_secs(10)).await;
        });
        let r = probe(Proto::Imap, &addr, None, true, Duration::from_millis(200)).await;
        assert!(r.error.unwrap().contains("timed out"));
    }

    #[tokio::test]
    async fn implicit_tls_captures_certificate() {
        let ck = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let cert = ck.cert.der().clone();
        let key =
            rustls::pki_types::PrivateKeyDer::try_from(ck.signing_key.serialize_der()).unwrap();
        let provider = provider();
        let cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert.clone()], key)
            .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(cfg));
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap().to_string();
        tokio::spawn(async move {
            // The TLS-only probe hangs up after the handshake, so writes may
            // fail; that's fine, keep serving.
            loop {
                let (s, _) = l.accept().await.unwrap();
                if let Ok(mut t) = acceptor.accept(s).await {
                    let _ = t.write_all(b"* OK IMAP ready\r\n").await;
                    let _ = t.flush().await;
                }
            }
        });
        // Port isn't 993, so use the TLS-only probe for the handshake...
        let r = probe(Proto::Tls, &addr, None, true, Duration::from_secs(5)).await;
        assert!(r.ok, "{r:?}");
        let c = r.cert.unwrap();
        assert_eq!(c.verified, None);
        assert_eq!(Some(c.not_after), cert_not_after(&cert));
        // ...and with a server name, the self-signed chain fails verification
        // but the probe itself still succeeds and reports expiry.
        let r = probe(
            Proto::Tls,
            &addr,
            Some("localhost"),
            true,
            Duration::from_secs(5),
        )
        .await;
        assert!(r.ok);
        assert_eq!(r.cert.unwrap().verified, Some(false));
    }
}
