//! Build the signed multipart message: text summary, `sentinel.json` payload,
//! and `sentinel.sig`, a detached Ed25519 signature over the payload bytes.

use anyhow::{bail, Context, Result};
use ed25519_dalek::SigningKey;
use lettre::message::header::{
    ContentDisposition, ContentTransferEncoding, ContentType, HeaderName, HeaderValue,
};
use lettre::message::{Body, Mailbox, MultiPart, SinglePart};
use lettre::Message;
use sentinel_proto::{MAX_MESSAGE_BYTES, PAYLOAD_MIME, SIG_MIME};

use crate::outbox::OutMessage;

pub struct Addresses {
    pub from: Mailbox,
    pub to: Mailbox,
}

impl Addresses {
    pub fn parse(from: &str, to: &str) -> Result<Self> {
        Ok(Self {
            from: from
                .parse()
                .with_context(|| format!("bad from address {from:?}"))?,
            to: to
                .parse()
                .with_context(|| format!("bad to address {to:?}"))?,
        })
    }
}

/// The exact bytes that go out as `sentinel.json` and `sentinel.sig`.
pub struct Signed {
    pub payload: Vec<u8>,
    pub sig: Vec<u8>,
}

pub fn sign(msg: &OutMessage, sent_at: &str, key: &SigningKey) -> Signed {
    let mut env = msg.envelope.clone();
    env.sent_at = sent_at.to_string();
    let payload = serde_json::to_vec(&env).expect("envelope serialises");
    let sig = serde_json::to_vec(&sentinel_proto::sign(key, &payload)).expect("sig serialises");
    Signed { payload, sig }
}

fn header(name: &str, value: impl Into<String>) -> Result<HeaderValue> {
    let n = HeaderName::new_from_ascii(name.to_string())
        .map_err(|e| anyhow::anyhow!("header {name}: {e}"))?;
    Ok(HeaderValue::new(n, value.into()))
}

pub fn render(msg: &OutMessage, signed: &Signed, addrs: &Addresses) -> Result<Message> {
    let size = signed.payload.len() + signed.sig.len() + msg.text.len();
    if size > MAX_MESSAGE_BYTES {
        bail!(
            "message {} is {size} bytes, over the {MAX_MESSAGE_BYTES} cap",
            msg.message_id
        );
    }
    let env = &msg.envelope;
    let subject = if msg.shadow {
        format!("[SHADOW] {}", msg.subject)
    } else {
        msg.subject.clone()
    };
    let mut b = Message::builder()
        .from(addrs.from.clone())
        .to(addrs.to.clone())
        .subject(subject)
        .message_id(Some(msg.message_id.clone()))
        .date_now();
    if let Some(parent) = &msg.in_reply_to {
        b = b.in_reply_to(parent.clone()).references(parent.clone());
    }
    let mut headers = vec![
        header("Auto-Submitted", "auto-generated")?,
        header("X-Sentinel-Version", env.agent.version.clone())?,
        header("X-Sentinel-Host", env.agent.host.clone())?,
        header("X-Sentinel-Type", env.kind.as_str())?,
        header("X-Sentinel-Severity", env.severity().to_string())?,
        header("X-Sentinel-Seq", env.seq.to_string())?,
    ];
    if let Some(i) = &env.incident {
        headers.push(header("X-Sentinel-Fingerprint", i.fingerprint.clone())?);
    }
    if msg.shadow {
        headers.push(header("X-Sentinel-Mode", "shadow")?);
    }
    for h in headers {
        b = b.raw_header(h);
    }

    let text = SinglePart::builder()
        .header(ContentType::TEXT_PLAIN)
        .header(ContentTransferEncoding::QuotedPrintable)
        .body(msg.text.clone());
    let payload = SinglePart::builder()
        .header(ContentType::parse(PAYLOAD_MIME)?)
        .header(ContentDisposition::attachment("sentinel.json"))
        .body(
            Body::new_with_encoding(signed.payload.clone(), ContentTransferEncoding::Base64)
                .map_err(|_| anyhow::anyhow!("payload encoding"))?,
        );
    let sig = SinglePart::builder()
        .header(ContentType::parse(SIG_MIME)?)
        .header(ContentDisposition::attachment("sentinel.sig"))
        .body(
            Body::new_with_encoding(signed.sig.clone(), ContentTransferEncoding::Base64)
                .map_err(|_| anyhow::anyhow!("sig encoding"))?,
        );

    Ok(b.multipart(
        MultiPart::mixed()
            .singlepart(text)
            .singlepart(payload)
            .singlepart(sig),
    )?)
}
