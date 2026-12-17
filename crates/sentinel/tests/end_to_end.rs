//! A message built by the agent verifies in the brain stub; tampering,
//! wrong keys, replays and stale sends are rejected.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use sentinel::messages;
use sentinel::transport::mime::{self, Addresses};
use sentinel_brain_stub::{KeyStore, SeqState, Verifier};
use sentinel_proto::{
    AgentInfo, IncidentPayload, MessageType, Severity, SignalPayload, SigningKey,
};

fn agent() -> AgentInfo {
    AgentInfo {
        host: "mx2".into(),
        version: "0.1.0".into(),
        config: "sha256:9f1c".into(),
    }
}

fn incident() -> IncidentPayload {
    IncidentPayload {
        id: "01JF8Q3T7M2K9N4P6R8S0V2W4X".into(),
        fingerprint: "b3:7e41".into(),
        severity: Severity::Crit,
        title: "Outbound deferrals to outlook.com".into(),
        opened_at: "2026-12-16T21:02:40Z".into(),
        resolved_at: None,
        reopened: 0,
        signals: vec![SignalPayload {
            detector: "rule".into(),
            key: "queue-age:smtp.queue.oldest_seconds".into(),
            severity: Severity::Crit,
            series: Some("smtp.queue.oldest_seconds".into()),
            value: 4000.0,
            expected: Some(3600.0),
            z: None,
        }],
        templates: vec![],
        samples: vec!["forward-email-smtp error: 451 4.7.650 e:1a2b3c4d5e6f rate limited".into()],
        context: Default::default(),
        changes: vec![],
        series: Default::default(),
    }
}

fn render(key: &SigningKey, seq: u64, sent: SystemTime) -> Vec<u8> {
    let out = messages::incident(
        &agent(),
        true,
        seq,
        MessageType::IncidentOpened,
        incident(),
        None,
        true,
    );
    let sent_at = humantime::format_rfc3339_seconds(sent).to_string();
    let signed = mime::sign(&out, &sent_at, key);
    let addrs = Addresses::parse("sentinel+mx2@ops.example", "alerts@ops.example").unwrap();
    mime::render(&out, &signed, &addrs).unwrap().formatted()
}

fn now() -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(sentinel::now_unix() as u64)
}

#[test]
fn agent_mail_verifies_in_brain() {
    let key = SigningKey::from_bytes(&[42u8; 32]);
    let keys = KeyStore::from_pairs([("mx2".to_string(), key.verifying_key())]);
    let v = Verifier {
        keys: &keys,
        max_skew: Duration::from_secs(3600),
    };
    let mut seqs = SeqState::default();

    let raw = render(&key, 7, now());
    let text = String::from_utf8_lossy(&raw);
    assert!(
        text.contains("Message-ID: <01JF8Q3T7M2K9N4P6R8S0V2W4X.7@mx2>"),
        "{text}"
    );
    assert!(text.contains("Auto-Submitted: auto-generated"));
    assert!(text.contains("X-Sentinel-Severity: crit"));
    assert!(text.contains("X-Sentinel-Mode: shadow"));
    assert!(raw.len() < sentinel_proto::MAX_MESSAGE_BYTES);

    let ok = v.verify_mail(&raw, &mut seqs, now()).expect("verifies");
    assert_eq!(ok.envelope.seq, 7);
    assert!(ok.shadow);
    assert!(ok.subject.contains("[SHADOW] [CRIT] mx2"), "{}", ok.subject);
    assert_eq!(
        ok.envelope.incident.unwrap().title,
        "Outbound deferrals to outlook.com"
    );

    // Replay of the same message.
    let err = v.verify_mail(&raw, &mut seqs, now()).unwrap_err();
    assert!(
        matches!(err, sentinel_brain_stub::Rejection::Duplicate(_)),
        "{err}"
    );
}

#[test]
fn tampered_wrong_key_and_stale_are_rejected() {
    let key = SigningKey::from_bytes(&[42u8; 32]);
    let keys = KeyStore::from_pairs([("mx2".to_string(), key.verifying_key())]);
    let v = Verifier {
        keys: &keys,
        max_skew: Duration::from_secs(3600),
    };
    let mut seqs = SeqState::default();

    // Wrong signing key for this host.
    let evil = SigningKey::from_bytes(&[1u8; 32]);
    let err = v
        .verify_mail(&render(&evil, 1, now()), &mut seqs, now())
        .unwrap_err()
        .to_string();
    assert!(err.contains("signature made by key"), "{err}");

    // Payload altered after signing: re-encode the JSON part with a changed title.
    let out = messages::incident(
        &agent(),
        false,
        2,
        MessageType::IncidentOpened,
        incident(),
        None,
        false,
    );
    let mut signed = mime::sign(&out, &sentinel::rfc3339(sentinel::now_unix()), &key);
    signed.payload = String::from_utf8(signed.payload)
        .unwrap()
        .replace("outlook.com", "example.com")
        .into_bytes();
    let addrs = Addresses::parse("a@ops.example", "b@ops.example").unwrap();
    let raw = mime::render(&out, &signed, &addrs).unwrap().formatted();
    assert_eq!(
        v.verify_mail(&raw, &mut seqs, now())
            .unwrap_err()
            .to_string(),
        "bad signature"
    );

    // Sent two hours ago.
    let old = now() - Duration::from_secs(7200);
    let err = v
        .verify_mail(&render(&key, 3, old), &mut seqs, now())
        .unwrap_err()
        .to_string();
    assert!(err.contains("from our clock"), "{err}");

    // Envelope header disagreeing with the signed host.
    let raw = String::from_utf8(render(&key, 4, now()))
        .unwrap()
        .replace("X-Sentinel-Host: mx2", "X-Sentinel-Host: mx9");
    let err = v
        .verify_mail(raw.as_bytes(), &mut seqs, now())
        .unwrap_err()
        .to_string();
    assert!(err.contains("does not match signed host"), "{err}");

    // None of the rejected messages advanced the sequence state.
    assert!(seqs.hosts.is_empty());
}

#[test]
fn fallback_and_mail_copies_are_accepted_once() {
    let key = SigningKey::from_bytes(&[42u8; 32]);
    let keys = KeyStore::from_pairs([("mx2".to_string(), key.verifying_key())]);
    let v = Verifier {
        keys: &keys,
        max_skew: Duration::from_secs(3600),
    };
    let mut seqs = SeqState::default();
    let out = messages::incident(
        &agent(),
        false,
        9,
        MessageType::IncidentOpened,
        incident(),
        None,
        true,
    );
    let signed = mime::sign(&out, &sentinel::rfc3339(sentinel::now_unix()), &key);
    // The HTTPS copy arrives first...
    let env = v
        .verify_parts(&signed.payload, &signed.sig, &mut seqs, now())
        .unwrap();
    assert_eq!(env.seq, 9);
    // ...then the same bytes by mail are a duplicate, not a forgery.
    let addrs = Addresses::parse("a@ops.example", "b@ops.example").unwrap();
    let raw = mime::render(&out, &signed, &addrs).unwrap().formatted();
    assert!(matches!(
        v.verify_mail(&raw, &mut seqs, now()),
        Err(sentinel_brain_stub::Rejection::Duplicate(_))
    ));
}
