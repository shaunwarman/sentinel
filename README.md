# Sentinel

A one-way local monitoring agent. One static Rust binary per bare-metal host:
it watches system state and logs, decides on the host what matters, and emails
only signed incident reports to one ops alias. Raw logs never leave the host.

Status: **M0 (skeleton)** from the spec's build plan, plus some M1 pieces
(outbox, fallback path, systemd hardening).

## Layout

| Crate | What |
|---|---|
| `crates/sentinel-proto` | Wire format (`Envelope`, payloads), Ed25519 signing and key files. Shared with the brain box. |
| `crates/sentinel` | The agent (`sentinel run`, `check-config`, `keygen`). |
| `crates/sentinel-brain-stub` | M0 brain stub: verifies Sentinel mail (signature, key allowlist, skew, replay) and prints it. |

Agent pipeline (`crates/sentinel/src`): `collect/` (journald via `journalctl`, `/proc` + statvfs) →
`event.rs` (parse) → `redact.rs` → `metrics.rs` (bounded rings) → `detect/rule.rs` →
`incident.rs` (grouping, pending/open/resolved, flap damping) → `outbox.rs` (redb) →
`transport/` (MIME + signing, SMTP or Maildir, rate caps, HTTPS/ntfy fallback, heartbeat pings).

## Try it locally

```sh
cargo build
./target/debug/sentinel keygen --out-dir dev/secrets --host devbox --redact-key
mkdir -p dev/keys && cp dev/secrets/devbox.pub dev/keys/
# Debug builds can run an unsigned config; release builds refuse to.
./target/debug/sentinel run --config config/sentinel.dev.toml --allow-unsigned-config --state-dir dev/state
# in another shell, after ~30 s:
./target/debug/sentinel-brain-stub --keys dev/keys --state dev/brain-seq.json dev/maildir
```

The dev config writes mail to `dev/maildir` and has a demo rule that fires on
any disk over 1% full, so you see an incident open within about 30 seconds.

## Deploying to a host

1. `sentinel keygen --out-dir /etc/sentinel/secrets --host mx2`, then add `mx2.pub` to the brain's allowlist (git).
   Generate the redaction key once with `--redact-key` and copy the same key to every host.
2. Put the SMTP password for `sentinel+mx2@ops.<domain>` in `/etc/sentinel/secrets/smtp` (mode 0600).
3. Write `/etc/sentinel/sentinel.toml` (see `config/sentinel.example.toml`), sign it with
   `minisign -Sm sentinel.toml`, and install the maintainer public key as `/etc/sentinel/minisign.pub`.
   `sentinel check-config` verifies and prints the effective rules.
4. Install `packaging/systemd/sentinel.service`. `systemctl reload sentinel` sends SIGHUP.

Release build (static musl):

```sh
# On Linux, or on macOS with cargo-zigbuild (ring needs a C cross-compiler):
SOURCE_DATE_EPOCH=... cargo zigbuild --release --locked --target x86_64-unknown-linux-musl -p sentinel
```

## Choices this build makes where the spec was open or loose

- **Signing happens at send time, not at enqueue time.** A message that waited out a long outage
  still has a fresh `sent_at`, so the brain's 1-hour skew check does not reject it. The sequence number is
  assigned at enqueue time, so order is preserved.
- **The brain accepts out-of-order sequence numbers within a window, not only numbers above the last one seen.**
  Crit messages skip the hourly cap and can take the fallback path, so they can reach the brain before held
  warn/info messages with lower numbers. With a strict "above the last one seen" rule, those later
  messages would be rejected. The stub accepts any unseen number within 4096 of the highest and still
  rejects duplicates. **Proposed spec change.**
- **`pending` lasts `group_wait` (30 s by default)**, so signals that arrive close together go out in one
  opening mail. The resolve window has a 60 s minimum, so 10-second rules don't resolve after 20 s of quiet.
- **Flap damping**: the first reopen within 30 minutes is announced right away. Later reopens wait for the
  15-minute update spacing. Every announced open gets exactly one resolved message (property-tested in `incident.rs`).
- **Shadow mode** is a config switch (`mode = "shadow"`). It adds `X-Sentinel-Mode: shadow` and a
  `[SHADOW]` subject prefix so Sieve can file the mail.
- **Redaction already runs in M0**, not M2, because samples go out with incidents from day one.
- **Incident state persists** in `incidents.json`, so a restart does not lose resolves.
- `/proc` is parsed by hand instead of with the `procfs` crate. The parsers are small and testable on any OS.
- **minisign 2 defaults to post-quantum SLH-DSA keys.** `minisign-verify` 0.3 accepts SLH-DSA and Ed25519 (both tested).
- **ntfy gets the human-readable text, not the signed payload.** The signed payload goes to the brain's HTTPS endpoint.
  ntfy messages are for people and have a size limit.

## Not yet built

M1: active checks (TLS, SMTP, IMAP, DNSBL, queue age), D-Bus unit state, root-facts reader (SMART/NVMe),
EDAC/RAID/hwmon, file tailing, kernel OOM detection, nftables egress rule, HTTPS ingest on the brain.
M2: template miner, baselines, spike/new-template/absence/change detectors, storm sampling, replay harness, fuzzing.
Also: daily digest, budget test in CI, top-processes context, `restarts_15m`.

Known limit: if the outbox database cannot be written (disk full) and the agent then restarts, sequence
numbers held only in memory may be reused. The brain would reject those messages as replays.
