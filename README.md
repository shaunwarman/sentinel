# Sentinel

**A one-way monitoring agent for bare-metal mail servers.** Sentinel is a
single static Rust binary on every host. It watches system state, logs and
mail-delivery health, decides on the host what matters, and emails only
signed incident reports to one ops mailbox. Raw logs never leave the host.

```text
[CRIT] mx2 · Outbound deferrals to outlook.com · opened
```

- **One-way.** The agent sends and never receives. No listening ports, no remote commands, no root.
- **Signals, not data.** An incident carries at most 50 redacted sample lines plus numbers.
  Email addresses, client IPs and tokens are removed before anything is stored, even locally.
- **Email as transport.** Store-and-forward and an audit trail come free. Crit alerts also take an
  independent HTTPS + push path, so a mail outage can't hide itself.
- **Verifiable.** Every message is Ed25519-signed per host. Configs are minisign-signed. Replays are rejected.
- **Bounded.** Every queue, buffer and send rate has a hard cap. Under pressure the agent drops the
  lowest severity first and reports how much it dropped.

> **Status:** milestones M0 (skeleton), M1 (mail checks and resilience) and M2 (learning
> detectors and replay) are built. The production brain box (M3+) comes next. See [Roadmap](#roadmap).

---

## Contents

- [How it works](#how-it-works)
- [Features](#features)
- [Getting started](#getting-started)
- [Usage](#usage)
- [Configuration](#configuration)
- [Deploying](#deploying)
- [Message format](#message-format)
- [Security model](#security-model)
- [Development](#development)
- [Roadmap](#roadmap)
- [Design notes](#design-notes)

---

## How it works

Three parts. Sentinel runs on every host and decides locally what matters. One ops
mailbox carries signed incidents. The **brain box** correlates, triages and routes
them to people. Arrows run one way: nothing the brain does can change a host through Sentinel.

```mermaid
flowchart LR
    subgraph host["Each bare-metal host"]
        direction TB
        S["sentinel<br/>(unprivileged)"]
        R["sentinel-root-facts<br/>(root oneshot timer)"] -- "SMART JSON" --> S
    end
    S -- "signed mail<br/>SMTP submission" --> M[("alerts@ops.&lt;domain&gt;")]
    S -. "crit only: signed payload<br/>HTTPS over Tailscale" .-> B
    S -. "crit only: push" .-> N["ntfy"]
    S -- "ping every 5 min" --> H["external heartbeat<br/>service"]
    M -- "IMAP IDLE" --> B["brain box<br/>verify · correlate · triage"]
    B --> P["people<br/>chat · phone push · daily digest"]
    B -- "ping" --> H
```

### Inside the agent

A fixed pipeline on one Tokio current-thread runtime. Collectors parse and
**redact at intake**, so nothing downstream, not even the local outbox, sees personal data.

```mermaid
flowchart LR
    subgraph collect["Collect"]
        J["journald<br/>units + kernel"]
        F["log files"]
        P["/proc · statvfs"]
        HW["sysfs · mdstat<br/>root facts"]
        D["systemd<br/>D-Bus"]
        C["active checks<br/>SMTP · IMAP · POP3 · TLS<br/>DNSBL · NTP · HTTP JSON"]
    end
    J & F --> I["parse → redact<br/>(storm sampling, length caps)"]
    I --> PD["pattern<br/>detector"]
    I --> TM["template miner<br/>(Drain)"]
    I --> LR["log rates ·<br/>pattern counts"]
    TM --> TD["new-template ·<br/>spike detectors"]
    P & HW --> MS[("metric store<br/>10 s × 1 h · 5 min × 7 d")]
    D & C --> G["gauges"] --> MS
    LR --> MS
    MS --> RD["rule · baseline ·<br/>absence detectors"]
    CW["change watcher<br/>files · dirs · packages"] --> CD["change<br/>detector"]
    RD & PD & TD & CD -- signals --> IB["incident builder<br/>group · open · resolve"]
    IB --> O[("outbox<br/>redb, capped")]
    O --> TX["sender<br/>sign · rate-cap"]
    TX --> SMTP["SMTP"]
    TX -. crit .-> FB["HTTPS + ntfy"]
```

### Incident lifecycle

```mermaid
stateDiagram-v2
    [*] --> pending: first signal
    pending --> open: after group_wait (30 s)<br/>sends incident.opened
    open --> open: severity rises or a crit joins → update now<br/>other changes → update ≤ 1 per 15 min
    open --> resolved: quiet for 2 × detection window<br/>sends incident.resolved
    resolved --> open: fires again within 30 min<br/>(same id, flap-damped)
    resolved --> [*]: after 30 min
```

Signals on one host within 120 s of an incident's first signal join that
incident. Every incident's messages thread together in any mail client
(`In-Reply-To`/`References` point at the opening message).

---

## Features

| Area | What Sentinel watches | Default trigger |
|---|---|---|
| **Mail protocols** | SMTP probe on 25/465/587: connect, EHLO, STARTTLS | fails twice in a row → crit |
| | IMAP/POP3 probe on 993/995 | fails twice in a row → crit |
| | TLS certificates: live handshakes and PEM files | < 14 days warn, < 3 days crit, chain invalid warn |
| **Reputation** | Sending IPs on DNS blocklists | listed → crit |
| **Delivery** | Queue age/depth from a local JSON endpoint | your rule, e.g. > 15 min warn, > 60 min crit |
| **Apps** | Crash, unhandled rejection, JS heap OOM in logs | any → crit |
| | New error template (Drain-mined log pattern never seen before) | first seen after a 7-day warm-up → warn |
| | Error template spike | 5-min rate > max(10 × its baseline, floor) → warn |
| | Error rate vs. the same hour last 4 weeks | robust z > 4 for 3 checks → warn |
| | Custom log patterns (e.g. DKIM signing failures) | configurable |
| **Delivery** | Policy rejections (5xx mentioning reputation, policy, blocklist) | template spike → crit |
| | Delivery absence: no delivery lines while inbound continues | 10 min → crit |
| | Any series vs. its seasonal baseline (e.g. bounce rate) | robust z > 4 for 3 checks → warn |
| **Integrity** | Watched config files, app directories, installed packages | changed outside a deploy window → warn |
| **systemd** | Failed watched unit | crit |
| | Restart loop | > 3 restarts in 15 min → warn |
| **Host** | Disk and inode usage | > 85% warn, > 93% crit |
| | Memory pressure (PSI) | some avg60 > 20% for 5 min → warn |
| | Kernel OOM kill | crit |
| | Clock offset (SNTP) | > 500 ms → warn |
| | File descriptors | > 80% warn, > 95% crit |
| **Hardware** | SMART / NVMe health | failed → crit; reallocated/pending/media errors rising, > 90% wear → warn |
| | EDAC memory errors | corrected rising → warn; any uncorrected → crit |
| | RAID (`/proc/mdstat`) | degraded → crit |
| | Temperatures (hwmon) | above the sensor's own high mark → warn |
| | Network links | admin-up but no carrier → crit; error counters rising → warn |
| | Kernel I/O and machine-check errors | warn |

**Transport and resilience**

- Signed multipart mail: a human summary, the JSON payload, and a detached signature.
- Durable outbox: per-host sequence numbers, retries with backoff, capped at 64 MB / 7 days.
  It drops info before warn and never drops crit. If the disk is full, up to 8 MB is held in memory.
- Rate caps: at most 30 mails per host per hour, with one storm summary and crit exempt. Updates to
  one incident are 15 minutes apart unless it gets worse.
- Heartbeat mail every 30 minutes carrying the agent's own stats, plus an external ping every 5 minutes.
- **Shadow mode:** everything is tagged `X-Sentinel-Mode: shadow` for a Sieve rule to file away while you tune.
- Signed config with last-good fallback, hot reload on `SIGHUP`, and incident state that survives restarts.
- **Storm mode:** past 5 000 lines/s per source, one line in 50 is kept with weight 50, so rates and
  template counts stay honest while the work stays bounded. Sampled lines are counted in heartbeats.
- Learned state (templates, baselines, the change snapshot) is persisted and survives restarts.

---

## Getting started

### Prerequisites

- Rust (the toolchain is pinned in `rust-toolchain.toml`; `rustup` installs it automatically)
- Linux for the full collector set. macOS works for development: journald, D-Bus and `/proc`
  collectors simply find nothing.

### A five-minute local demo

The dev config writes mail to a local Maildir instead of SMTP. It also probes an SMTP
port where nothing listens, so you see a crit go out over **both** paths.

```sh
cargo build

# 1. Keys: a signing pair for this "host" and the fleet redaction key.
./target/debug/sentinel keygen --out-dir dev/secrets --host devbox --redact-key
mkdir -p dev/keys && cp dev/secrets/devbox.pub dev/keys/

# 2. The brain stub: verifies mail in dev/maildir and fallback POSTs on :8088.
./target/debug/sentinel-brain-stub --keys dev/keys --state dev/brain-seq.json \
    --listen 127.0.0.1:8088 --watch 5s dev/maildir

# 3. In another shell, the agent (debug builds may run an unsigned config).
./target/debug/sentinel run --config config/sentinel.dev.toml \
    --allow-unsigned-config --state-dir dev/state
```

Within a minute or two the brain stub prints something like:

```text
OK     [mail] devbox #1 agent.status [info] (shadow) [SHADOW] [INFO] devbox · agent start
OK     [mail] devbox #2 incident.opened [crit] (shadow) [SHADOW] [CRIT] devbox · Protocol probe failing (check=smtp,target=127.0.0.1:2525) · opened
OK     [https] devbox #2 incident.opened [crit]
DUP    [mail] dev/maildir/new/1797482988.2.devbox: seq 2 already seen
```

The crit arrived by HTTPS and by mail with the same signature. The brain accepted it once.
Open any file in `dev/maildir/new/` to see the message itself.

---

## Usage

### `sentinel`

```text
sentinel run           Run the agent
  --config <path>        Signed TOML config            [default: /etc/sentinel/sentinel.toml]
  --pubkey <path>        Maintainer minisign key       [default: /etc/sentinel/minisign.pub]
  --state-dir <path>     Outbox, cursors, incidents    [default: /var/lib/sentinel]

sentinel check-config  Verify a config; print its hash, rules, patterns, baselines and checks
sentinel keygen        Make this host's signing key pair (+ --redact-key for the fleet key)
  --out-dir <dir> --host <name>
sentinel replay        Run recorded logs through the detectors; print what would be sent
  --config <toml>        Config to replay with (not signature-checked; replay sends nothing)
  --journal <file>...    `journalctl --output=json` exports
  --train <file>...      Exports to learn from first (templates, baselines); output discarded
  --warm                 Start the template miner past its warm-up
  --tail <dur>           Keep the clock running after the last line   [default: 1h]
  --out <maildir>        Also write the emails, as the agent would render them
  --json                 Print incident payloads as JSON lines
```

#### Replay

Replay runs on the recording's own clock: a 10-second tick between events exactly as on a host,
so a day of logs takes seconds. Use it to tune a config before shipping it, and to check that an
outage you lived through produces the incident you wanted and nothing else.

```sh
# Learn from a normal week, then replay the outage:
journalctl -o json -u forward-email-smtp --since "2026-12-09" --until "2026-12-16 20:00" > week.json
journalctl -o json -u forward-email-smtp --since "2026-12-16 20:00" --until "2026-12-16 23:00" > outage.json
sentinel replay --config sentinel.toml --train week.json --journal outage.json --out replay-mail/
```

On one of the bundled fixtures:

```console
$ sentinel replay --config fixtures/reputation-block/config.toml \
    --train fixtures/reputation-block/train.json --journal fixtures/reputation-block/journal.json
2025-12-01T04:34:40Z opened   [crit] Spike in postfix/smtp: to=<<email>>, status=bounced (host outlook-com.olc.protection.outlook.com[<ip>] said: 554 5.7.1 Service unavai… | template_spike:t_5c6591e0
2025-12-01T04:58:10Z resolved [crit] Spike in postfix/smtp: to=<<email>>, status=bounced (host outlook-com.olc.protection.outlook.com[<ip>] said: 554 5.7.1 Service unavai… | template_spike:t_5c6591e0
2 message(s) would be sent
```

Signals: `SIGHUP` reloads config and secrets (a rejected config keeps the current one and
says so in an `agent.status` mail). `SIGTERM` sends a stop status, flushes and exits.
Logs go to stderr (journald under systemd). `RUST_LOG=sentinel=debug` gives more detail.

### `sentinel-brain-stub`

A stand-in for the brain box. It applies the same verification contract.

```text
sentinel-brain-stub --keys <dir> [--state <file>] [--max-skew 1h]
                    [--listen <addr>] [--watch <interval>] [--move] [--json] [<maildir|eml>...]
```

`--move` files verified mail into `.Processed` and failures into `.Quarantine`.

---

## Configuration

One TOML file, kept in git and signed with [minisign](https://jedisct1.github.io/minisign/).
The agent refuses an unsigned or invalid config and keeps running the last good one.
Every message carries the SHA-256 of the active config.

```sh
minisign -Sm sentinel.toml          # writes sentinel.toml.minisig
sentinel check-config --config sentinel.toml --pubkey minisign.pub
```

Both minisign key types are accepted: Ed25519 and the post-quantum SLH-DSA default of minisign 2.

[`config/sentinel.example.toml`](config/sentinel.example.toml) documents every option. The main sections:

```toml
host = "mx2"
mode = "shadow"                       # "live" once the thresholds are tuned

[transport.smtp]                      # or [transport.maildir] for development
server = "smtp.example.net:465"
from = "sentinel+mx2@ops.example"
to = "alerts@ops.example"

[transport.fallback]                  # crit about mail itself takes this path too
https = "https://brain.tailnet.ts.net/ingest"
ntfy = "https://ntfy.ops.example/sentinel-crit"
heartbeat_url = "https://hc.example/ping/<uuid>"

[sources.journald]
units = ["forward-email-smtp", "forward-email-mx"]

[checks.smtp]
targets = ["127.0.0.1:25", "127.0.0.1:587"]
server_name = "mx2.example.net"       # also verify the certificate chain

[checks.dnsbl]
ips = ["203.0.113.10"]
lists = ["zen.dq.spamhaus.net"]
nameservers = ["127.0.0.1"]           # Spamhaus refuses big public resolvers
```

### Rules

Rules are thresholds on series, held for a `for` duration. About 25 are built in;
`sentinel check-config` prints them. Override a built-in by reusing its name, or
switch it off with `enabled = false`.

```toml
[[rules]]
name = "queue-age"
series = "smtp.queue.oldest_seconds"   # bare name: every label set; or an exact key
warn = 900
crit = 3600
for = "2m"
title = "Outbound queue is old"
transport_sensitive = true             # also take the fallback path

[[rules]]
name = "edac-corrected"
series = "edac.ce_count"
warn = 0
change_over = "1h"                     # compare the rise over 1 h, for counters
```

Options: `op = "<"` fires below the threshold. `change_over` compares a counter's rise.
`transport_sensitive` sends crit over the fallback path too.

### Log patterns

```toml
[[patterns]]
name = "dkim-signing-failure"
unit = "forward-email-smtp"            # "kernel" for the kernel log; omit for any unit
regex = '(?i)dkim.*sign.*(fail|error)'
severity = "crit"
window = "5m"
min_count = 1
```

Built-in: `kernel-oom`, `kernel-io-error`, `app-crash`. Patterns match after redaction
and use the linear-time `regex` crate, so a hostile log line can't cause runaway matching.
Leave out `severity` for a count-only pattern: it feeds `log.pattern_count{pattern=<name>}` for
absence rules and baselines without raising signals of its own.

### Learning detectors

These need no thresholds. They learn what normal looks like on each host.

**Templates.** An in-house [Drain](https://jiemingzhu.github.io/pub/pjhe_icws2017.pdf) miner turns
redacted lines into templates by masking variable parts (`<ip>`, `<email>`, `<num>`, `<hex>`, `<*>`):

```text
connect ECONNREFUSED 10.0.0.5:27017   ┐
connect ECONNREFUSED 10.0.0.6:27017   ┘→  t_4d5b2a65  connect ECONNREFUSED <ip>:<num>
```

Each template keeps per-minute counts for an hour and hourly counts for a week. A warn-or-worse
template that has never been seen raises **new template** once the host is past its warm-up, and
holds while the lines keep coming. One whose 5-minute rate jumps past 10× its own baseline raises
**template spike**. Templates matching `crit_regex` (5xx policy and reputation rejections by default)
are crit. The ten templates that rose most are attached to every incident.

```toml
[templates]
warmup = "7d"              # learn quietly first
spike_factor = 10.0
spike_floor_per_min = 10.0
min_level = "warn"
```

**Baselines.** For any series, the median and MAD of the same hour of the week over the last four
weeks. It fires when the robust z-score stays past the limit for three one-minute checks, after a
7-day warm-up. `error-rate` is built in. A series pattern like `name{label=value}` tracks
every key carrying that label (up to 128 series).

```toml
[[baselines]]
name = "bounce-rate"
series = "smtp.bounce_rate"
z = 4.0
direction = "above"        # above | below | both
min_delta = 0.01           # ignore moves too small to matter
```

**Absence.** Silence is an alert. A series that was active and drops to zero for a whole window,
while another one shows the host is busy:

```toml
[[absence]]
name = "delivery-absence"
series = "log.pattern_count{pattern=delivered}"
window = "10m"
while_series = "log.pattern_count{pattern=inbound}"
severity = "crit"
```

**Changes.** Watched files (content hash, mode, owner), app directories (size, mtime and mode of
up to 20 000 files) and installed packages (dpkg) are compared every 5 minutes against the last
snapshot, which survives restarts. A change outside a deploy window raises a warn. Every change,
expected or not, from the last 24 hours rides along in incident context.

```toml
[changes]
files = ["/etc/postfix/main.cf"]
dirs = ["/srv/forward-email/current"]
packages = true

[limits]
deploy_window_file = "/run/forward-email/deploying"   # holds the window's end, or touch it for 30 min
```

### Series reference

| Series | Source |
|---|---|
| `cpu.used_ratio`, `mem.used_ratio`, `swap.used_ratio`, `load.{1,5,15}`, `psi.{cpu,memory,io}.{some,full}_avg60` | `/proc` |
| `disk.used_ratio{mount}`, `disk.inode_used_ratio{mount}`, `fd.used_ratio` | statvfs, `/proc` |
| `net.errors_per_s{iface}`, `net.drops_per_s{iface}`, `net.link_down{iface}` | `/proc/net/dev`, sysfs |
| `raid.degraded{md}`, `edac.{ce,ue}_count{mc}`, `hwmon.temp_c{sensor}`, `hwmon.temp_over_high{sensor}` | mdstat, sysfs |
| `smart.{health_failed,reallocated,pending,media_errors,wear_pct}{dev}`, `root_facts.age_s` | root facts |
| `systemd.unit_failed{unit}`, `systemd.restarts{unit}` | D-Bus |
| `probe.ok{check,target}`, `probe.latency_ms{…}`, `tls.expires_in_days{target}`, `tls.verify_ok{target}` | probes |
| `dnsbl.listed{ip,list}`, `clock.offset_ms_abs`, `check.error{check,target}` | checks |
| `log.lines_per_s{unit,level}`, `log.pattern_count{pattern}`, `log.templates` | log sources |
| *your names* | `[[checks.http_json]]` fields |

---

## Deploying

```mermaid
flowchart LR
    A["keygen on host"] --> B["add &lt;host&gt;.pub<br/>to brain allowlist"]
    B --> C["write + sign<br/>sentinel.toml"]
    C --> D["install unit,<br/>root-facts timer,<br/>nftables rule"]
    D --> E["2 weeks<br/>shadow mode"]
    E --> F["mode = live"]
```

1. **Keys.** `sentinel keygen --out-dir /etc/sentinel/secrets --host mx2`. Commit `mx2.pub` to the
   brain's allowlist. Make the redaction key once (`--redact-key`) and copy the same key to every host.
2. **SMTP credential.** Write the password for `sentinel+mx2@ops.<domain>` to `/etc/sentinel/secrets/smtp`
   (mode 0600). Use a separate ops domain, so alert mail never touches customer-domain reputation.
3. **Config.** Install `/etc/sentinel/sentinel.toml` with its `.minisig` and the maintainer key as
   `/etc/sentinel/minisign.pub`.
4. **Units.**
   - [`packaging/systemd/sentinel.service`](packaging/systemd/sentinel.service): the agent, fully sandboxed.
   - [`packaging/root-facts/`](packaging/root-facts/): the root oneshot + timer that writes `smartctl --json`
     (install the script as `/usr/local/libexec/sentinel-root-facts`; needs `smartmontools`).
   - [`packaging/nftables/sentinel-egress.nft`](packaging/nftables/sentinel-egress.nft): the outbound
     allowlist for the `sentinel` user.
5. **Mailbox.** Add a Sieve rule so the alias is never spam-filtered, and file `X-Sentinel-Mode: shadow` into a Shadow folder.

### Release build

Static musl binary, reproducible with a fixed `SOURCE_DATE_EPOCH`:

```sh
# On Linux:
cargo build --release --locked --target x86_64-unknown-linux-musl -p sentinel
# On macOS (ring needs a C cross-compiler): cargo install cargo-zigbuild, then
cargo zigbuild --release --locked --target x86_64-unknown-linux-musl -p sentinel
```

---

## Message format

```text
From: sentinel+mx2@ops.example          Message-ID: <01JF8Q3T…2W4X.18422@mx2>
To: alerts@ops.example                  In-Reply-To / References: the opening message
Subject: [CRIT] mx2 · Outbound deferrals to outlook.com · opened
Auto-Submitted: auto-generated
X-Sentinel-{Version,Host,Type,Severity,Fingerprint,Seq,Mode}

multipart/mixed (≤ 64 KB)
├── text/plain                          human summary, readable on a phone
├── application/vnd.sentinel+json       sentinel.json: the payload
└── application/vnd.sentinel.sig        sentinel.sig: Ed25519 over the exact bytes above
```

Message types: `incident.opened`, `incident.updated`, `incident.resolved`, `heartbeat`, `agent.status`.

<details>
<summary>Payload example</summary>

```json
{
  "v": 1,
  "type": "incident.opened",
  "agent": { "host": "mx2", "version": "0.1.0", "config": "sha256:9f1c…" },
  "seq": 18422,
  "sent_at": "2026-12-16T21:04:11Z",
  "incident": {
    "id": "01JF8Q3T7M2K9N4P6R8S0V2W4X",
    "fingerprint": "b3:7e41…",
    "severity": "crit",
    "title": "Protocol probe failing (check=smtp,target=127.0.0.1:25)",
    "opened_at": "2026-12-16T21:02:40Z",
    "signals": [
      { "detector": "rule", "key": "probe-failed:probe.ok{check=smtp,target=127.0.0.1:25}",
        "severity": "crit", "series": "probe.ok{check=smtp,target=127.0.0.1:25}",
        "value": 0.0, "expected": 0.5 }
    ],
    "samples": ["forward-email-smtp error: connect ECONNREFUSED 10.0.0.0/24#1a2b3c4d:27017"],
    "context": { "load1": 3.2, "uptime_s": 1209600 },
    "series": { "probe.ok{…}": [[1797482700, 1.0], [1797482760, 0.0]] }
  }
}
```

</details>

**Verification contract** (implemented in `sentinel-brain-stub`, required of the brain box):

1. The signature verifies under the allowlisted key for the payload's `agent.host`.
2. `sent_at` is within 1 hour of the brain's clock. Agents sign at send time, so mail that waited
   out an outage still passes.
3. `seq` has not been seen for that host, within a 4096-message window (see [Design notes](#design-notes)).
4. The payload matches the schema (unknown fields are rejected).

Failures go to Quarantine and raise a warn: they are either a bug or someone probing the alias.

---

## Security model

Sentinel runs on every mail server, so it is built to be the least interesting process on the box.

| Concern | Measure |
|---|---|
| Privilege | Dedicated `sentinel` user (journal/adm groups for reading logs). SMART comes from a separate root oneshot that only writes JSON. |
| Attack surface | No listening sockets. No command execution. Outbound allowlist via nftables. |
| Sandbox | `ProtectSystem=strict`, empty capability set, `MemoryDenyWriteExecute`, `SystemCallFilter=@system-service`, `MemoryMax=128M`, `CPUQuota=10%`. |
| Hostile log lines | Length caps, linear-time regex only, and nothing from a log line is ever used as a command, path or format string. |
| Personal data | Redacted at intake: emails → HMAC tag, client IPs → /24 or /48 + tag, tokens and passwords removed. Bodies and mailboxes are never read. |
| Forged or replayed alerts | Per-host Ed25519 keys, a key allowlist on the brain, replay window, clock-skew check. |
| Tampered config | minisign signature required; last good config kept. |
| Compromised host | It can forge only its own messages. Revoke its key and SMTP credential. |
| Supply chain | `#![forbid(unsafe_code)]`, `cargo deny` ([`deny.toml`](deny.toml)), `--locked` builds, pure-Rust TLS (rustls). |

---

## Development

```sh
cargo test                     # unit + integration tests
cargo clippy --all-targets     # lint (kept warning-free)
cargo fmt --all
cargo deny check               # licences, advisories, sources
```

The tests include end-to-end sign → MIME → verify (including tampering, wrong keys, replays and
HTTPS/mail dedup), a randomized incident-lifecycle property test (no duplicate opens, no lost
resolves, flap damping), real TLS handshakes against generated certificates, fake SMTP servers,
log rotation, and sysfs/mdstat/SMART fixtures.

**Replay fixtures.** Each directory under [`fixtures/`](fixtures) is a recorded outage with its
config and the exact incidents it must produce (`expected.txt`), checked by
`tests/replay_fixtures.rs`:

| Fixture | Must produce |
|---|---|
| `mongo-outage` | one warn: two new error templates (ECONNREFUSED, server selection), resolved after recovery |
| `delivery-stall` | one crit: delivery absence while inbound continues, resolved after recovery |
| `reputation-block` | one crit: spike of 554 policy rejections against a 4-hour baseline |
| `quiet-day` | nothing |

The current fixtures are synthetic, generated by [`fixtures/generate.py`](fixtures/generate.py).
Redacted recordings of real outages belong next to them. After an intended change in behaviour,
accept the new output and review it like any snapshot:

```sh
UPDATE_FIXTURES=1 cargo test --test replay_fixtures && git diff fixtures/
```

**Fuzzing.** [`fuzz/`](fuzz) has cargo-fuzz targets for the journal parser, app/plain lines plus
the redactor, the template miner and the MIME builder (`cargo +nightly fuzz run journal_record`).
`tests/robustness.rs` runs the same entry points on pseudo-random input in every `cargo test`.

**Budget.** `cargo test --release --test budget -- --nocapture` measures the pipeline. CI fails
below 50 000 lines/s (the storm budget: 5 000 lines/s within 10% of a core) or if template state
grows past its caps. Reference numbers on a laptop: about 220 000 lines/s on a realistic mix, and
about 29 000 lines/s when every line is a brand-new template.

### Layout

```text
crates/
  sentinel-proto/         wire format and signing, shared with the brain
  sentinel/               the agent
    src/collect/            journald, files, /proc, hardware, systemd (D-Bus)
    src/checks/             SMTP/IMAP/POP3/TLS probes, DNSBL, SNTP clock, HTTP JSON
    src/detect/             rule, pattern, template, baseline and absence detectors
    src/templates.rs        Drain template miner
    src/pipeline.rs         events + metrics → signals → incidents (shared with replay)
    src/replay.rs           `sentinel replay`
    src/incident.rs         grouping and lifecycle
    src/outbox.rs           durable, capped queue
    src/transport/          MIME + signing, SMTP/Maildir, rate caps, fallback
  sentinel-brain-stub/    verification contract + CLI
config/                   example and dev configs
fixtures/                 replay fixtures and their generator
fuzz/                     cargo-fuzz targets
packaging/                systemd, root-facts timer, nftables
```

---

## Roadmap

| Milestone | Scope | Status |
|---|---|---|
| **M0** skeleton | config + signing, journald + /proc, rules, incidents, SMTP, heartbeats, brain stub | ✅ |
| **M1** mail checks and resilience | protocol/TLS/DNSBL/clock/queue checks, systemd, SMART/EDAC/RAID/hwmon, outbox, fallback, hardening | ✅ |
| **M2** learning detectors | Drain template miner, seasonal baselines, spike / new-template / absence / change detectors, storm sampling, replay harness, fuzzing | ✅ |
| **M3** brain box live | IMAP intake, correlation across hosts, routing, ack by reply, daily digest | next |
| **M4** triage and actions | local-model triage with runbook retrieval; human-approved runbooks | |

M2 is "done" by the spec once real outage recordings replay correctly and shadow mode shows
fewer than two false pages a week. Both need production hosts. Also still to do: the daily
digest message, top processes in incident context, the disk-fill forecast rule, and a CI workflow
that runs the budget test.

---

## Design notes

Where the spec was open or loose, this is what the code does:

- **Replay window instead of a strict high-water mark.** Crit messages skip the hourly cap and can
  take the fallback path, so they can reach the brain before held warn/info messages with lower
  sequence numbers. The brain accepts any unseen sequence number within 4096 of the highest and
  rejects duplicates and anything older.
- **Signing at send time.** Sequence numbers are assigned when a message is queued, which keeps order. The
  signature and `sent_at` are added when it goes out, so the 1-hour skew check survives long outages.
- **Urgent merges.** A crit that joins an open incident, or a signal that makes it about mail
  delivery, goes out at once. Other merges wait for the 15-minute update spacing.
- **Results that arrive on their own schedule** (checks, D-Bus) are kept as gauges and written into
  the metric store on every tick until they expire, so `for = "60s"` on a 30-second check means
  "failed twice in a row", and a stalled check's last result doesn't look current forever.
- **Queue age** comes from a generic local JSON endpoint check (`[[checks.http_json]]`), which leaves
  the spec's open question (app endpoint, Redis or MongoDB) to whatever the app exposes.
- **TLS uses ring, not aws-lc-rs**, so the static musl build needs no cmake or C toolchain. rustls
  marks ring as deprecated for lacking post-quantum key exchange. That's acceptable for probes that send no secrets.
- **New-template signals hold while the template keeps appearing** (seen within 5 minutes), for
  at most 6 hours. After that it is the new normal, and spikes and baselines take over. So an
  outage's incident resolves soon after the errors stop, not a fixed time after they started.
- **Drain is bounded twice:** at most 5 000 templates (least recently seen 5% evicted when full) and
  at most 64 per parse-tree leaf, so a stream of all-new lines costs a fixed amount of work per line.
- **Baselines store 5-minute means** for 5 weeks per series (40 KB each, at most 128 series), and
  gaps while the agent was down are cleared rather than trusted.
- **Absence needs prior activity.** It never fires for a series that hasn't been non-zero since
  start, so a misspelled series name stays quiet instead of paging.
- **Known limit:** if the outbox can't be written (disk full) *and* the agent restarts, sequence
  numbers held only in memory may be reused, and the brain would reject those messages.

## License

Not yet chosen. Whether to open-source Sentinel is an open question in the spec.
