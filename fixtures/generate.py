#!/usr/bin/env python3
"""Generate the synthetic replay fixtures (deterministic).

Each fixture directory holds:
  config.toml    the config to replay with
  fixture.toml   replay options: warm (bool), tail ("1h")
  journal.json   `journalctl --output=json` lines to replay
  train.json     optional: lines to learn from first, output discarded
  expected.txt   the incidents Sentinel must send, one line per message
                 (written by `UPDATE_FIXTURES=1 cargo test --test replay_fixtures`)

These are synthetic stand-ins shaped like real outages. Recorded, redacted
logs from real incidents should be added alongside them.

    python3 fixtures/generate.py
"""
import json
import os
import random

HERE = os.path.dirname(os.path.abspath(__file__))
T0 = 1764547200  # 2025-12-01T00:00:00Z

BASE_CONFIG = """host = "mx-replay"

[transport.maildir]
path = "/nonexistent"
from = "sentinel@replay.invalid"
to = "alerts@replay.invalid"
"""


def rec(ts, unit, msg, prio=6, ident=None):
    r = {"__REALTIME_TIMESTAMP": str(int(ts * 1_000_000)), "PRIORITY": str(prio)}
    if ident:
        r["SYSLOG_IDENTIFIER"] = ident
    else:
        r["_SYSTEMD_UNIT"] = unit + ".service"
    r["MESSAGE"] = msg
    return r


def pino(level, msg, **kw):
    d = {"level": level, "msg": msg}
    d.update(kw)
    return json.dumps(d, separators=(",", ":"))


def write(name, files):
    d = os.path.join(HERE, name)
    os.makedirs(d, exist_ok=True)
    for fname, content in files.items():
        with open(os.path.join(d, fname), "w") as f:
            if isinstance(content, list):
                content.sort(key=lambda r: int(r["__REALTIME_TIMESTAMP"]))
                for r in content:
                    f.write(json.dumps(r, separators=(",", ":")) + "\n")
            else:
                f.write(content)


def rid(rng):
    return "%016x" % rng.getrandbits(64)


def app_noise(rng, start, end, every=3.0):
    """Normal traffic from a Node SMTP app."""
    out = []
    t = start
    while t < end:
        k = rng.random()
        if k < 0.6:
            m = pino(30, "message accepted", id=rid(rng))
        elif k < 0.9:
            m = pino(30, "connection closed after %d commands" % rng.randint(3, 40))
        else:
            m = pino(40, "slow query took %dms on collection emails" % rng.randint(200, 900))
        out.append(rec(t, "forward-email-smtp", m, 6))
        t += rng.uniform(0.5, 2 * every)
    return out


def mongo_outage():
    """MongoDB goes away for 10 minutes: never-seen error templates appear."""
    rng = random.Random(1)
    start, outage, back, end = T0, T0 + 3600, T0 + 4200, T0 + 6000
    train = app_noise(rng, start - 3 * 3600, start)
    lines = app_noise(rng, start, end)
    t = outage
    while t < back:
        ip = "10.0.0.%d" % rng.randint(5, 7)
        lines.append(rec(t, "forward-email-smtp", pino(50, "send failed", err={
            "code": "ECONNREFUSED", "message": "connect ECONNREFUSED %s:27017" % ip}), 3))
        if rng.random() < 0.2:
            lines.append(rec(t + 1, "forward-email-smtp", pino(
                50, "MongoServerSelectionError: Server selection timed out after 30000 ms"), 3))
        t += rng.uniform(1, 5)
    write("mongo-outage", {
        "config.toml": BASE_CONFIG,
        "fixture.toml": 'warm = true\ntail = "1h"\n',
        "train.json": train,
        "journal.json": lines,
    })


def delivery_stall():
    """Outbound delivery stops for 25 minutes while inbound mail keeps coming."""
    rng = random.Random(2)
    start, stall, back, end = T0, T0 + 2400, T0 + 3900, T0 + 5700
    lines = []
    t = start
    while t < end:
        if not (stall <= t < back):
            lines.append(rec(t, None, "%s: to=<user%d@example.net>, relay=mx.example.net[198.51.100.%d]:25, delay=0.4, status=sent (250 2.0.0 OK)"
                             % (rid(rng)[:10].upper(), rng.randint(1, 999), rng.randint(1, 250)), 6, ident="postfix/smtp"))
        else:
            if rng.random() < 0.3:
                lines.append(rec(t, None, "%s: to=<user%d@example.net>, delay=%d, status=deferred (connect to mx.example.net[198.51.100.7]:25: Connection timed out)"
                                 % (rid(rng)[:10].upper(), rng.randint(1, 999), rng.randint(30, 900)), 4, ident="postfix/smtp"))
        lines.append(rec(t + 3, None, "connect from unknown[203.0.113.%d]" % rng.randint(1, 250), 6, ident="postfix/smtpd"))
        t += rng.uniform(5, 12)
    cfg = BASE_CONFIG + """
[[patterns]]
name = "delivered"
regex = 'status=sent'
unit = "postfix/smtp"

[[patterns]]
name = "inbound"
regex = '^connect from '
unit = "postfix/smtpd"

[[absence]]
name = "delivery-absence"
series = "log.pattern_count{pattern=delivered}"
window = "10m"
while_series = "log.pattern_count{pattern=inbound}"
severity = "crit"
title = "No deliveries while mail keeps arriving"
transport_sensitive = true
"""
    write("delivery-stall", {
        "config.toml": cfg,
        "fixture.toml": 'warm = false\ntail = "1h"\n',
        "journal.json": lines,
    })


def reputation_block():
    """Policy rejections that were rare jump to 40 a minute: a crit template spike."""
    rng = random.Random(3)

    def traffic(start, end, reject_every, burst=None):
        out = []
        t = start
        while t < end:
            out.append(rec(t, None, "%s: to=<user%d@example.org>, relay=mx.example.org[192.0.2.%d]:25, status=sent (250 ok)"
                           % (rid(rng)[:10].upper(), rng.randint(1, 999), rng.randint(1, 250)), 6, ident="postfix/smtp"))
            t += rng.uniform(20, 40)
        t = start
        while t < end:
            rate = reject_every
            if burst and burst[0] <= t < burst[1]:
                rate = 1.5
            out.append(rec(t, None, "%s: to=<user%d@outlook.com>, status=bounced (host outlook-com.olc.protection.outlook.com[52.101.%d.%d] said: 554 5.7.1 Service unavailable; Client host blocked using Spamhaus; reputation)"
                           % (rid(rng)[:10].upper(), rng.randint(1, 999), rng.randint(0, 255), rng.randint(0, 255)), 4, ident="postfix/smtp"))
            t += rng.uniform(0.5 * rate, 1.5 * rate)
        return out

    train = traffic(T0, T0 + 4 * 3600, 600)
    s = T0 + 4 * 3600
    journal = traffic(s, s + 4500, 600, burst=(s + 1800, s + 2700))
    cfg = BASE_CONFIG + """
[templates]
spike_warmup = "2h"
"""
    write("reputation-block", {
        "config.toml": cfg,
        "fixture.toml": 'warm = false\ntail = "1h"\n',
        "train.json": train,
        "journal.json": journal,
    })


def quiet_day():
    """Ordinary traffic with known warnings and variable ids: nothing may fire."""
    rng = random.Random(4)
    train = app_noise(rng, T0, T0 + 2 * 3600)
    journal = app_noise(rng, T0 + 2 * 3600, T0 + 4 * 3600)
    for t in range(T0, T0 + 4 * 3600, 900):
        r = rec(t + 7, "forward-email-smtp", pino(40, "rate limit exceeded", user="alice%d@example.com" % rng.randint(1, 9)), 4)
        (train if t < T0 + 2 * 3600 else journal).append(r)
    write("quiet-day", {
        "config.toml": BASE_CONFIG,
        "fixture.toml": 'warm = true\ntail = "30m"\n',
        "train.json": train,
        "journal.json": journal,
    })


if __name__ == "__main__":
    mongo_outage()
    delivery_stall()
    reputation_block()
    quiet_day()
