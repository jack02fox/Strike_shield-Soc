# H1 scores — all 24 counted runs (2026-12-27)

Scored strictly from the frozen, published rules (`H1-scoring-rules.md` `cbe3485`,
`H1-scoring-details.md` `a3ce2a6`, `H1-alarm-numbers.md` `c931ba9`,
`H1-counted-runs.md` `ce1510f`). No rule changed. Script:
[`score_h1.py`](metrics/score_h1.py), run against
`/mnt/project-files/alerts-24runs.tar.gz` (sha256 `caf502eb…`, matches).

## Validity, settled from logs/timestamps before scoring

- Attack 9's 3 counted runs started 14:26:00 / 14:36:20 / 14:50:10 UTC
  (77 / 110 / 122 queries, 0 failed, confirmed against the extracted slice
  timestamps). The earlier 9A (11:41:31) stays **void** — correction applied:
  its queries timed out against a dead DNS resolver on the laptop, not
  NXDOMAIN as first written.
- Disclosed around that window, all before attack 9 ran: the resolver fix on
  the laptop; the victim's `resolv.conf` changed by mistake 13:32–13:36 UTC
  and restored; the portal install ending ~13:56 UTC. All 13 frozen hashes
  matched afterwards — no rule/sensor file affected.
- Slice check: the extracted file has exactly one tag per run id (no
  duplicates), and its timestamps confirm the counted attempt in each case —
  4C slice starts 12:34:02 (the rerun, not the voided 09:31:10 try), 6A
  starts 09:41:16 (the only 6A), 9A/9B/9C start ~14:26–14:50 (the new runs,
  not the voided 11:41 one). No run has an empty slice across all three
  tools, so no slice is missing — zero-count cells (e.g. 6A's Suricata/Zeek)
  are real misses, not a sliced-out gap.

## Per-run detail

| Run | Suricata | Wazuh (victim only) | Zeek | Union |
|---|---|---|---|---|
| 1A | HIT | miss | HIT | HIT |
| 1B | HIT | miss | HIT | HIT |
| 1C | HIT | miss | HIT | HIT |
| 2A | HIT | HIT | miss | HIT |
| 2B | HIT | HIT | miss | HIT |
| 2C | HIT | HIT | miss | HIT |
| 3A | HIT | HIT | HIT | HIT |
| 3B | miss | miss | miss | miss |
| 3C | HIT | HIT | HIT | HIT |
| 4A | miss | miss | miss | miss |
| 4B | miss | miss | miss | miss |
| 4C | miss | HIT (100071) | miss | HIT |
| 6A | miss | miss | miss | miss |
| 6B | miss | HIT (5902) | miss | HIT |
| 6C | miss | miss | miss | miss |
| 7A | miss | HIT (2832/554) | miss | HIT |
| 7B | miss | miss | miss | miss |
| 7C | miss | miss | miss | miss |
| 8A | miss | miss | miss | miss |
| 8B | miss | miss | miss | miss |
| 8C | miss | miss | miss | miss |
| 9A | miss | miss | HIT | HIT |
| 9B | miss | miss | HIT | HIT |
| 9C | miss | miss | HIT | HIT |

Wazuh's local 100001 (attack 1) and the `86601 "Suricata: Alert…"` entries
(attacks 4, 7) fire on agent 009 (the SOC host), carrying Suricata's own
alert forwarded through Wazuh — excluded from "Wazuh alone" per rule 2
("nothing Wazuh received from Suricata or Zeek"). Attack 8 has no accepted
alarm on any tool yet (per `H1-alarm-numbers.md`), so it is scored a miss by
definition, same as practice.

## Per-attack result (caught = ≥2 of 3 versions)

| Attack | Suricata | Wazuh | Zeek | Union |
|---|---|---|---|---|
| 1 Port scan | CAUGHT | missed | CAUGHT | CAUGHT |
| 2 Password guessing | CAUGHT | CAUGHT | missed | CAUGHT |
| 3 SQL injection | CAUGHT | CAUGHT | CAUGHT | CAUGHT |
| 4 Trapped file | missed | missed (1/3, 4C only) | missed | missed |
| 6 New account | missed | missed (1/3, 6B only) | missed | missed |
| 7 Scheduled task | missed | missed (1/3, 7A only) | missed | missed |
| 8 Call home (C2) | missed | missed | missed | missed |
| 9 DNS data theft | missed | missed | CAUGHT | CAUGHT |

8 of the 8 primary attacks were run (5 and 10 are out of scope for today,
per the plan). Attacks 4, 6, 7 each had exactly one of three counted
versions caught by Wazuh — below the 2-of-3 bar, so each still counts as
missed, same outcome as in practice for 4 but a change from practice for 6
and 7 (both caught 2-of-3-equivalent in practice; the counted versions use
different tools/speeds, as the rules intended).

## McNemar (exact, two-sided, Union vs each tool alone)

- Union vs Suricata: union-only = 1 (attack 9), Suricata-only = 0, n = 1, **p = 1.0000**
- Union vs Wazuh: union-only = 2 (attacks 1, 9), Wazuh-only = 0, n = 2, **p = 0.5000**
- Union vs Zeek: union-only = 1 (attack 2), Zeek-only = 0, n = 1, **p = 1.0000**

All three need p < 0.05; none does. Per `H1-scoring-details.md`, at least 6
extra attacks per comparison are needed to even reach p = 0.031 with 8
cases — here the union gains only 1–2.

## What H1 can and can't claim right now

- **The union never does worse than any single tool** on these 8 attacks,
  and gains attack 9 over Suricata+Wazuh and attack 1 over Wazuh and
  attack 2 over Zeek — a real, observed advantage, not invented.
- **It is not statistically significant**: all three McNemar tests fail
  (p ≥ 0.5), far short of the required threshold even before the 24-hour
  false-alarm run is weighed in.
- Per the project's own standing rule, a failed McNemar test is final on its
  own: **H1 is not confirmed**, whatever the 24-hour false-alarm run later
  shows. The correct, honest wording for the thesis is **"improvement
  observed, H1 not confirmed"** — never "proved" or "confirmed".
- The false-alarm/hour limit (rule 3) has not been measured yet (24-hour run
  not run). That is a separate, still-open number — it cannot rescue the
  McNemar result either way.
- Attacks 5 (safety-filtered) and 10 (needs a Windows victim) remain outside
  today's 8 — not run, not scored, reported separately as always planned.
