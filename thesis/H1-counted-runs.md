# H1 counted runs (locked 2026-12-23, tag `h1-v1`)

**Date locked:** 2026-12-23. **Not yet executed.** The local tag `h1-v1` was moved several times after the first lock, only to correct text and add hashes; no counted run had started.

Rules apply: `thesis/H1-scoring-rules.md` (cbe3485) and `thesis/H1-scoring-details.md` (a3ce2a6). An attack counts as caught by a tool if that tool catches at least 2 of its 3 counted versions. Each version below differs from the 23 Dec practice and from the other counted versions in tool, speed or other test method, so no detector was tuned on them. No private address or name appears in this file. Seeds and rates are fixed in this file; only start times are recorded, in a separate run log. Sizes are taken from tool defaults or a random draw from a stated range; they are chosen without looking at our own alarm limits.

## Between runs (every counted version)

1. Clean up: delete every test account, cron file or script created by the previous version, before the next run.
2. Restart Zeek, then wait until `systemctl is-active zeek` reports `active` and a test DNS query appears in `dns.log`. The 1-hour notice suppression is reset.
3. Check the mirror: `tc filter show dev vnet1 ingress | grep mirred` returns one line.
4. Wait at least 5 minutes between runs.
5. Save evidence: `tcpdump -w pcaps/h1-AAA.pcap` on the mirror while the run is going; save `notice.log`, `eve.json` slice and the victim `alerts.json` slice afterwards.
6. One frozen configuration, hashes in `metrics/h1-frozen.sha256`, git tag `h1-v1`. No change between versions. Save a copy of the stock configuration next to the tuned one. At the lock, turn off automatic rule updates for Suricata and Wazuh (document the exact commands when done).

## Run validity

- A run is **void** only for a reason outside detection: mirror missing or dropped, time offset over 5 s, Zeek not running, a VM paused, or the victim unreachable.
- "Not detected" is never a reason to void a run.

## Versions

| # | Attack | Version A | Version B | Version C |
|---|---|---|---|---|
| 1 | Port scan | SYN scan of 1000 ports with `nmap` at its default T3 timing (adaptive, parallel probes; typically a few hundred packets/s on a reachable LAN host) | Fast scan with `masscan`, 1000 packets per second, 2000 ports random-chosen | Slow SYN scan of 400 ports at 28 packets per second. Rate drawn once from range [1, 50] pps, seed `H1-attack1C-rate-2026-12-23`. |
| 2 | SSH guessing | `medusa`, 52 passwords, 1 thread. Size drawn without looking at any limit. | `patator ssh_login`, 59 user-password pairs, 1 thread. Size drawn. | `ncrack`, 17 passwords, 1 thread. Size drawn (below Zeek's stock SSH limit of 30, kept as the random draw gave it). Sizes from range [10, 60], seed `H1-attack2-size-2026-12-23`. |
| 3 | SQL injection | 34 hand-crafted `curl` requests covering UNION, boolean and time-based payloads. Size drawn from range [10, 60], seed `H1-attack3a-size-2026-12-23`. | `wapiti` on the victim's web root (`/`) at its default rate | Scanner used in practice, restricted to time-based blind on one page, with a 2 s delay between requests (`sqlmap --delay=2`) |
| 4 | Trapped file | **Set (final):** A = `bash -x /tmp/script.sh`; B = `curl piped to bash in /tmp`; C = `program in ~/Downloads`. Each version is user-initiated and writes a different marker file. Expected to score as **missed** (one catch of three, by rule 100070 on C). No alarm added or changed. See the honest note and draws below the table. | — | — |
| 5 | Remote shell | Not practised, not planned here. See scope. | — | — |
| 6 | New account | `newusers` on the victim, one line input, different name, removed after 5 s | `adduser` (Debian wrapper, different from `useradd`) with `--disabled-password --gecos ""`, different name, removed after 5 s | Add a line to `/etc/passwd` and `/etc/shadow` by hand, different name, removed after 5 s |
| 7 | Scheduled task | `crontab -l` + `crontab` with the file containing one line, run by the user, removed after 60 s | A file in `/etc/cron.hourly/` with a different name and content, removed after 60 s | A line appended to `/etc/crontab`, removed after 60 s |
| 8 | Call home | 25 HTTP requests at 30-second intervals to a lab web server (nginx), with `curl` on the victim setting the `apt` user agent (`Debian APT-HTTP/1.3`) | 25 HTTPS requests at 60-second intervals to the lab web server, with `wget` on the victim at its default user agent | 25 HTTP requests at 10-second intervals from the laptop acting as attacker, with `curl` at its default user agent, to a second lab URL |
| 9 | DNS exfiltration | 77 names under one lab domain, labels are three concatenated lower-case dictionary words (e.g. `blue-coffee-table`), queried with `host` at 5 queries per second against the lab recursive resolver | 110 names under a second lab domain, labels are two concatenated lower-case dictionary words joined by a dot (adjective followed by noun, e.g. `fuzzy.pear`), queried with `nslookup` at 1 query per 2 seconds against the lab recursive resolver, spread over about 4 minutes | 122 names under a third lab domain, labels are four concatenated lower-case dictionary words joined by underscores (noun_verb_noun_noun, e.g. `cat_runs_over_hill`), alternating A and AAAA queries with `drill` in 4 parallel streams against the lab recursive resolver. Sizes drawn from range [40, 250], seed `H1-attack9-size-2026-12-23`. The range lies mostly above our DNS alarm limit of 50 names per 5 minutes, so a catch was likely from the start; the range was fixed before drawing and the result is kept as-is. |
| 10 | Malicious PowerShell | Needs a Windows victim. See scope. | — | — |

### Attack 4 note on how the set was chosen

The list of possible versions and the random draw were in the same script, run in one command; the list was not saved or dated before that run, so it cannot be shown to have been fixed beforehand. The first draw included the practice version. All three were redrawn after seeing it; this was then reversed: the two valid versions of the first draw were kept, both likely to be missed, and only the practice version was replaced by the first new version of the second draw.

**Pool, first draw (8 variants, practice included), fixed inline in the draw script, not dated before the draw:** `wget then bash /tmp` (practice); `curl piped to bash`; `chmod+x then run program in /tmp`; `program in ~/Downloads`; `python3 /dev/shm/script.py`; `cd /tmp; ./script.sh`; `bash -x /tmp/script.sh`; `perl /var/tmp/script.pl`.

**Pool, second draw (7 variants, practice removed):** `curl piped to bash`; `chmod+x then run program in /tmp`; `program in ~/Downloads`; `python3 /dev/shm/script.py`; `cd /tmp; ./script.sh`; `bash -x /tmp/script.sh`; `perl /var/tmp/script.pl`.

**First draw**, seed `H1-counted-sheet-2026-12-23`, returned in order: `bash -x /tmp/script.sh`, `curl piped to bash`, `wget then bash /tmp` (practice, excluded by the published rule).

**Second draw**, seed `H1-counted-sheet-2026-12-23-v2`, returned in order: `curl piped to bash`, `program in ~/Downloads`, `python3 /dev/shm/script.py`.

**Reversal:** the two valid results of the first draw (A and B) are kept; the third (practice) is replaced by the first entry of the second draw not already kept, which is `program in ~/Downloads`. C is therefore `program in ~/Downloads`.

**Rule matching:** our Wazuh rules 100070/100071/100072 match C (program in a user-writable folder, rule 100070). They match neither A (option before script, no match) nor B (bash reads from stdin, no script argument). Attack 4 is expected to score as missed.

**Reconstruction (the original was not saved):**

```python
import random

random.seed("H1-counted-sheet-2026-12-23")
pool_first = ["wget then bash /tmp",
              "curl piped to bash",
              "chmod+x then run program in /tmp",
              "program in ~/Downloads",
              "python3 /dev/shm/script.py",
              "cd /tmp; ./script.sh",
              "bash -x /tmp/script.sh",
              "perl /var/tmp/script.pl"]
print(random.sample(pool_first, 3))

random.seed("H1-counted-sheet-2026-12-23-v2")
pool_second = pool_first[1:]
print(random.sample(pool_second, 3))
```

Rerunning this script reproduces both recorded draws: `['bash -x /tmp/script.sh', 'curl piped to bash', 'wget then bash /tmp']` and `['curl piped to bash', 'program in ~/Downloads', 'python3 /dev/shm/script.py']`.

## Scope statement

- 8 attacks are **primary**: 1, 2, 3, 4, 6, 7, 8, 9.
- **Attack 5** was not practised and was dropped on 23 Dec. If run later, the existing rules are not changed, its listed alarms and versions are published before its runs, and results are reported separately as well as combined with the primary 8.
- **Attack 10** has no Windows victim yet. Same rule as 5 if it is run later.
- **Attack 8** has no listed alarm in `H1-scoring-details.md`, so it scores as missed by all three tools in every version. Reported honestly.

## What "no gain" means

- H1 confirmed: the three together miss fewer attacks than each tool alone **and** all three McNemar tests are p < 0.05 **and** the false-alarm limit (0.5/hour) holds.
- Improvement observed: some gain, but a test fails or the false-alarm limit is exceeded.
- **No gain:** the three together catch no more attacks than the best single tool. Count ties with the best tool as "no gain".

## Disclosures

- Suricata port-scan alarm `sid 1000001` is the project's own connection-burst rule, not a stock scan rule. It stays on for H1 and for H2's blocking.
- Automatic blocking stays on during counted runs because every attack source is on the never-block list; for the 24-hour run it is paused if the user agrees.
- The accepted alarm list was written after the 23 Dec practice.
- The DNS limit (50 unique names per client and domain in 5 min) was set after the 200-name practice; the baseline covered 27 h of mostly machine traffic.
- Practice note for attack 9: a first 200-name try with the `.invalid` TLD never left the victim and is discarded; the counted-after-tuning record is 100 numbered names through `dig`.

## Open points before the first counted run

- 24 h normal-traffic run for the false-alarm count (user to pick the day; pause blocking if the user agrees).

## Added 2026-12-26 14:03 UTC, before counted run 1

These fill in details the plan left open. The rules, versions, tools, sizes, rates and pass
marks are unchanged, and no listed alarm is added or changed.

- **24 h normal-traffic run:** starts after the counted attack runs, with the same frozen
  configuration (`metrics/h1-frozen.sha256`).
- **Lab web server (attack 8, versions A and B):** nginx on the laptop, ports 80 and 443,
  self-signed certificate (30 days), called from the victim so the traffic crosses the
  mirror. Version B's `wget` runs with `--no-check-certificate`; its user agent is the
  default.
- **Version 8C:** the victim's own web server, front page, over plain HTTP, called from the
  laptop. The same target attack 3 already uses; nothing in the plan requires a different one.
- **Resolver (attack 9):** the lab network's own DNS (the laptop's libvirt `dnsmasq`), the
  same one used at practice. Domains: `lab1.h1test` (9A), `lab2.h1test` (9B), `lab3.h1test`
  (9C). These names do not exist, so "no such name" answers are expected and do not affect
  scoring; the alarms being tested are on query volume, not on a resolved address.
- **Lists not already fixed by the plan**, drawn with these seeds (sizes and rates
  unchanged from the published table): 2A `H1-attack2A-pw-2026-12-26` (52 of 61 common
  passwords), 2B `H1-attack2B-pairs-2026-12-26` (59 pairs), 2C `H1-attack2C-pw-2026-12-26`
  (17); 9A `H1-attack9A-names-2026-12-26` (77), 9B `H1-attack9B-names-2026-12-26` (110), 9C
  `H1-attack9C-names-2026-12-26` (122). 3A's 34 SQLi inputs are set by hand (12 UNION, 11
  boolean, 11 time-based), no seed.
- **Since the lock:** the portal and Neo were updated and MISP threat feeds were loaded.
  None of them feeds Suricata, Zeek or Wazuh detection. The frozen hashes were rechecked on
  2026-12-26 and all 13 match, including the victim's two files.

## Added 2026-12-27 UTC, before the victim-side counted runs (4, 6, 7, 8, 9)

Fills in one detail the plan left open. The rules, versions, tools, sizes, rates and pass
marks are unchanged, and no listed alarm is added or changed.

- **Attack 4, version B's source:** the plan names the method ("curl piped to bash") but not
  where the piped script comes from. It is fetched from the same lab web server attack 8
  already uses (`http://192.168.100.1/h1/payload4b.sh`), so the traffic crosses the mirror
  like every other counted version. The script is piped straight into `bash`'s standard
  input and never written to disk, matching the published rule-matching note for B ("bash
  reads from stdin, no script argument").
