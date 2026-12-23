# H1 scoring details (addition to H1-scoring-rules.md)

Accepted by the author on 2026-12-23 (13:24 UTC), before any counted H1 run.
H1-scoring-rules.md is unchanged.

## What already existed on that date

- Practice runs (not counted) of attacks 1, 2, 3, 4, 6, 7, 8 and 9. Attack 5 had not been
  practised and attack 10 needs a Windows victim. This list was written after seeing them.
- Tuning already made: a local Suricata port scan rule (sid 1000001), Suricata
  EXTERNAL_NET set to any, Zeek's official scan.zeek (v6.0.0) added with one small fix,
  a lower Zeek SSH password guessing limit (10), Wazuh real-time file monitoring of the
  cron folder.
- Changes still pending for attacks 4 and 9.

## 1. Which alarms count

An alarm counts only if it names the malicious behaviour or object, not the tool used or
the lab's own server.

| Attack | Suricata | Wazuh (victim) | Zeek |
|---|---|---|---|
| 1 Port scan | ET SCAN port scan rules; local sid 1000001 | none unless a rule names a scan | Scan::Port_Scan |
| 2 Password guessing | ET SCAN SSH brute force rules | 2502, 5712, 5758, 5763, 40111; local 100002 | SSH::Password_Guessing |
| 3 SQL injection | ET SQL injection rules | 31103, 31106, 31152, 31164, 31171 | HTTP::SQL_Injection_Attacker, HTTP::SQL_Injection_Victim |
| 6 New account | none | 5902 | none |
| 7 Scheduled task | none | 2832, 2833; 554 only for a file in a cron folder | none |
| 4, 5, 8, 9, 10 | only a rule that names the behaviour, added by number before the freeze | same | same |

The exact Suricata rule numbers are copied from the practice logs and added before the
freeze. Local, added and changed rules count only in the "after tuning" results. Alarms
about the curl user agent or the test web server do not count.

## 2. How one false alarm is counted

- 24 hours of normal activity, with no attack.
- Only alarms from the list above are counted.
- The day is cut into 5-minute blocks. A block with one or more alarms is one false alarm.
- For the three tools together, a block counts if any of them raised an alarm.
- Limit: at most 12 more blocks than each tool alone (0.5 per hour).
- The total number of raw alerts is also reported.

## 3. Statistical test

- Exact McNemar test, two-sided, three times: the three tools together against Suricata,
  against Wazuh, and against Zeek.
- One attack is one case, caught if 2 of its 3 versions are caught. An attack that was not
  run is left out and reported.
- All three comparisons must give p < 0.05. All are required, so no correction for
  multiple tests is applied.
- The combination cannot miss what one tool catches, so this needs at least 6 extra
  attacks in each comparison (p = 0.031; with 5, p = 0.063).

| Result | Conclusion |
|---|---|
| All three tests pass and false alarms are within the limit | H1 confirmed |
| Some gain, but a test fails or false alarms exceed the limit | Improvement observed, H1 not confirmed |
| No gain | No improvement observed |
