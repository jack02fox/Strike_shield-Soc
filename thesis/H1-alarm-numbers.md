# H1 alarm numbers (addition to H1-scoring-details.md)

Accepted by the author on 2026-12-23 (13:36 UTC), before any counted H1 run.
It only adds exact rule numbers. Nothing already published is changed or removed.

## What already existed on that date

Practice runs (not counted) after tuning. Together the three tools caught attacks
1, 2, 3, 4, 6, 7 and 9 (7 of 8 practised). Wazuh alone caught 2, 3, 4, 6 and 7;
Suricata 1, 2 and 3; Zeek 1, 3 and 9. Attack 8 was missed by all. Attacks 5 and 10 had
not been practised. The numbers below were chosen after seeing these runs.

## Alarms per attack

| Attack | Alarms added to the list |
|---|---|
| 1 Port scan | Suricata 1000001 (local connection burst rule: 20 SYNs from one source in 5 s, any ports; no ET scan rule fired in 6 practice scans). Zeek Scan::Port_Scan (Zeek's v6.0.0 script, added with one small fix). |
| 2 Password guessing | Suricata 2001219, 2003068 (after EXTERNAL_NET=any). Wazuh and Zeek as already listed; Zeek at its stock limit of 30. |
| 3 SQL injection | Suricata 2008538, 2006446, 2017808 (after EXTERNAL_NET=any). Wazuh as already listed, plus local 100004 (child of 31103, 31106, 31164, 31171). Zeek as already listed, limit lowered to 10 (no request was flagged among 1,440 normal requests, a small sample). |
| 4 Trapped file | Wazuh local 100070 (a program located in a user-writable folder), 100071 (an interpreter given a full path there), 100072 (an interpreter given a relative path from there). Only 100071 fired in practice; 100070 and 100072 were checked with sample logs only. Known gap: with options before the script name (for example `bash -x x.sh`) none of them match. |
| 9 DNS data theft | Zeek StrikeShieldDNS::Many_Subdomains (local, limit 50 names; the most seen in 323 five-minute windows of normal traffic was 9; the attack's size was known). In practice it fired 19 s after the first of 100 names. |
| 6, 7 | As already listed. |
| 5, 8, 10 | No added alarm yet. |

## Seen in practice and not counted

Wazuh 5760, 5503, 2501, 5551, 5901. Suricata 2009714, 2009815, 2049400, 2034567,
2034636, 2002825.

## Counted versions

- They use other tools or speeds than practice, and another naming style where names
  matter (published protocol).
- For attack 9 they send queries to an explicit DNS server whose traffic Zeek can see.
- All counted versions are written down before the rules are frozen. They are not chosen
  to fit or to avoid the rules.
