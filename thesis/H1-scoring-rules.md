# H1 scoring rules

Accepted by the author on 2026-12-23 (09:24 UTC), before any counted H1 run.
Already existing on that date: practice runs of the port scan and SSH password guessing
(they do not count), and two trial Zeek notice rules (port scan, SSH guessing) that the
real test will not use: it starts from Zeek's official scripts.

## Question (H1)

Do Suricata, Wazuh and Zeek together miss fewer attacks than each one alone,
without a significant rise in false alarms?

## Rules

1. **Caught:** the right alarm, on the right machine, raised between the start of
   the attack and 2 minutes after it ends.
2. **Wazuh alone:** only alerts from the victim's own logs. Nothing Wazuh received
   from Suricata or Zeek.
3. **False alarms:** over 24 hours of normal activity, the three tools together may
   add at most 0.5 false alarms per hour compared with each tool alone.
4. **Versions:** an attack counts as caught if at least 2 of its 3 test versions
   are caught.

Each tool is scored from its own log. The 2 minutes and the 0.5 per hour are the
author's own choices, not taken from a standard.

## Protocol

- Attacks: port scan, password guessing, SQL injection, trapped file (on Linux: the
  user runs a downloaded script), remote command line, new hidden account, hidden
  scheduled task, call home (C2), data theft through DNS, malicious PowerShell
  (on Windows, later).
- One practice version per attack, then 3 counted versions that use other tools or
  speeds. Caldera and Atomic Red Team are used where they fit.
- Results with each tool as delivered and after tuning are both reported.
- The statistical test is run and reported whatever it shows.

## Still to be fixed before the first counted run

- The list of accepted alarms for each attack and tool.
- How one false alarm is counted (for example, repeats of the same alarm).
- The exact statistical test.
