# H2 acceptance rule

**H2 is confirmed if at least 38 of 40 attacks are really blocked on the test machine in under 5 seconds after the alert.**

- 40 runs: 20 SSH brute force and 20 port scans, in random order.
- A run with no block counts as a failure.
- "38 of 40" describes these runs. It does not prove a 95 % success rate in general.

## Timing of this record (2026-12-22, UTC)

- 13:58: the rule was accepted.
- After 13:58, two practice runs took 5.22 s (SSH) and 5.43 s (scan). They do not count.
- By 14:02 the 40 evaluation runs had already started.
- This file was committed after that start (see the commit date: 14:03 or later). It therefore does not prove that the rule was written before the first evaluation result.
- The original file is kept on the author's laptop.
