# H3: addition to the practice note, 2 January 2027

Written after the 10 practice activities and before the test asked any AI about a practice alert.
Accepted by the author. Test kit: Strikeshield-neo commit `d407b27`.
`H3-practice-note.md` (commit `9f4bda7`) is not edited. This page says what changes.

**What happened.** The 10 activities ran on 2 January. The set needs 20 attack alerts and 20
normal ones, at most 5 per activity. The normal side is enough (21). The attack side is not:

| Attack | Alerts of level 5 or more | Usable (at most 5) |
|---|---|---|
| A stolen account tries to become administrator | 12 | 5 |
| A downloaded "update" runs and installs a task | 36 | 5 |
| Someone looks for forgotten secret files | 1 | 1 |
| The web log is wiped | 1 | 1 |
| The web server is killed | 0 | 0 |
| **Total** | 50 | **12** |

**What changes.** Three attack activities are added, so 13 in all:

1. An intruder makes accounts for later use.
2. An intruder hides a task that runs every 5 minutes.
3. The website's account tries to become administrator.

They were chosen because this victim is known to raise alerts of level 5 or more for these kinds
of action. They were not chosen from any answer of Neo: the test has none yet.

**What does not change.** The 10 first activities and all their alerts stay in. Level 5 or more,
at most 5 alerts per activity, 20 attacks and 20 normal, the same random draw number, both
models, the rule that chooses between them, and every scoring rule and pass mark.

**Limit to report.** The web server killed six times raised no alert of level 5 or more, so the
practice says nothing about it. It is a miss of the detection rules, not of Neo.
