# H1 24-hour false-alarm run (one continuous run)

This is the remaining H1 number: rule 3, ≤0.5 extra false alarms/hour for
the union vs. each tool alone, over 24 hours of normal activity
(`H1-scoring-rules.md`, `H1-scoring-details.md` §2).

The project owner has said yes to both pausing auto-block for this run and
to publishing this note before the run starts (2026-12-31).

**Update, 2026-12-31 (before the run starts):** the project owner was free
earlier than expected and the team was in place sooner, so the start moved
twice: first to 15:00 Africa/Niamey (14:00 UTC), then to **as soon as the
pre-start checks pass, from 13:00 UTC today** — the run starts whenever that
actually is, and lasts 24 hours from the actual start recorded in the run
log, not from any of these planned times. Nothing else in this note
changes.

## Plan

- One continuous 24-hour run, not split into blocks, always lasting exactly
  24 hours regardless of when it actually starts.
- Planned start: **Thursday 31 December 2026 16:00 Africa/Niamey (15:00
  UTC)**. The VMs are shut down for transport and started again at the run
  location, so the actual start may move by up to one hour from the plan;
  the actual start time, taken from the run log, is what's used for
  scoring, not the planned time.
- The victim and SOC run as VMs on the laptop itself. Traffic comes from two
  scripts, run together for the same 24 hours:
  - `h1-normal-day-victim-v3.sh` on the victim VM — DNS, page loads,
    `apt-get update`, file download/copy, routine admin checks, and a small
    backup/rotation job.
  - `h1-normal-day-ssh-v3.sh` on the laptop, logging in to the victim over
    SSH so the traffic crosses the mirror — mostly successful key-based
    logins, with an occasional single mistyped password before the real
    login.
  - Both scripts pace faster in local daytime (06:00-22:00) and give night
    its own, different mix (see `h1-normal-day-why-v2.md`'s v3 addendum for
    exactly what changes and why).
- **The laptop stays in one fixed location for the full 24 hours** (internet
  access there is not assured). The victim and SOC VMs run locally on the
  laptop, so general internet access is never required for the run to
  continue. The scripts don't decide internet reachability once at the
  start: they re-check it periodically (every 5 minutes) and adjust what
  they do accordingly.
- **Scripts are fixed before the run starts.** Their SHA-256 hashes, to be
  matched exactly against what actually runs:
  - `h1-normal-day-victim-v3.sh`: `a03981b68df8a707f4c19b8dd870938d643d29087e28a9569314cd4b14790b36`
  - `h1-normal-day-ssh-v3.sh`: `b1792fe5fa091c497d765e98d3b724403fe45eef1b6c8ddcc56171cc0cbc38eb`

## Counting method (quoted from `H1-scoring-details.md` §2, unchanged)

> - 24 hours of normal activity, with no attack.
> - Only alarms from the list above are counted. [the accepted-alarm list in
>   §1 of the same file / `H1-alarm-numbers.md`]
> - The day is cut into 5-minute blocks. A block with one or more alarms is
>   one false alarm.
> - For the three tools together, a block counts if any of them raised an
>   alarm.
> - Limit: at most 12 more blocks than each tool alone (0.5 per hour).
> - The total number of raw alerts is also reported.

So: 288 five-minute blocks over the 24 hours. A block is a false alarm for a
tool only if it contains an alarm from the accepted list (`H1-alarm-numbers.md`)
— nothing else counts, whatever else fires. The union's false-alarm block
count must not exceed each tool-alone count by more than 12.

## Preparation made on 31 December 2026, before the run

- The SOC login account used by the launcher was added to the `docker`
  group, so it can read the Wazuh manager's hash without needing root
  itself (the `docker exec` step in the hash check runs as this account).
- The victim's `analyst` account was given passwordless sudo for exactly
  two commands: `sha256sum` (for the hash checks) and `apt-get update -qq`
  (for the script's own routine-update action) — nothing broader.
- Two trials of the launcher and both v3 scripts ran on the real laptop
  before the window opens, to prove `check`/`start`/`finish` work end to
  end. **Neither trial counts** toward the false-alarm number.
  - The first trial: Wazuh brought back up from its existing data volumes
    after a reboot, all 13 frozen hashes matched before and after, the
    victim-to-SOC sensor link proved with real packets, and auto-block
    pausing and coming back proved on the real SOC.
  - The launcher's `finish` step was then fixed to also stop the
    victim-side script, and to refuse finishing before the full 24 hours
    unless an explicit `--early` flag is given (so an accidental early tap
    can't cut the run short — it touches nothing and says so). Launcher
    hash: `fa745477b56959944ba8c9a17a3e2a1d2833663f7df7841e57374efb4fbd7b74`.
  - A second, restart trial: both VMs were shut down and started again (as
    they will be for the real run, after transport), Wazuh, the sensor
    link, and the victim's web server all came back, the run continued
    through a cut of the laptop's internet, `finish --early` worked, and
    auto-block came back active. A helper script re-establishes the
    victim's web server and the sensor link after each VM restart, then
    all checks run again before the real window opens.

## Pre-start checks (same day, before 16:00)

- All 13 frozen hashes (`metrics/h1-frozen.sha256`) still match.
- The victim-to-SOC sensor link still carrying traffic; clocks agree
  across laptop, victim, SOC (≤5s skew); disk has headroom, including
  enough free space on the SOC for a full 24h packet capture.
- MISP feed import paused (no `fetchFeed` running) for the duration.
- The SOC stays exactly as it is for the full 24 hours: no console, portal,
  or Neo install happens during the run, and none is scheduled across it.
- The launcher now refuses to start (not just warns) if: the mirror hasn't
  been confirmed by hand that run (`MIRROR_CONFIRMED=1`), the SOC login
  isn't set up (capture can't run without it), or the SOC capture/victim
  script/laptop script don't each confirm they're actually running a couple
  of seconds after being started. Everything launched runs detached
  (`setsid`/`nohup`, stdin closed) so closing the terminal that started it
  can't kill it.

## Void conditions (outcome-independent, decided from logs/preconditions
only, same principle as the counted runs)

A run is void and must be restarted fresh (not resumed) if, before looking at
any alarm output:
- Any of the 13 hashes changed partway through (config drift).
- The mirror, a sensor, or either script died and needed a manual restart.
- The victim or SOC VM stopped, or the laptop lost power, slept, or
  suspended, for any stretch — there is no published rule for resuming a
  partial run, so an interruption voids it; restart the full 24 hours from
  the top.
- The packet capture on the SOC stopped running partway through (checked at
  finish, not just assumed from the start command succeeding).
- Note: the laptop having no internet, or losing/gaining it partway through,
  is expected and does **not** void the run — only the laptop/VMs themselves
  staying up matters, and the scripts handle a changing internet state on
  their own (re-checked every 5 minutes, see "Plan" above).

## Auto-block pause

Auto-block is paused for this run (yes given 2026-12-31, separate from the
yes to run it at all): the SOC still sees and records every alarm, but
doesn't cut anyone off for 90 seconds over something that isn't a real
attack, which would otherwise disturb the normal activity being measured.
The launcher pauses it (`systemctl stop strikeshield` on the SOC VM) at
start with `--pause-auto-block`, and `finish` turns it back on and checks it
came back. It's also turned back on if `start` fails partway through, or if
the run is stopped early for any reason — the SOC is never left without
auto-block because of a half-finished run.

## Limitation to disclose in the thesis

- The 24-hour traffic is scripted and synthetic (two generated scripts), not
  a full day of several real people's varied use. Say so plainly next to the
  false-alarm number, same as `h1-normal-day-why-v2.md` already states.
- Whether the run had internet access for all, part, or none of the 24
  hours is recorded in the run log (checked every 5 minutes) and must be
  reported alongside the false-alarm number — if internet was absent for
  some or all of it, public-site visits and `apt-get update` were skipped or
  reduced for that stretch, so the activity measured is lab-only normal
  activity for that time.
