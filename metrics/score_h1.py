#!/usr/bin/env python3
"""Score the 24 H1 counted runs against the published, frozen rules.

Inputs (root of /mnt/project-files): alerts-24runs.tar.gz (extracted once),
PER-RUN-COUNTS.txt, h1-run-log.md, EXCLUDED_TEST_RUNS.txt.
Accepted alarms come from Strike_shield-Soc thesis/H1-scoring-details.md and
H1-alarm-numbers.md (published before any counted run; not touched here).

Rule 1 (caught): the accepted alarm fires on the right machine between the
run's start and 2 minutes after its end. The extraction already sliced each
tool's log to [start-10s, end+180s] per run (see h1_alerts/README.txt), so
"this run's tag has a matching accepted alarm" already implies the timing
rule; no separate timestamp check is required here.
Rule 2 (Wazuh alone): victim's own logs only -> agent.id == "010" filters out
alerts forwarded through Wazuh from Suricata/Zeek on the SOC host (agent 009).
Rule 4 (versions): an attack counts as caught by a tool if >=2 of its 3
counted versions are caught by that tool.
"""
import json, math


def exact_mcnemar_p(k, n):
    """Exact two-sided McNemar (sign-test) p-value for min(b,c)=k of n discordant pairs."""
    if n == 0:
        return float("nan")
    tail = sum(math.comb(n, i) for i in range(0, k + 1)) * (0.5 ** n)
    p = min(1.0, 2 * tail)
    return p

# Raw alert slices (wazuh-alerts-24runs.jsonl, suricata-alerts-24runs.jsonl,
# zeek-notice-24runs.jsonl) are NOT published in this repo: they come from
# alerts-24runs.tar.gz, kept with the rest of the H1 evidence (see
# metrics/h1-frozen.sha256 and SHA256SUMS.txt for the manifests). Point this
# at wherever that tarball was extracted to re-run the score.
import os
ALERT_DIR = os.environ.get("H1_ALERT_DIR", "/tmp/h1_alerts")

WAZUH_IDS = {
    1: set(),                                   # none accepted; 100001 only fires on agent 009 (forwarded Suricata), excluded by rule 2
    2: {"2502", "5712", "5758", "5763", "40111", "100002"},
    3: {"31103", "31106", "31152", "31164", "31171", "100004"},
    4: {"100070", "100071", "100072"},
    6: {"5902"},
    7: {"2832", "2833", "554"},
    8: set(),
    9: set(),
}
SURI_SIDS = {1: {1000001}, 2: {2001219, 2003068}, 3: {2008538, 2006446, 2017808}}
SURI_TEXT = {1: "ET SCAN", 2: "ET SCAN SSH", 3: "SQL"}
ZEEK_NOTES = {
    1: {"Scan::Port_Scan"},
    2: {"SSH::Password_Guessing"},
    3: {"HTTP::SQL_Injection_Attacker", "HTTP::SQL_Injection_Victim"},
    9: {"StrikeShieldDNS::Many_Subdomains"},
}

RUNS = {
    1: ["1A", "1B", "1C"], 2: ["2A", "2B", "2C"], 3: ["3A", "3B", "3C"],
    4: ["4A", "4B", "4C"], 6: ["6A", "6B", "6C"], 7: ["7A", "7B", "7C"],
    8: ["8A", "8B", "8C"], 9: ["9A", "9B", "9C"],
}
NAMES = {1: "Port scan", 2: "Password guessing", 3: "SQL injection",
         4: "Trapped file", 6: "New account", 7: "Scheduled task",
         8: "Call home (C2)", 9: "DNS data theft"}


def load(fname):
    rows = []
    with open(f"{ALERT_DIR}/{fname}") as f:
        for line in f:
            line = line.strip()
            if line:
                rows.append(json.loads(line))
    return rows


def wazuh_hit(rows, attack, run):
    ids = WAZUH_IDS[attack]
    if not ids:
        return False
    for d in rows:
        if d.get("_run") != run:
            continue
        if d["agent"]["id"] != "010":          # rule 2: victim's own logs only
            continue
        if d["rule"]["id"] in ids:
            return True
    return False


def suri_hit(rows, attack, run):
    if attack not in SURI_SIDS:
        return False
    sids = SURI_SIDS[attack]
    text = SURI_TEXT.get(attack, "")
    for d in rows:
        if d.get("_run") != run:
            continue
        a = d["alert"]
        if a["signature_id"] in sids or text in a["signature"]:
            return True
    return False


def zeek_hit(rows, attack, run):
    notes = ZEEK_NOTES.get(attack, set())
    if not notes:
        return False
    for d in rows:
        if d.get("_run") == run and d.get("note") in notes:
            return True
    return False


def main():
    wz = load("wazuh-alerts-24runs.jsonl")
    su = load("suricata-alerts-24runs.jsonl")
    ze = load("zeek-notice-24runs.jsonl")

    per_run = {}
    for attack, runs in RUNS.items():
        for run in runs:
            per_run[run] = {
                "Wazuh": wazuh_hit(wz, attack, run),
                "Suricata": suri_hit(su, attack, run),
                "Zeek": zeek_hit(ze, attack, run),
            }
            per_run[run]["Union"] = any(per_run[run].values())

    per_attack = {}
    for attack, runs in RUNS.items():
        row = {}
        for tool in ("Suricata", "Wazuh", "Zeek", "Union"):
            n_caught = sum(1 for r in runs if per_run[r][tool])
            row[tool] = n_caught >= 2   # rule 4: 2-of-3
        per_attack[attack] = row

    print("## Per-run detail (tool: hit/miss)\n")
    print("| Run | Suricata | Wazuh | Zeek | Union |")
    print("|---|---|---|---|---|")
    for attack, runs in RUNS.items():
        for r in runs:
            v = per_run[r]
            print(f"| {r} | {'HIT' if v['Suricata'] else 'miss'} | "
                  f"{'HIT' if v['Wazuh'] else 'miss'} | "
                  f"{'HIT' if v['Zeek'] else 'miss'} | "
                  f"{'HIT' if v['Union'] else 'miss'} |")

    print("\n## Per-attack result (2-of-3 versions caught)\n")
    print("| Attack | Suricata | Wazuh | Zeek | Union |")
    print("|---|---|---|---|---|")
    for attack in RUNS:
        row = per_attack[attack]
        print(f"| {attack} {NAMES[attack]} | "
              f"{'CAUGHT' if row['Suricata'] else 'missed'} | "
              f"{'CAUGHT' if row['Wazuh'] else 'missed'} | "
              f"{'CAUGHT' if row['Zeek'] else 'missed'} | "
              f"{'CAUGHT' if row['Union'] else 'missed'} |")

    print("\n## McNemar (exact, two-sided): Union vs each tool alone\n")
    for tool in ("Suricata", "Wazuh", "Zeek"):
        b = c = 0  # b = tool missed, union caught; c = tool caught, union missed
        for attack in RUNS:
            u = per_attack[attack]["Union"]
            t = per_attack[attack][tool]
            if u and not t:
                b += 1
            elif t and not u:
                c += 1
        n = b + c
        if n:
            p = exact_mcnemar_p(min(b, c), n)
            print(f"- Union vs {tool}: union-only={b}, {tool}-only={c}, "
                  f"n(discordant)={n}, exact McNemar p={p:.4f}")
        else:
            print(f"- Union vs {tool}: no discordant pairs (b=c=0), test undefined (p=1)")


if __name__ == "__main__":
    main()
