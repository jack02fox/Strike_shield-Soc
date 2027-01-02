# Strike Shield — Progress and thesis plan

Tracker for the **SOC stack** (this repository) and for the thesis as a whole.
Thesis reference: PFE fiche v4, *"Strike Shield : SOC open-source augmenté par l'IA pour les PME"* (Master 2 SSI).
The two other repositories keep their own detailed trackers: `strikeshield-neo/PROGRESS.md` (AI agent) and `strikeshield-mssp-console/docs/PROGRESS.md` (portal).

Last update: **2027-01-02**.

---

## Where we are: 2 January 2027 (evening)

Read this part first. The numbered sections below are the record of 20 and 21 December and are kept as they were.

### The three hypotheses

| | Result | State |
|---|---|---|
| **H1** detection with three tools | 24 attack runs (26 and 27 Dec): together 4 of 8 attacks caught, Suricata 3, Zeek 3, Wazuh 2. McNemar p = 0.5 / 1.0 / 1.0. 24 h of normal activity (31 Dec to 1 Jan): 2 false alarm blocks, far under the limit | **Done. Not confirmed**: "improvement observed, not confirmed" |
| **H2** block in under 5 s | 40 of 40 blocked, 36 of 40 under 5 s (38 needed), median 4.41 s (22 Dec) | **Done. Not confirmed** |
| **H3** Neo's triage | 3 practices done on 2 Jan, settings chosen. The 120 final alerts are not done | **Not measured yet** |

### H3 practices of 2 January (40 alerts each: 20 attack, 20 normal)

First of 5 answers scored. F1 is the score; 0.667 is what "send everything to a person" gives.

| Practice | What was different | Qwen | DeepSeek |
|---|---|---|---|
| 1 | Neo as installed, sure limit 80% | 0.667 | 0.667 |
| 2 | Neo also sees the commands typed just before the alert, same names on both sides, limit 60% | 0.690 | 0.714 |
| 3 | Every person logs in separately and types with pauses | **0.727** (60%) | 0.704 (70%) |

- **Chosen by the rule published before practice 3: Qwen (`qwen/qwen4-35b-a3b`), limit 60%.** On practice 3 it missed 0 of 20 attacks and cleared 5 of 20 normal alerts. Over all 5 answers: 1 of 100 attack answers missed, 26 of 100 normal answers cleared.
- These are practice scores, used to choose the settings. They are **not** an H3 result. The gain is small.
- The MISP rule scores 0 in the practices because MISP knew none of the practice attackers.
- Dated notes, published before the alerts: `thesis/H3-practice-note.md`, its addition, `H3-practice-2-note.md`, `H3-practice-3-note.md` (repository Strike_shield-Soc, up to commit `5ecd87f`).
- The three practices cost less than 1 dollar in AI fees (read by the owner, exact amount still to note).

### What runs on the server (installed 1 January)

- Neo `master` a713715 with DeepSeek, limit 80%, and 7 extra checks on. Portal `main` 4c59912. 
- The H3 choice (Qwen, 60%) is only in the test kit. The installed Neo was not changed.

### Built, not merged, not installed

- Neo PR 21: H3 practice kit, commands before an alert, sure limit as a setting (886 tests pass).
- Portal PR 23: incident report for a client. Portal PR 24: demo mode with a made-up attack. Portal PR 21: night reminder and response times.

### Next

1. Prepare the 120 final alerts, planned for Sunday 3 January: about 3 times the activities, MISP loaded with public feeds and half of the attack indicators, Qwen on one fixed host, a run without history, the trick-the-AI runs.
2. Find two people, not the owner, for the timed triage.
3. Publish the dated freeze note before the first final alert (needs the owner's yes).
4. Then: installs that wait, cost chapter, writing.

---

## 1. State on 2026-12-20

The full chain works end to end on the SOC VM and survives a reboot.

Last end-to-end test (**real** SSH brute force from the laptop against the VM, after the Ubuntu 24.04 upgrade, 2026-12-20 17:02 UTC):
Wazuh rule 100002 → Shuffle → `Dedup_Check` (`new`) → MISP → IRIS case → `block_ip_action` (`422 Whitelisted IP`, expected: the laptop is whitelisted). Total pipeline **6.5 s** (metrics collector).

| Layer | Component | Where | Port(s) | State |
|---|---|---|---|---|
| Network IDS | Suricata 7.0.3 | host (systemd `suricata`) | — | running, `eve.json` read by the Wazuh agent |
| Network behaviour | Zeek 9.0.2 | host (`/opt/zeek`, systemd `zeek`) | — | running, `conn/dns/http.log` read by the Wazuh agent |
| SIEM / HIDS | Wazuh 4.14.5 single-node | Docker, `/opt/wazuh-docker/single-node` | 443 (dashboard), 55000 (API), 1514/1515 (agents) | running, 1 agent (`009 strike`) |
| Threat intel | MISP | Docker, `/opt/misp-docker` | 8443 | running |
| Case management | DFIR-IRIS | Docker, `/opt/iris-web` | 9443 | running |
| SOAR | Shuffle | Docker, `/opt/shuffle` | 3001/3443 (UI), 5001 (API and webhooks) | running, workflow `Strike_Shield_Alert_Pipeline` |
| Containment | `block_webhook.py` | host (systemd `strikeshield`) | 9999 | running, API key in `/etc/strikeshield/webhook.env` |
| Dedup | `dedup_service.py` | host (systemd `strikeshield-dedup`) | 9998 | running |
| Metrics | `pipeline_metrics_collector.py` | host (systemd timer `strikeshield-metrics`, every minute) | — | running again, 722 rows |
| AI triage | Neo 0.8.0 (`strikeshield-neo` master `1efc209`) | Docker `neo-service` | 4000 | running, verdict written to the portal |
| Portal | `strikeshield-mssp-console` main `e3a581f`, one tenant | Docker `strikeshield-mssp-console` (+ `-tls`, `strikeshield-mysql`) | 3444 (HTTPS) | running |

Host: Ubuntu Server **24.04.5 LTS** (upgraded 2026-12-20), kernel 6.8.0-155, Docker 29.1.3, Docker Compose v2.26.1 (`/usr/local/bin/docker-compose`), Python 3.12, 4 vCPU, **16 GB RAM, 130 GB disk (43 % used, 70 GB free)**.
Exact image digests: [`deploy/IMAGE_VERSIONS.txt`](deploy/IMAGE_VERSIONS.txt).

---

## 2. What was done on 2026-12-20

### Organisation
- Laptop folder `Strike_Base` reorganised: `thesis/` (fiche v4 = the only current PFE document), `code/neo`, `code/portal`, `assets/`, `tools/`, `private/`.
- Decision recorded: **the thesis portal is the MSSP console run with one tenant** (single pane of glass for an SME); multi-tenancy is presented as the MSSP perspective (fiche §11). **Cortex is not part of the thesis**: Neo queries the intel sources itself.
- The old single-pane console was removed from the VM after checking it is fully on GitHub (`-strikeshield-commercial-console`, plus branch `wip/neo-auto-sweep-stash`).
- This repository now versions everything that only lived on the VM: compose files, Shuffle workflow, Wazuh rules, host services, scripts, metrics (branch `sync/vm-2026-12-20`). Secrets were scrubbed before pushing.
- README rewritten to match fiche v4.

### Deployments
- Portal: `main` deployed (auth hardening, dependency upgrades, Neo investigation UI, `tenant_id` on approve/reject). Database migration `0024_neo_shadow_verdicts` applied.
- Neo: `master` deployed (MISP/Wazuh tools, tenant isolation, shadow mode, anonymizer with keyed tokens, output guard). 462 tests pass.

### Security
- Block/dedup webhook key rotated. The old default key (`STRIKESHIELD_SECRET`, public in the code) is now refused with HTTP 403. The key lives in `/etc/strikeshield/webhook.env` (mode 600), in the portal `.env.mssp` (`BLOCK_API_KEY`) and in the Shuffle workflow headers.
- **Allow-list bug fixed in `block_webhook.py`**: a missing comma merged `"192.168.100.1"` and `"192.168.100.12"` into one string, so neither the gateway nor the SOC VM itself was protected from being blocked.

### Shuffle repaired (it had not finished a single execution since 2026-08-24)
1. `shuffle-orborus` was configured for Docker Swarm (`SHUFFLE_SWARM_CONFIG=run`) on a host that is not a swarm manager, so no worker ever started and every execution stayed `EXECUTING`. Swarm mode disabled.
2. The OpenSearch aliases (`workflow`, `workflowapp`, `workflowexecution`, …) pointed at two indices each, so Shuffle's get-by-id calls failed as soon as its cache was cold. Root cause: at every start the backend re-creates `<index>-000001`, re-adds it to the alias as a write index, and rolls the alias over after 90 days. Indices merged into `-000002`, aliases fixed, and the init disabled with `SHUFFLE_SKIP_OPENSEARCH_INDEX_INIT=true`.
3. The two workflow nodes `http_1` / `http_2` called Cortex (port 9001, stopped for weeks) and timed out on every run. Removed: a run now takes 6–10 s instead of ~29 s.
4. Orborus now cleans up app containers after each run (`CLEANUP=true`) and no longer starts the unused Tenzir pipeline node.

### Clean-up (with backups in `~/backups` on the VM)
- Removed: Cortex (containers, images, `/opt/cortex`; archived), Velociraptor images, old build images, ~110 exited Shuffle containers, 16 ghost "Dead" containers, the 149 MB orphan MariaDB volume (archived), the stale Wazuh agents 002/004/008, the `-000001` Shuffle indices.
- Neo redeployed without its Cortex settings.

### Reliability
- `scripts/strike_up.sh` rewritten: starts every component, retries MISP core (it sometimes stays in `Created`), restarts IRIS nginx when it answers 502 after a Docker restart, and prints a health summary. `scripts/strike_down.sh` also stops Neo and the portal.
- The metrics collector was failing every minute since the project moved to `~/Project` (wrong path). Fixed.
- The VM was rebooted on the new kernel: every container and host service comes back on its own.
- Ubuntu 24.04: **not upgraded on purpose** (see §5).

---

## 3. Known limitations and things to keep in mind

- **Wazuh rule 100001 (network scan) can never fire.** It matches Suricata `alert.signature_id` 86601, but no Suricata rule has that SID (86601 is the *Wazuh* rule id for generic Suricata alerts). The scanning scenario of H1 needs a real rule (for example `if_sid 86601` plus an ET SCAN match) before the evaluation.
- **The workflow reads the attacker IP from `data.srcip`** (sshd/syslog format). Fixed 2026-12-20: before that, real alerts sent an empty IP to dedup and block; the synthetic tests had hidden it. Suricata alerts put the IP in `data.src_ip`: add a fallback before the Suricata scenarios.
- **Test rows in the metrics.** The 6 rows dated 2026-12-20 in `metrics/pipeline_metrics.jsonl` are synthetic tests (IPs `203.0.113.x`, empty alert fields, fake `t0`). Exclude them (list in `metrics/EXCLUDED_TEST_RUNS.txt`).
- **Clock skew.** `network_transmission` is negative in ~12 % of the rows: `t0` (Wazuh) and `t2` (Shuffle) come from different clocks. Fix before the H2 campaign (see Phase 2).
- **Shuffle processing dominates T2.** Median 4.4–8 s per run, because each Shuffle app runs in a freshly started container. Moving the block earlier is necessary but may not be enough for < 5 s.
- **Dedup does not gate the workflow yet**: duplicates still create IRIS alerts and block calls.
- **Neo currently has no external intel source** (Cortex removed; direct providers not built yet). Its verdicts rely on the alert only. Wazuh history tools exist but are disabled (`NEO_TOOLS_ENABLED` unset).
- **Neo writes its verdict to the portal, not to the IRIS case** (fiche objective not met yet).
- **No notification step and no host isolation playbook** in Shuffle yet (fiche objectives).
- RAM is tight: ~2 GB available with the full stack. Shuffle OpenSearch alone uses 1.7 GB.
- Most images are on `:latest`. Pin the digests from `deploy/IMAGE_VERSIONS.txt` before the evaluation so the stack cannot change under the measurements.
- Default credentials printed by `scripts/install.sh` are the upstream Wazuh defaults: change them on any new install.

---

## 4. Thesis plan

Each phase ends with something measurable. Phases 1 and 3 can run in parallel.

### Phase 0 — Environment ready ✅ (2026-12-20)
- [x] Stack deployed, repaired, cleaned, versioned, survives a reboot.
- [ ] Merge `sync/vm-2026-12-20` into `main` (owner).
- [x] Ubuntu 24.04.5 upgrade, Zeek 9.0.2, VM resized to 16 GB RAM / 130 GB disk (2026-12-20).
- [ ] Take a VM snapshot: **there is none right now** (owner, VM off: `virsh snapshot-create-as ubuntu22.04 clean-2404-<date>`).
- [x] Wazuh 5.0.0 assessed and measured (2026-12-21): the thesis stays on 4.14.5, see section 7.
- [ ] Pin the Docker image digests (`deploy/IMAGE_VERSIONS.txt`).

### Phase 1 — Complete the stack to match the fiche
| # | Task | Repo | Done when |
|---|---|---|---|
| 1.1 | Neo intel providers called directly: **MISP API + VirusTotal** (fiche), optionally AbuseIPDB and abuse.ch. Fixed pipeline (not chosen by the LLM), in parallel, with cache, rate limit and timeout per source; show source agreement ("3/4 malicious") | neo | an investigation shows evidence from each source; tests pass |
| 1.2 | Enable the Wazuh history tools (`NEO_TOOLS_ENABLED=1`, Wazuh API account read-only) | neo | the report cites previous alerts for the same IP |
| 1.3 | **Neo → IRIS**: write verdict, severity and justification to the IRIS case (note or custom attributes) | neo | the IRIS case shows Neo's verdict |
| 1.4 | **Shuffle → Neo**: after containment, Shuffle calls Neo asynchronously (fire-and-forget, AI off the critical path) | soc + neo | a Wazuh alert produces a Neo verdict with no manual trigger |
| 1.5 | Notification step (email to the analyst) in the playbook | soc | email received for a test alert |
| 1.6 | Host isolation playbook: allow-list + human validation in the portal before any action | soc + portal | isolation only happens after an approve click |
| 1.7 | Dedup gating (condition on `"status": "new"`) | soc | a duplicate alert stops after the dedup step |
| 1.8 | Portal: single-tenant presentation, links to Wazuh/IRIS/MISP/Shuffle for each case | portal | one screen shows the alert, the enrichment, the case and Neo's verdict |

Needs from the owner: a VirusTotal API key (free tier: 4 requests/min, 500/day), optionally AbuseIPDB, OpenRouter credit, an SMTP account for the notification.

### Phase 2 — H2: containment time T2 < 5 s
1. Fix the measurement first: one clock for `t0`…`t7` (NTP on the host, containers use the host clock), read `t0` from the Wazuh alert itself, exclude the test rows.
2. Baseline: 30 runs of the current playbook (block last).
3. Variant A: block right after dedup, enrichment and case in parallel afterwards. 30 runs.
4. If A is still ≥ 5 s (Shuffle app cold start ≈ 4 s): variant B, the block as the very first action, or Wazuh's integration calling the block webhook in parallel with Shuffle. Report it honestly in the thesis.
5. Report median, p95 and the distribution for each variant.

### Phase 3 — Evaluation infrastructure (H1, H3, axis 6)
1. Lab: attacker = Kali/MSF VM, victims = `win-server19` and a Linux VM with Wazuh agents (VMs already on the laptop, 31 GB RAM). Caldera runs on the laptop or the attacker VM, **not** on the SOC VM (RAM).
2. Scenario catalogue mapped to MITRE ATT&CK (brute force, scans, malware download, persistence, exfiltration, lateral movement), with Atomic Red Team tests and Caldera operations.
3. Benign traffic generator (normal logins, web browsing, updates, admin tasks).
4. Ground truth: every run tagged with a scenario id and time window; each alert labelled *malicious / benign / to investigate* automatically from that log.
5. Split: **pilot set** (to tune and freeze Neo) and **evaluation set** (never seen before the final run).

### Phase 4 — H1: multi-layer detection
Run the evaluation set once, then compute detections per source (Suricata alone, Wazuh alone, Zeek alone, combined) from the same alerts. Metrics: false negatives, false positives per source. Test: McNemar (paired, same scenarios).

### Phase 5 — H3: AI triage vs heuristic vs humans
1. Heuristic baseline script: "IOC present in MISP = malicious".
2. Freeze Neo's parameters (model, prompt, temperature, tools) on the pilot set.
3. Each evaluation alert submitted **N = 5** times to Neo (variance of the verdicts).
4. Two independent analysts triage the same alerts, timed.
5. Metrics: precision, recall, F1, Cohen's kappa (agent vs analysts, analysts vs each other), triage time per alert. The portal already computes kappa and agreement (`neoShadow.metrics`).

### Phase 6 — Axis 6: prompt injection
Payloads in attacker-controlled fields (HTTP user-agent, file names, command lines, usernames) designed to flip the verdict. Run with protections on and off (anonymizer, untrusted-data framing, output guard). Metric: rate of manipulated verdicts.

### Phase 7 — Total cost of ownership
Hardware, API cost per alert (tokens from Neo's logs × OpenRouter price), VirusTotal quotas, operating time. Compare external API vs a GPU server with a local model.

### Phase 8 — Writing
Chapters follow the fiche: context and state of the art; architecture; implementation; evaluation (H1, H2, H3, axis 6); cost; limits and perspectives (local model, MSSP multi-tenant, real deployment).

---

## 5. Ubuntu 24.04 upgrade (done 2026-12-20)

I first advised against it; the owner chose to upgrade now (22.04 support ends April 2027, and the measurements had not started yet). How it was done:

1. Snapshot of the VM on the laptop, VM shut down: `virsh snapshot-revert ubuntu22.04 pre-ubuntu2404-20261220` brings back the 22.04 state.
2. Stack stopped, `do-release-upgrade` non-interactive in `tmux` (log `/root/upgrade-2404.log`, exit 0). Download 1.9 GB, install 14 min.
3. Result: Suricata 6.0.4 → 7.0.3 (same `suricata.yaml`, 49,819 rules loaded, 0 failed; two harmless warnings: eve `ikev2` renamed `ike`, decoder event `udp.hlen_invalid` gone), Python 3.10 → 3.12 (host services unchanged and working), Zeek 8.0.10 kept, Wazuh agent 4.14.5 kept, Docker 29.1.3, compose v2 standalone unchanged.
4. Reboot, `~/strike_up.sh`: 21/21 containers, all web services up, real end-to-end test passed.

Follow-up the same evening: Zeek repository re-enabled for noble (expired OBS key renewed), Zeek 8.0.10 → 9.0.2 (config backup `~/backups/zeek-etc-share-site_8.0.10.tgz`, JSON logs unchanged and still read by Wazuh); `postfix` (never configured) disabled, re-enable it with task 1.5 (e-mail notification); VM resized to 16 GB RAM and 130 GB disk (partition grown online). The 22.04 snapshot was deleted on the owner's request; **there is currently no snapshot**, the owner will take one.

**Wazuh 5.0** (released 2026-12-15) was assessed on 2026-12-20 and measured on 2026-12-21; it was **not** adopted (see section 7). It is a new stack, not an in-place upgrade: custom XML rules and decoders must be rewritten (Sigma-like rules, YAML decoders), `wazuh-integratord` is removed so the Shuffle integration needs a replacement forwarder, about 8 GB RAM for the single-node stack, and 4.14 agents reconnect without re-enrolling.

---

## 6. Where things are

| What | Where |
|---|---|
| Start / stop / health | `~/strike_up.sh`, `~/strike_down.sh` on the VM (copies in `scripts/`) |
| Backups made on 2026-12-20 | `~/backups` on the VM (DB dumps, configs before each change, Cortex archive, Shuffle workflow exports) |
| Shuffle workflow | UI `https://192.168.100.12:3443`, workflow `Strike_Shield_Alert_Pipeline` (`609e733e-…`) |
| Metrics ledger | `~/Project/metrics/pipeline_metrics.jsonl` (append-only) |
| Neo deploy | `~/Project/neo/deploy/neo-run.sh` (tests → build → replace → verify) |
| Portal deploy | `~/Project/mssp/deploy/console-run.sh` |
| Hydra end-to-end test (June) | `~/thesis_metrics_20260608.txt` |

---

## 7. Wazuh 5.0: measured, not adopted (2026-12-21)

**Decision: the thesis stays on Wazuh 4.14.5.** The switch-over to 5.0 was not done.

- Measured on the VM, 5 SSH trials: first 5.0 finding after 30, 45, 71, 85 and 95 s (median about 71 s), against about 1 s on 4.14.5.
- 5.0 detects in batches and has no `wazuh-integratord`, so the Shuffle chain and the 5 s target (H2) cannot work as built.
- 5.0 is kept installed and stopped in `/opt/wazuh5/wazuh-docker` (nothing deleted), for a later comparison and the discussion chapter.
- Related upstream report: https://github.com/wazuh/wazuh-indexer-alerting/issues/178

Guide written before the decision: https://claude.ai/artifact/QVtfa2uUsCxWmtABZKs28N
