# Strike_Shield

### AI-augmented open-source SOC for SMEs — multi-source detection, automated response (SOAR) and secure alert triage

![Wazuh](https://img.shields.io/badge/Wazuh-SIEM-005571?logo=wazuh&logoColor=white)
![Suricata](https://img.shields.io/badge/Suricata-Network%20IDS-FF6600)
![Zeek](https://img.shields.io/badge/Zeek-Network%20Analysis-1A1A1A?logo=zeek&logoColor=white)
![MISP](https://img.shields.io/badge/MISP-Threat%20Intel-EE3424)
![DFIR--IRIS](https://img.shields.io/badge/DFIR--IRIS-Case%20Management-6A0DAD)
![Shuffle](https://img.shields.io/badge/Shuffle-SOAR-0FA36B)
![LangGraph](https://img.shields.io/badge/LangGraph-AI%20Triage%20Agent-1C3C3C)
![Docker](https://img.shields.io/badge/Docker-Container%20Stack-2496ED?logo=docker&logoColor=white)
![License](https://img.shields.io/badge/License-MIT-lightgrey)

---

**Strike_Shield is an open-source Security Operations Center built for small and medium-sized enterprises.** It combines network and endpoint detection, threat-intelligence enrichment, automated containment and incident case management, and adds an AI triage agent (**Neo**) that qualifies enriched alerts without ever acting on the infrastructure itself.

This repository is the **SOC stack** of the project: deployment files, SOAR workflow, detection rules, active-response services and measurement tooling. It is the practical part of a Master 2 SSI thesis (PFE), *"Strike Shield : SOC open-source augmenté par l'IA pour les PME"*.

> **Research question.** To what extent does an AI triage agent, integrated into an open-source SOC, qualify alerts more accurately than a simple heuristic and faster than a human analyst, while resisting prompt-injection attempts?

---

## 1. Architecture

```
  Attacker (Caldera, Atomic Red Team, Nmap, Hydra)  +  benign traffic
                      │
                      ▼
  ┌──────────────── DETECTION ─────────────────┐
  │  Suricata (NIDS)   Wazuh (SIEM/HIDS)   Zeek │
  │        eve.json ──▶  rules  ◀── conn/dns/http│
  └──────────────────────┬──────────────────────┘
                         │ alert (rules 100001-100003)
                         ▼
               Shuffle (SOAR) workflow
          dedup ─▶ MISP lookup ─▶ IRIS case ─▶ block_webhook.py
                         │                         (containment,
                         │                          critical path)
                         ▼
             Neo — AI triage agent (LangGraph)          ◀── off the
     evidence: MISP, VirusTotal, AbuseIPDB, abuse.ch,       critical path
               Wazuh alert history                          no infra rights
     output: verdict + severity + justification ─▶ IRIS case / portal
                         │
                         ▼
          Portal — single pane of glass for the analyst
```

The AI agent is deliberately **outside the containment path**: blocking an attacker never waits for, or depends on, a language model. Neo only qualifies alerts; host isolation always requires an allow-list check and human validation.

---

## 2. Components

| Layer | Component | Role | Version / location |
|-------|-----------|------|--------------------|
| Network detection | **Suricata** | Signature-based IDS | 6.0.4, native |
| Network behaviour | **Zeek** | DNS / HTTP / connection metadata | 8.0.8, native (`/opt/zeek`) |
| Endpoint & SIEM | **Wazuh** | Log collection, correlation, custom rules | 4.14.5-rc1, single-node Docker |
| Threat intelligence | **MISP** | IOC storage and lookup | 2.5.37, Docker |
| Case management | **DFIR-IRIS** | Incident lifecycle, timeline | 2.4.29, Docker |
| SOAR | **Shuffle** | Webhook-driven playbooks | Docker |
| Containment | **`block_webhook.py`** | iptables block with allow-list and auto-unblock | systemd service, port 9999 |
| AI triage | **Neo** | LangGraph agent: evidence, verdict, justification | separate repository (`strikeshield-neo`) |
| Analyst UI | **Portal** | Single pane of glass over the whole chain | separate repository (`strikeshield-mssp-console`), run with one tenant |

Host: Ubuntu Server 22.04.5 LTS, Docker. The language model is reached through an API (OpenRouter); the agent is model-agnostic so a local model can replace it when GPU hardware is available.

---

## 3. Repository layout

| Path | Content |
|------|---------|
| `deploy/` | Compose files for Wazuh, MISP, IRIS and Shuffle, `shuffle.env`, and `.env.example` (all secrets are placeholders) |
| `configs/shuffle/` | The alert pipeline workflow (`shuffle_workflow.json`) and a host-agnostic template |
| `wazuh/local_rules.xml` | Custom Wazuh rules (MITRE-mapped) |
| `host/` | `block_webhook.py`, `dedup_service.py` and their systemd units |
| `scripts/` | `strike_up.sh`, `strike_down.sh`, `install.sh` |
| `metrics/` | Pipeline metrics collector and the raw measurements (716 executions, June–July 2026) |
| `docs/screenshots/` | Screenshots used below |

---

## 4. Measurements so far (baseline, before the formal evaluation)

716 pipeline executions recorded by `metrics/pipeline_metrics_collector.py` between 1 June and 14 July 2026 (605 of them SSH brute force, rule 100002):

| Stage | Median | 95th percentile |
|-------|--------|-----------------|
| Shuffle processing (queue + workflow) | 4.5 s | 16.9 s |
| MISP lookup | 0.5 s | 1.1 s |
| IRIS case creation | 0.2 s | 0.5 s |
| Block execution | 0.1 s | 0.2 s |
| **Total pipeline (alert → block)** | **8.3 s** | **46.9 s** |

A single timed end-to-end Hydra run (8 June 2026) gave T1 = 16.7 s (attack start → correlated alert) and T2 = 41.4 s (alert → block).

These figures are a **baseline**, not the thesis result: the block currently runs *after* the MISP lookup and the IRIS case, so containment waits for enrichment. The evaluation will move the block earlier in the playbook and re-measure T2 against the < 5 s target (H2). About 12 % of records show clock skew between containers (negative transmission times) and are excluded from the stage statistics.

---
## 5. Custom Detection Rules

All custom rules live in `local_rules.xml` on the Wazuh manager and extend the default ruleset with attack-specific correlation logic.

| Rule ID | MITRE ATT&CK | Level | Description |
|---------|--------------|-------|-------------|
| **100001** | T1046 – Network Service Discovery | 7 | Suricata alert correlation: network/port scanning activity detected |
| **100002** | T1110 – Brute Force | 9 | SSH brute force: ≥ 5 authentication failures within 60s from the same source IP (`frequency=5`, `timeframe=60`, `same_source_ip`) |
| **100003** | T1204.002 – Malicious File Execution | 12 | Execution of a known-malicious payload detected on an endpoint |
| **100050** | Telemetry (DNS visibility) | 3 | Zeek DNS query logging — supports investigation, not a standalone alert |
| **100051** | Telemetry (HTTP visibility) | 3 | Zeek HTTP request logging — supports investigation, not a standalone alert |
| **100052** | Telemetry (connection visibility) | 3 | Zeek connection (`conn.log`) logging — supports investigation, not a standalone alert |

**Frequency-rule syntax note:** `frequency` and `timeframe` are attributes of the `<rule>` tag (not child elements), and per-attacker counting requires `<if_matched_sid>` + `<same_source_ip />`:

```xml
<rule id="100002" level="9" frequency="5" timeframe="60">
  <if_matched_sid>5760</if_matched_sid>
  <same_source_ip />
  <description>SSH brute force detected (5 failed logins in 60s)</description>
  <mitre>
    <id>T1110</id>
  </mitre>
</rule>
```

---

## 6. Pipeline Steps (How an Alert Becomes a Block)

The full sequence from detection to containment, as visible in the Shuffle pipeline screenshots:

| Step | Component | What happens |
|------|-----------|-------------|
| 1 | **Suricata / Zeek / Wazuh** | Detection layer generates alert; Wazuh rule matches (e.g. rule 100002 SSH brute force) |
| 2 | **Webhook 1 (Shuffle)** | Wazuh fires an HTTP POST to the Shuffle webhook (`port 5001`); this is the bridge between SIEM and SOAR — the pipeline entry point |
| 3 | **Dedup Check** | Shuffle queries a deduplication endpoint to check if this alert was already processed; returns `"status": "duplicate"` + a count if seen before (e.g. count: 8 during a sustained attack) |
| 4 | **MISP 1** | Shuffle calls MISP (`post_restsearch_events`) to look up the source IP / indicators; enriches the alert with threat intelligence context |
| 5 | **IRIS Strike shield** | Enriched alert is pushed to DFIR-IRIS (`/alerts/add`); IRIS creates an alert record automatically (`"status": "success"`) |
| 6 | **Block IP Action** | Shuffle POSTs to the block endpoint (`port 9999`); the attacker IP is firewall-blocked unless it appears on the whitelist (see Section 9) |

> The pipeline was measured completing in **8 seconds** end-to-end (webhook received `09:08:36` → finished `09:08:44`), as shown in the Shuffle execution screenshot.

---

## 7. Custom Detection Rules — Coverage Summary

| Kill Chain Stage | Covered | Primary Control |
|-------------------|---------|-----------------|
| Reconnaissance | ✅ | Suricata scan signatures → rule 100001 |
| Weaponization | — | Out of scope (lab does not model payload crafting) |
| Delivery | ✅ | Zeek HTTP/DNS visibility (100051/100050) |
| Exploitation | ✅ | Wazuh + Suricata correlation |
| Installation | ✅ | Rule 100003 (malicious execution, T1204.002) |
| Command & Control | ✅ | Zeek conn.log + MISP IOC matching |
| Actions on Objectives | — | Not instrumented in current scenarios |
| Containment / Response | ✅ | Shuffle → `block_webhook.py` (host isolation planned, see Section 9) |

**6 / 8** Kill Chain stages have an active detection or response control, matching the headline metric above.

---

## 8. Validated Attack Scenarios

### Scenario A — Nmap + Hydra SSH Brute Force
1. Attacker runs an `nmap` scan against the target subnet → **Suricata** raises a scan alert → **Wazuh rule 100001** (T1046).
2. Attacker launches `hydra` against SSH with a credential wordlist.
3. After 5 failed logins within 60 seconds from the same IP, **Wazuh rule 100002** fires (T1110, level 9).
4. **Shuffle** is triggered via webhook, enriches the source IP through **MISP**, opens a case in **DFIR-IRIS**, and calls **`block_webhook.py`** to firewall-block the attacker IP.

### Scenario B — Malicious Payload Execution (Windows)
1. A known-malicious binary/script is executed on a monitored Windows endpoint.
2. **Wazuh** (via Sysmon/agent logs) matches **rule 100003** (T1204.002, level 12).
3. **Shuffle** enriches the file hash / process indicators via **MISP**, and creates an **IRIS** incident. *Automated host isolation is planned (whitelist + human validation); it is not implemented yet.*

### Scenario C — Multi-Target Kill Chain
1. Combined scenario: reconnaissance (Nmap) across multiple hosts, SSH brute force on one host, and payload execution on a second (Windows) host.
2. Demonstrates simultaneous correlation across **Suricata, Wazuh and Zeek** for distinct attack stages on different assets.
3. Validates that **Shuffle** can process and triage concurrent alerts, opening separate **IRIS** cases and issuing independent containment actions (`block_webhook.py` for the network attacker; host isolation is planned).

---


## 9. Active response

- **`block_webhook.py`** (port 9999) receives the attacker IP from Shuffle, checks it against an allow-list (`CRITICAL_WHITELIST`) and inserts an `iptables` DROP rule, removed automatically after a delay. Requests must carry the `X-API-Key` header; put `STRIKESHIELD_API_KEY=<random>` in `/etc/strikeshield/webhook.env` (mode 600, read by both systemd units) and never keep the default value.
- **`dedup_service.py`** (port 9998) tells the workflow whether an alert was already processed.
- **Host isolation** (planned): only for managed endpoints, only after an allow-list check **and** human validation in the portal.

Allow-listed IPs return `HTTP 422` (`"reason": "Whitelisted IP"`): the alert and the IRIS case are still produced, only the block is skipped.

---

## 10. Hypotheses (PFE fiche v4)

| | Hypothesis | Status |
|---|-----------|--------|
| **H1** | Multi-layer detection (Suricata + Wazuh + Zeek) lowers false negatives compared with each source alone, without a significant rise in false positives (statistical test). | To be measured on the evaluation set |
| **H2** | Automated response through Shuffle brings containment time **T2 under 5 s**. The AI agent stays off this critical path. | Baseline above; to be re-measured after reordering the playbook |
| **H3** | The AI agent reaches a higher **F1-score** than the heuristic "IOC present in MISP = malicious", and reduces triage time compared with manual triage. Agent parameters are frozen on a separate pilot set before evaluation. | To be measured |

**Evaluation protocol.** Reproducible attacks with MITRE Caldera and Atomic Red Team mixed with benign traffic; known ground truth for every alert (malicious / benign / to investigate); separate pilot and evaluation sets; comparison of the agent with the heuristic and with two independent, timed human analysts; precision, recall, F1, Cohen's kappa, triage time; each alert submitted N times to measure verdict variance; a prompt-injection campaign through attacker-controlled fields (user-agent, file names, commands) with and without protections.

---

## 11. Securing the AI agent

- Data is **anonymized** before any call to the external model API.
- Attacker-controlled fields reach the model only as an escaped, untrusted JSON block; outputs are **structured** and every IOC the model cites is checked against the real evidence.
- The agent has **no rights on the infrastructure**: it writes a verdict, never an action.
- If the model API is unavailable, the deterministic pipeline (detection → SOAR → containment) keeps working.

---

## 12. Quick start (lab)

> Research lab deployment, not production. Minimum 8 GB RAM (12+ recommended), 4 vCPU, Ubuntu Server 22.04.

1. Install Suricata, Zeek and the Wazuh agent on the host; point the agent at `eve.json` and the Zeek logs.
2. Clone the upstream projects into `/opt` (`wazuh-docker`, `misp-docker`, `iris-web`, `Shuffle`) and copy the matching compose file from `deploy/`.
3. Create a `.env` next to each compose file from `deploy/.env.example`.
4. Copy `wazuh/local_rules.xml` into the Wazuh manager and restart it.
5. Install `host/*.py` into `/usr/local/bin` and `host/systemd/*.service` into `/etc/systemd/system`, create `/etc/strikeshield/webhook.env` with `STRIKESHIELD_API_KEY=$(openssl rand -hex 24)` (mode 600), then `systemctl enable --now strikeshield strikeshield-dedup`.
6. Import `configs/shuffle/shuffle_workflow.template.json` into Shuffle, replace `__HOST_IP__`, the webhook ID and the API-key header, and point the Wazuh `shuffle` integration at the webhook.
7. Start everything with `scripts/strike_up.sh`.

---

## 13. Limitations

- **Lab only**: one KVM virtual machine, controlled attacker; results do not directly generalize to production scale.
- **High raw false-positive rate** (93.9 % before tuning); the figures above concern the filtered pipeline.
- **Deduplication does not gate the playbook yet**: duplicates still create IRIS alerts and block calls during a sustained attack.
- **Kill-chain coverage** is 6 of 8 stages (weaponization and actions on objectives are not instrumented).
- **Single-node** Wazuh, no high availability.
- **Neo writes its verdict to the portal today**; writing it into the IRIS case is in progress.

---

## 14. Screenshots

### Wazuh — Rule 100002 Triggered (SSH Brute Force, 1,576 hits)
![Wazuh Dashboard](docs/screenshots/wazuh_dashboard.png)

### Shuffle — Alert Pipeline Execution (FINISHED in 8s, triggered by webhook)
![Shuffle Pipeline](docs/screenshots/shuffle_pipeline.png)

### DFIR-IRIS — Automated Case Creation (SSH Brute Force T1110)
![IRIS Case](docs/screenshots/iris_case.png)

### Active Response — Block IP Action via Shuffle
![Active Response](docs/screenshots/active_response.png)

### SOAR Enrichment — Dedup Check + MISP IOC Lookup
![Host Isolation](docs/screenshots/host_isolation.png)

---

## 15. Author

**Na Ime Izat Allah Mahamadou Lawali**
Master 2 SSI (Sécurité des Systèmes d'Information) 2026

---

## 16. License

This project is licensed under the **MIT License**.
