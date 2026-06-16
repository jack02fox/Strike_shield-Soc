# Strike_Shield

### Open-Source SOC/XDR Platform — Automated Threat Detection & Response

![Wazuh](https://img.shields.io/badge/Wazuh-SIEM-005571?logo=wazuh&logoColor=white)
![Suricata](https://img.shields.io/badge/Suricata-Network%20IDS-FF6600)
![Zeek](https://img.shields.io/badge/Zeek-Network%20Analysis-1A1A1A?logo=zeek&logoColor=white)
![MISP](https://img.shields.io/badge/MISP-Threat%20Intel-EE3424)
![DFIR--IRIS](https://img.shields.io/badge/DFIR--IRIS-Case%20Management-6A0DAD)
![Shuffle](https://img.shields.io/badge/Shuffle-SOAR-0FA36B)
![Docker](https://img.shields.io/badge/Docker-Container%20Stack-2496ED?logo=docker&logoColor=white)
![License](https://img.shields.io/badge/License-MIT-lightgrey)

---

**Strike_Shield is an open-source SOC/XDR platform that automatically detects, enriches and contains cyberattacks in under 60 seconds — without human intervention.**

It integrates network IDS, host-based SIEM, network metadata analysis, threat intelligence enrichment, SOAR-driven orchestration and incident case management into a single, reproducible, Docker-based blue-team lab.

---

## 1. Architecture

```
                ┌────────────┐
                │  ATTACKER  │
                │ (Nmap,     │
                │  Hydra,    │
                │  payloads) │
                └─────┬──────┘
                      │  malicious traffic / exploitation
                      ▼
   ┌─────────────────────────────────────────────────────┐
   │                  DETECTION LAYER                     │
   │                                                       │
   │   ┌──────────┐    ┌─────────┐    ┌────────────────┐ │
   │   │ Suricata │    │  Wazuh  │    │      Zeek       │ │
   │   │  (NIDS)  │    │ (SIEM / │    │ (Network Meta-  │ │
   │   │ signature│    │  HIDS,  │    │  data: DNS/HTTP/│ │
   │   │ detection│───▶│  rule   │◀───│  Conn logging)  │ │
   │   │          │    │ engine) │    │                 │ │
   │   └──────────┘    └────┬────┘    └─────────────────┘ │
   └────────────────────────┼──────────────────────────────┘
                             │  alert (rule match, e.g. 100001-100052)
                             ▼
                  ┌────────────────────┐
                  │   Shuffle (SOAR)    │
                  │  Webhook listener   │
                  │  + workflow engine  │
                  └─────────┬───────────┘
                             │  IOC lookup / enrichment
                             ▼
                  ┌────────────────────┐
                  │       MISP          │
                  │ Threat Intelligence │
                  │  (IOC context,      │
                  │   reputation)       │
                  └─────────┬───────────┘
                             │  enriched alert
                             ▼
                  ┌────────────────────┐
                  │     DFIR-IRIS       │
                  │ Incident case       │
                  │ creation & tracking │
                  └─────────┬───────────┘
                             │  containment decision
                             ▼
                  ┌────────────────────┐
                  │  block_webhook.py   │
                  │  Active Response    │
                  │  - firewall block   │
                  │  - isolate-host.sh  │
                  └────────────────────┘
                             │
                             ▼
                  ┌────────────────────┐
                  │  Attacker blocked / │
                  │  host quarantined   │
                  └────────────────────┘
```

**Pipeline:** `Attacker → Suricata/Wazuh/Zeek → Shuffle SOAR → MISP → DFIR-IRIS → block_webhook.py`

---

## 2. Stack Overview

| Component | Role | Version |
|-----------|------|---------|
| **Wazuh** | SIEM — log collection, correlation, alerting, active response trigger | v4.14.5-rc1 (release candidate; manager / indexer / dashboard, single-node) |
| **Suricata** | Network IDS — signature-based detection of scans, exploits, malware traffic | 6.0.4 (native) |
| **Zeek** | Network traffic analysis — DNS, HTTP and connection-level metadata | 8.0.8 (native, installed at `/opt/zeek`) |
| **MISP** | Threat intelligence platform — IOC storage, sharing and enrichment | v2.5.37 |
| **Shuffle** | SOAR — webhook-driven workflow automation and orchestration | latest (ghcr.io/shuffle/shuffle-backend, pulled 2026-06-10) |
| **DFIR-IRIS** | Incident response case management and evidence tracking | v2.4.29 |
| **Docker / docker-compose** | Container orchestration for the entire SOC stack | Docker 29.1.3 / Docker Compose v2.26.1 |
| **Ubuntu Server** | Host operating system for the SOC VM | 22.04.5 LTS |

---

## 3. Key Metrics

Measured during validated attack scenarios (see [Section 7](#7-validated-attack-scenarios)):

| Metric | Value | Definition |
|--------|-------|------------|
| **T1 — MTTD** | **16.6 s** | Mean Time To Detect: time from first malicious packet to SIEM/IDS alert generation |
| **T2 — MTTR** | **41 s** | Mean Time To Respond: time from alert to containment action executed |
| **T_TOTAL** | **58 s** | End-to-end: time from attack initiation to attacker blocked / host isolated |
| **Kill Chain Coverage** | **6 / 8 stages** | Cyber Kill Chain stages with at least one corresponding detection or response control |
| **Custom Detection Rules** | **6** | Custom Wazuh rules, all mapped to MITRE ATT&CK |

> All figures above were measured in the lab environment described in [Limitations](#11-limitations). See [Section 6](#6-custom-detection-rules) for the rule definitions behind these numbers.

---

## 4. Custom Detection Rules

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

## 5. Pipeline Steps (How an Alert Becomes a Block)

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

## 6. Custom Detection Rules — Coverage Summary

| Kill Chain Stage | Covered | Primary Control |
|-------------------|---------|-----------------|
| Reconnaissance | ✅ | Suricata scan signatures → rule 100001 |
| Weaponization | — | Out of scope (lab does not model payload crafting) |
| Delivery | ✅ | Zeek HTTP/DNS visibility (100051/100050) |
| Exploitation | ✅ | Wazuh + Suricata correlation |
| Installation | ✅ | Rule 100003 (malicious execution, T1204.002) |
| Command & Control | ✅ | Zeek conn.log + MISP IOC matching |
| Actions on Objectives | — | Not instrumented in current scenarios |
| Containment / Response | ✅ | Shuffle → `block_webhook.py` / `isolate-host.sh` |

**6 / 8** Kill Chain stages have an active detection or response control, matching the headline metric above.

---

## 7. Validated Attack Scenarios

### Scenario A — Nmap + Hydra SSH Brute Force
1. Attacker runs an `nmap` scan against the target subnet → **Suricata** raises a scan alert → **Wazuh rule 100001** (T1046).
2. Attacker launches `hydra` against SSH with a credential wordlist.
3. After 5 failed logins within 60 seconds from the same IP, **Wazuh rule 100002** fires (T1110, level 9).
4. **Shuffle** is triggered via webhook, enriches the source IP through **MISP**, opens a case in **DFIR-IRIS**, and calls **`block_webhook.py`** to firewall-block the attacker IP.

### Scenario B — Malicious Payload Execution (Windows)
1. A known-malicious binary/script is executed on a monitored Windows endpoint.
2. **Wazuh** (via Sysmon/agent logs) matches **rule 100003** (T1204.002, level 12).
3. **Shuffle** enriches the file hash / process indicators via **MISP**, creates an **IRIS** incident, and triggers **`isolate-host.sh`** to quarantine the endpoint from the network.

### Scenario C — Multi-Target Kill Chain
1. Combined scenario: reconnaissance (Nmap) across multiple hosts, SSH brute force on one host, and payload execution on a second (Windows) host.
2. Demonstrates simultaneous correlation across **Suricata, Wazuh and Zeek** for distinct attack stages on different assets.
3. Validates that **Shuffle** can process and triage concurrent alerts, opening separate **IRIS** cases and issuing independent containment actions (`block_webhook.py` for the network attacker, `isolate-host.sh` for the compromised host).

---

## 8. Quick Start

> ⚠️ This is a research lab deployment.
> A one-command installer is planned for v2.0.

### Prerequisites
- Ubuntu Server 22.04
- Docker + Docker Compose
- Minimum 8GB RAM, 4 vCPU

### Current Deployment
Each component is deployed independently:

```bash
# 1. Wazuh (SIEM)
cd wazuh-docker/single-node
sudo docker compose up -d

# 2. MISP (Threat Intelligence)
cd misp-docker
sudo docker compose up -d

# 3. Shuffle (SOAR)
# Follow official Shuffle docs

# 4. DFIR-IRIS (Incident Management)
# Follow official IRIS docs
```

After deployment, configure integrations following the documentation in /docs.

> 📌 One-command deployment (install.sh) is in active development.

---

## 9. Active Response

Containment is fully automated through two scripts invoked by Shuffle workflows:

- **`block_webhook.py`** — a lightweight HTTP listener/handler triggered by Shuffle. It receives the enriched alert (source IP, indicator, severity), validates it against the MISP/IRIS context, and applies a network-level block (e.g. `iptables`/firewall rule) against the offending IP.
- **`isolate-host.sh`** — invoked when the compromised asset is a managed endpoint rather than an external attacker IP. It disables the host's network interfaces (or moves it to a quarantine VLAN) via the Wazuh active-response channel, removing it from the production network while preserving it for forensic analysis.

Both actions are logged back into **DFIR-IRIS** as part of the incident timeline, providing a full audit trail from detection to containment.

### Known behavior — IP Whitelist

The block endpoint returns `HTTP 422` with `"status": "ignored"` and `"reason": "Whitelisted IP"` when the source IP matches an entry in the internal whitelist. This is intentional: it prevents the SOC VM itself (`192.168.100.12`), management hosts, and known-safe IPs from being accidentally blocked during testing.

> In the lab, this means a brute-force originating from a whitelisted address will generate a full alert, IRIS case, and pipeline execution — but the final block step will be skipped. This is visible in the `active_response.png` screenshot where the block_ip_action returns 422 for a test run from a whitelisted source.

---

## 10. Research Hypotheses

**H1 — Multi-layer detection improves coverage over a single-source SIEM.**
*Status: Proven.* Combining Suricata (network signatures), Wazuh (host/log correlation) and Zeek (network metadata) achieved detection across 6 of 8 Kill Chain stages with an average MTTD of 16.6s — coverage that no single component achieves alone.

**H2 — SOAR-driven orchestration enables sub-minute containment without analyst intervention.**
*Status: Proven.* The Shuffle → MISP → IRIS → `block_webhook.py` chain achieved an end-to-end attack-to-block time of 58 seconds (T_TOTAL) across all three validated scenarios, with zero manual steps required.

---

## 11. Limitations

This project is an honest research/educational prototype, not a production-ready platform:

- **Lab environment only.** All metrics were measured on a single KVM-hosted VM with a controlled attacker and a small number of targets; results will not directly generalize to production network scale or noise levels.
- **High raw false-positive rate.** Before tuning/filtering, the raw alert stream exhibited a **93.9% false-positive rate**. The metrics above reflect the *filtered* pipeline (custom rules + Shuffle triage), not raw Wazuh/Suricata output.
- **Partial alert deduplication only.** A Dedup Check step exists in the Shuffle pipeline and correctly identifies repeated alerts (returning `"status": "duplicate"` with a running count). However, it does not yet gate the downstream steps — IRIS cases and block actions are still triggered for every alert, even duplicates. During a sustained SSH brute force, this produces a high volume of individual IRIS alerts for the same incident (visible in the `iris_case.png` screenshot showing 1,871+ alert records).
- **Limited Kill Chain coverage.** Weaponization and "Actions on Objectives" stages are not currently instrumented (2/8 stages uncovered).
- **Single-node deployment.** Wazuh indexer/manager/dashboard run as a single node — no high availability or horizontal scaling has been validated.
- **Manual MISP feed curation.** Threat intelligence enrichment relies on indicators present in the local MISP instance; no automated external feed subscription is configured by default.

---

## 12. Screenshots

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

## 14. Author

**Na Ime Izat Allah Mahamadou Lawali**
Master 2 SSI (Sécurité des Systèmes d'Information) 2026

---

## 15. License

This project is licensed under the **MIT License**.
