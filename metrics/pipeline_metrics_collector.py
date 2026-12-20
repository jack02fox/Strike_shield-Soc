#!/usr/bin/env python3
"""Strike_Shield Commercial - pipeline timestamp tracker.

Polls the Shuffle backend API for finished workflow executions and records one
metrics object per execution describing the full detection -> containment chain
(T0..T7) with per-stage durations.

Storage (append-only, idempotent by execution_id):
  - pipeline_metrics.jsonl : authoritative append-only ledger (one JSON per line,
                             written with O_APPEND - never rewritten/overwritten).
  - pipeline_metrics.json  : human-readable JSON array, atomically regenerated
                             from the ledger (a derived view, never the source).

Runs as root (reads /root/strikeshield-secrets.env). Output files are chowned to
the 'strike' user so they remain readable/manageable by the operator.

T0 Wazuh detection | T1 webhook sent | T2 Shuffle received | T3 MISP start
T4 MISP end | T5 IRIS case created | T6 IP block executed | T7 pipeline complete
"""
import json
import os
import re
import ssl
import pwd
import tempfile
import urllib.request
import http.cookiejar
from datetime import datetime, timezone

SECRETS_FILE = "/root/strikeshield-secrets.env"
BASE = "http://localhost:5001/api/v1"
WORKFLOW_ID = "609e733e-2b5c-4834-bf39-b44d47ab26f6"
METRICS_DIR = "/home/strike/strikeshield-commercial/metrics"
LEDGER = os.path.join(METRICS_DIR, "pipeline_metrics.jsonl")
ARRAY = os.path.join(METRICS_DIR, "pipeline_metrics.json")
OWNER = "strike"

# Node labels in the Strike_Shield_Alert_Pipeline workflow
N_MISP = "MISP_1"
N_IRIS = "IRIS_Strike_shield"
N_BLOCK = "block_ip_action"
N_EMAIL = "email_1"

_ctx = ssl.create_default_context()
_ctx.check_hostname = False
_ctx.verify_mode = ssl.CERT_NONE


def load_secrets():
    s = {}
    with open(SECRETS_FILE) as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                k, v = line.split("=", 1)
                s[k] = v
    return s


def api_login(user, password):
    cj = http.cookiejar.CookieJar()
    opener = urllib.request.build_opener(
        urllib.request.HTTPCookieProcessor(cj),
        urllib.request.HTTPSHandler(context=_ctx),
    )
    req = urllib.request.Request(
        BASE + "/login",
        data=json.dumps({"username": user, "password": password}).encode(),
        headers={"Content-Type": "application/json"},
    )
    json.load(opener.open(req, timeout=20))
    return opener


def get_executions(opener):
    r = opener.open(
        urllib.request.Request(BASE + "/workflows/" + WORKFLOW_ID + "/executions"),
        timeout=30,
    )
    d = json.load(r)
    return d if isinstance(d, list) else d.get("data", [])


def _json(x):
    if isinstance(x, (dict, list)):
        return x
    if isinstance(x, str):
        try:
            return json.loads(x)
        except Exception:
            return {}
    return {}


def iso(ms):
    if ms is None:
        return ""
    return (
        datetime.fromtimestamp(ms / 1000.0, tz=timezone.utc)
        .strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3]
        + "Z"
    )


def parse_iso_ms(s):
    if not s:
        return None
    s = str(s).strip()
    m = re.match(r"(.*[+-]\d{2})(\d{2})$", s)  # +0000 -> +00:00
    if m:
        s = m.group(1) + ":" + m.group(2)
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(s)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return int(dt.timestamp() * 1000)
    except Exception:
        return None


def node(results, label):
    for r in results:
        if (r.get("action") or {}).get("label") == label:
            return r
    return None


def dur(a, b):
    if a is None or b is None:
        return None
    return int(b - a)


def build_record(e):
    arg = _json(e.get("execution_argument"))
    af = arg.get("all_fields", {}) if isinstance(arg, dict) else {}
    rule = af.get("rule", {}) or {}
    data = af.get("data", {}) or {}
    agent = af.get("agent", {}) or {}
    results = e.get("results", []) or []

    misp, iris, block, email = (
        node(results, N_MISP),
        node(results, N_IRIS),
        node(results, N_BLOCK),
        node(results, N_EMAIL),
    )

    t0 = parse_iso_ms(af.get("timestamp") or arg.get("timestamp"))
    t1 = t0  # webhook send time not separately instrumented; best proxy = detection
    t2 = (e.get("started_at") or 0) * 1000 or None
    t3 = misp.get("started_at") if misp else None
    t4 = misp.get("completed_at") if misp else None
    t5 = iris.get("completed_at") if iris else None
    t6 = block.get("completed_at") if block else None
    t7 = (e.get("completed_at") or 0) * 1000 or None

    # results parsing
    misp_hit = False
    try:
        resp = _json(misp.get("result")).get("body", {}).get("response", [])
        misp_hit = isinstance(resp, list) and len(resp) > 0
    except Exception:
        pass

    iris_case_id = ""
    try:
        d = _json(iris.get("result")).get("body", {}).get("data", {})
        iris_case_id = str(d.get("alert_id") or d.get("case_id") or d.get("id") or "")
    except Exception:
        pass

    ip_blocked = False
    try:
        bb = _json(block.get("result")).get("body", {})
        ip_blocked = str(bb.get("status", "")).lower() == "success" and "block" in str(
            bb.get("message", "")
        ).lower()
    except Exception:
        pass

    email_sent = False
    if email and email.get("status") == "SUCCESS":
        er = str(email.get("result", ""))
        email_sent = "404" not in er and "error" not in er.lower()

    total = dur(t0, t7) if (t0 and t7 and t7 >= t0) else dur(t2, t7)

    return {
        "execution_id": e.get("execution_id"),
        "date": (iso(t7 or t2) or "")[:10],
        "alert": {
            "source_ip": data.get("srcip", ""),
            "rule_id": str(arg.get("rule_id") or rule.get("id") or ""),
            "rule_name": rule.get("description", ""),
            "severity": str(rule.get("level", "")),
            "agent": agent.get("name") or agent.get("id") or "",
        },
        "timestamps": {
            "t0_wazuh_detection": iso(t0),
            "t1_webhook_sent": iso(t1),
            "t2_shuffle_received": iso(t2),
            "t3_misp_lookup_start": iso(t3),
            "t4_misp_lookup_end": iso(t4),
            "t5_iris_case_created": iso(t5),
            "t6_ip_block_executed": iso(t6),
            "t7_pipeline_complete": iso(t7),
        },
        "durations_ms": {
            "wazuh_processing": dur(t0, t1),
            "network_transmission": dur(t1, t2),
            "shuffle_processing": dur(t2, t3),
            "misp_response": dur(t3, t4),
            "iris_creation": dur(iris.get("started_at") if iris else None, t5),
            "block_execution": dur(block.get("started_at") if block else None, t6),
            "total_pipeline": total,
        },
        "results": {
            "misp_hit": misp_hit,
            "iris_case_id": iris_case_id,
            "ip_blocked": ip_blocked,
            "email_sent": email_sent,
        },
    }


def seen_ids():
    ids = set()
    if os.path.exists(LEDGER):
        with open(LEDGER) as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    ids.add(json.loads(line).get("execution_id"))
                except Exception:
                    pass
    return ids


def append_ledger(rec):
    # true append-only write; O_APPEND guarantees we never overwrite prior records
    fd = os.open(LEDGER, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o644)
    try:
        os.write(fd, (json.dumps(rec) + "\n").encode())
        os.fsync(fd)
    finally:
        os.close(fd)


def regenerate_array():
    records = []
    with open(LEDGER) as f:
        for line in f:
            line = line.strip()
            if line:
                try:
                    records.append(json.loads(line))
                except Exception:
                    pass
    records.sort(key=lambda r: r.get("timestamps", {}).get("t7_pipeline_complete", ""))
    fd, tmp = tempfile.mkstemp(dir=METRICS_DIR, suffix=".tmp")
    with os.fdopen(fd, "w") as f:
        json.dump(records, f, indent=2)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, ARRAY)
    os.chmod(ARRAY, 0o644)
    return len(records)


def chown_strike(*paths):
    try:
        pw = pwd.getpwnam(OWNER)
    except KeyError:
        return
    for p in paths:
        if os.path.exists(p):
            try:
                os.chown(p, pw.pw_uid, pw.pw_gid)
            except Exception:
                pass


def main():
    os.makedirs(METRICS_DIR, exist_ok=True)
    s = load_secrets()
    user, password = s["SHUFFLE_ADMIN_1"].split(":", 1)
    opener = api_login(user, password)
    execs = get_executions(opener)

    have = seen_ids()
    added = 0
    for e in execs:
        if e.get("status") not in ("FINISHED", "ABORTED"):
            continue
        if e.get("execution_id") in have:
            continue
        append_ledger(build_record(e))
        have.add(e.get("execution_id"))
        added += 1

    total = regenerate_array() if (added or not os.path.exists(ARRAY)) else None
    chown_strike(METRICS_DIR, LEDGER, ARRAY)
    print(f"collector: {added} new record(s)" + (f"; ledger total {total}" if total is not None else ""))


if __name__ == "__main__":
    main()
