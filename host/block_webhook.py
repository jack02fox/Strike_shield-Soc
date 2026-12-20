#!/usr/bin/env python3
"""
Strike_Shield SOAR Active Response Microservice
Phase 1 Hardened — 26 May 2026
"""

import http.server
import json
import subprocess
import ipaddress
import os
import logging
import threading
from datetime import datetime

# Load secret from environment
API_KEY = os.environ.get("STRIKESHIELD_API_KEY", "STRIKESHIELD_SECRET")
PORT = 9999

# Thesis measurement: auto-unblock delay in seconds
AUTO_UNBLOCK_DELAY = 90

# Critical infrastructure whitelist
CRITICAL_WHITELIST = [
    "127.0.0.1",
    "192.168.100.1"   
    "192.168.100.12",
    "192.168.100.13",
    "192.168.100.14",
]

# Structured logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s [STRIKESHIELD] %(levelname)s: %(message)s',
    handlers=[
        logging.FileHandler("/var/log/strikeshield_active_response.log"),
        logging.StreamHandler()
    ]
)

def auto_unblock(ip, delay):
    """Remove iptables block after delay seconds — thesis safety mechanism."""
    threading.Event().wait(delay)
    try:
        subprocess.run(
            ["/usr/sbin/iptables", "-D", "INPUT", "-s", ip, "-j", "DROP"],
            check=True
        )
        logging.info(f"AUTO-UNBLOCK: {ip} released after {delay}s (thesis measurement)")
    except Exception as e:
        logging.warning(f"Auto-unblock failed for {ip}: {e}")

class Handler(http.server.BaseHTTPRequestHandler):

    def log_message(self, *args):
        pass

    def _send(self, code, payload):
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(json.dumps(payload).encode())

    def do_POST(self):
        # 1. Authentication
        if self.headers.get("X-API-Key") != API_KEY:
            logging.warning(f"Unauthorized request from {self.client_address[0]}")
            self._send(403, {"status": "denied", "reason": "Invalid API Key"})
            return

        # 2. Parse payload
        try:
            length = int(self.headers.get("Content-Length", 0))
            data = json.loads(self.rfile.read(length).decode("utf-8"))
            target = data.get("ip")
        except (json.JSONDecodeError, UnicodeDecodeError):
            self._send(400, {"status": "error", "reason": "Invalid JSON"})
            return

        # 3. IP Validation
        try:
            validated = str(ipaddress.ip_address(target))
        except ValueError:
            logging.error(f"Malformed IP received: '{target}'")
            self._send(422, {"status": "rejected", "reason": "Invalid IP format"})
            return

        # 4. Whitelist check
        if validated in CRITICAL_WHITELIST:
            logging.info(f"Block ignored — whitelisted IP: {validated}")
            self._send(422, {"status": "ignored", "reason": "Whitelisted IP"})
            return

        # 5. Execute block
        try:
            subprocess.run(
                ["/usr/sbin/iptables", "-I", "INPUT", "-s", validated, "-j", "DROP"],
                check=True
            )
            msg = f"CONTAINMENT EXECUTED: {validated} blocked"
            logging.info(msg)

            # Metrics log for T2 calculation
            with open("/var/log/strikeshield_metrics.log", "a") as f:
                f.write(json.dumps({
                    "event": "block_executed",
                    "ip": validated,
                    "timestamp": datetime.utcnow().isoformat() + "Z"
                }) + "\n")

            # Schedule automatic unblock so management SSH reconnects
            t = threading.Thread(target=auto_unblock, args=(validated, AUTO_UNBLOCK_DELAY), daemon=True)
            t.start()
            logging.info(f"Auto-unblock scheduled for {validated} in {AUTO_UNBLOCK_DELAY}s")

            self._send(200, {"status": "success", "message": msg, "ip": validated})

        except Exception as e:
            logging.critical(f"Execution failed: {str(e)}")
            self._send(500, {"status": "error", "reason": "Internal failure"})

if __name__ == "__main__":
    logging.info(f"Strike_Shield Active Response starting on port {PORT}")
    http.server.HTTPServer(("0.0.0.0", PORT), Handler).serve_forever()
