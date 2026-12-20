#!/usr/bin/env python3
"""
Strike_Shield SOAR Deduplication Microservice
"""

import http.server
import json
import os
import sqlite3
import time
import logging

API_KEY = os.environ.get("STRIKESHIELD_API_KEY", "STRIKESHIELD_SECRET")
PORT = 9998
DB_PATH = "/var/lib/strikeshield/dedup_cache.db"
WINDOW_SECONDS = 300  # 5 minutes, fixed window

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s [DEDUP] %(levelname)s: %(message)s',
    handlers=[
        logging.FileHandler("/var/log/strikeshield_dedup.log"),
        logging.StreamHandler()
    ]
)


def init_db():
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS dedup_cache (
            src_ip TEXT NOT NULL,
            rule_id TEXT NOT NULL,
            first_seen REAL NOT NULL,
            last_seen REAL NOT NULL,
            count INTEGER NOT NULL DEFAULT 1,
            PRIMARY KEY (src_ip, rule_id)
        )
    """)
    conn.commit()
    conn.close()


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
            src_ip = str(data.get("src_ip", "")).strip()
            rule_id = str(data.get("rule_id", "")).strip()
        except (json.JSONDecodeError, UnicodeDecodeError):
            self._send(400, {"status": "error", "reason": "Invalid JSON"})
            return

        if not src_ip or not rule_id:
            self._send(422, {"status": "error", "reason": "src_ip and rule_id are required"})
            return

        # 3. Dedup lookup against fixed 5-minute window
        now = time.time()
        conn = sqlite3.connect(DB_PATH)
        try:
            cur = conn.cursor()
            cur.execute(
                "SELECT first_seen, count FROM dedup_cache WHERE src_ip=? AND rule_id=?",
                (src_ip, rule_id)
            )
            row = cur.fetchone()

            if row is None or (now - row[0]) >= WINDOW_SECONDS:
                cur.execute(
                    "INSERT OR REPLACE INTO dedup_cache (src_ip, rule_id, first_seen, last_seen, count) "
                    "VALUES (?, ?, ?, ?, 1)",
                    (src_ip, rule_id, now, now)
                )
                conn.commit()
                logging.info(f"NEW: src_ip={src_ip} rule_id={rule_id}")
                self._send(200, {"status": "new"})
            else:
                new_count = row[1] + 1
                cur.execute(
                    "UPDATE dedup_cache SET last_seen=?, count=? WHERE src_ip=? AND rule_id=?",
                    (now, new_count, src_ip, rule_id)
                )
                conn.commit()
                logging.info(f"DUPLICATE: src_ip={src_ip} rule_id={rule_id} count={new_count}")
                self._send(200, {"status": "duplicate", "count": new_count})
        finally:
            conn.close()


if __name__ == "__main__":
    init_db()
    logging.info(f"Strike_Shield Dedup Service starting on port {PORT}")
    http.server.HTTPServer(("0.0.0.0", PORT), Handler).serve_forever()
