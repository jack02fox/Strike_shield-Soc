#!/bin/bash
# Strike_Shield: start the whole SOC stack and print a health summary.
# Usage: ~/strike_up.sh        (safe to run again: every step is idempotent)

DISK_USAGE=$(df / | awk 'NR==2 {print $5}' | sed 's/%//')
if [ "$DISK_USAGE" -gt 90 ]; then
    echo "[-] CRITICAL: disk at ${DISK_USAGE}%. Startup aborted to protect the Wazuh/IRIS databases."
    exit 1
elif [ "$DISK_USAGE" -gt 75 ]; then
    echo "[!] WARNING: disk at ${DISK_USAGE}%."
fi

up() { echo "[+] Starting $1..."; (cd "$2" && sudo docker-compose up -d) >/dev/null 2>&1 || echo "[-] $1: docker-compose returned an error"; }

up "Shuffle (SOAR)"            /opt/shuffle
up "MISP (threat intel)"       /opt/misp-docker
up "DFIR-IRIS (cases)"         /opt/iris-web
up "Wazuh (SIEM)"              /opt/wazuh-docker/single-node

# MISP core sometimes stays in "Created" on the first pass: retry until it runs.
for i in 1 2 3; do
    state=$(sudo docker inspect -f '{{.State.Status}}' misp-docker-misp-core-1 2>/dev/null)
    [ "$state" = "running" ] && break
    echo "[!] MISP core is '$state', retrying ($i/3)..."
    sleep 10; (cd /opt/misp-docker && sudo docker-compose up -d) >/dev/null 2>&1
done

echo "[+] Starting the portal, its database and Neo..."
sudo docker start strikeshield-mysql strikeshield-mssp-console strikeshield-mssp-console-tls neo-service >/dev/null

echo "[+] Host services..."
sudo systemctl start suricata wazuh-agent strikeshield strikeshield-dedup zeek 2>/dev/null

echo "[+] Waiting 60 s for the web services to boot..."
sleep 60
# IRIS nginx caches the app's IP: after a Docker daemon restart it can answer 502 until it is restarted.
if [ "$(curl -sk -o /dev/null -m 10 -w '%{http_code}' https://127.0.0.1:9443/login)" = "502" ]; then
    echo "[!] IRIS answers 502: restarting iriswebapp_nginx"; sudo docker restart iriswebapp_nginx >/dev/null; sleep 10
fi
check() { printf "  %-22s %s\n" "$1" "$(curl -sk -o /dev/null -m 10 -w '%{http_code}' "$2")"; }
echo "[+] Health (expected: 200/302, Neo 401 = up and asking for its token)"
check "Wazuh dashboard :443"  https://127.0.0.1:443
check "MISP :8443"            https://127.0.0.1:8443/users/login
check "IRIS :9443"            https://127.0.0.1:9443/login
check "Shuffle :3443"         https://127.0.0.1:3443/api/v1/health
check "Portal :3444"          https://127.0.0.1:3444/
check "Neo :4000"             http://127.0.0.1:4000/health
for s in suricata wazuh-agent strikeshield strikeshield-dedup zeek; do printf "  %-22s %s\n" "$s" "$(systemctl is-active $s)"; done
echo "  containers running:    $(sudo docker ps -q | wc -l) (expected 21)"
