#!/bin/bash

# Pre-flight disk capacity check (Triggers alert if usage is over 90%)
DISK_USAGE=$(df / | awk 'NR==2 {print $5}' | sed 's/%//')

if [ "$DISK_USAGE" -gt 90 ]; then
    echo "[-] CRITICAL ERROR: Disk usage is at ${DISK_USAGE}%. Less than 10% space available."
    echo "[-] Startup aborted to prevent database corruption in Wazuh/IRIS."
    exit 1
elif [ "$DISK_USAGE" -gt 75 ]; then
    echo "[!] WARNING: Disk space is tight (${DISK_USAGE}% used). Monitor logs closely."
fi

echo "[+] Initializing Strike_Shield SOC Stack Components..."

echo "[+] Starting Shuffle (SOAR)..."
cd /opt/shuffle && sudo docker-compose up -d

echo "[+] Starting MISP (Threat Intel)..."
cd /opt/misp-docker && sudo docker-compose up -d

echo "[+] Starting DFIR-IRIS (Case Management)..."
cd /opt/iris-web && sudo docker-compose up -d

echo "[+] Starting Wazuh Stack (SIEM)..."
cd /opt/wazuh-docker/single-node/ && sudo docker-compose up -d

echo "[+] All environments brought up. Run 'sudo docker ps' to verify health states."
