#!/bin/bash
echo "[-] Gracefully de-provisioning Strike_Shield Stack..."

echo "[-] Stopping Wazuh Stack..."
cd /opt/wazuh-docker/single-node/ && sudo docker-compose down

echo "[-] Stopping DFIR-IRIS..."
cd /opt/iris-web && sudo docker-compose down

echo "[-] Stopping MISP..."
cd /opt/misp-docker && sudo docker-compose down

echo "[-] Stopping Shuffle..."
cd /opt/shuffle && sudo docker-compose down

echo "[+] Infrastructure successfully spun down."
