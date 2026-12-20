#!/bin/bash
# Strike_Shield: stop the SOC stack. Containers are removed, named volumes (data) are KEPT.
# Never run "docker system/volume/image prune" while the stack is down: it would delete the data volumes.
echo "[-] Stopping Neo and the portal..."
sudo docker stop neo-service strikeshield-mssp-console-tls strikeshield-mssp-console strikeshield-mysql >/dev/null
echo "[-] Stopping Wazuh...";  (cd /opt/wazuh-docker/single-node && sudo docker-compose down)
echo "[-] Stopping IRIS...";   (cd /opt/iris-web && sudo docker-compose down)
echo "[-] Stopping MISP...";   (cd /opt/misp-docker && sudo docker-compose down)
echo "[-] Stopping Shuffle..."; (cd /opt/shuffle && sudo docker-compose down)
echo "[+] Stack stopped. Host services (Suricata, Zeek, block/dedup webhooks) keep running."
