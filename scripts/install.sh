#!/usr/bin/env bash
# Strike_Shield Commercial — Full stack installer
# Tested on: Ubuntu 22.04 LTS
# Run as a non-root user with sudo privileges.
# Usage: bash install.sh
set -euo pipefail

STRIKE_USER="${SUDO_USER:-strike}"
WORKDIR="$(cd "$(dirname "$0")" && pwd)"
DEPLOY="$WORKDIR/deploy"
LOG="$WORKDIR/install.log"

WAZUH_REPO="https://github.com/wazuh/wazuh-docker.git"
WAZUH_TAG="v4.14.4"
WAZUH_DIR="/home/$STRIKE_USER/wazuh-docker"

MISP_REPO="https://github.com/MISP/misp-docker.git"
MISP_DIR="/home/$STRIKE_USER/misp-docker"

IRIS_REPO="https://github.com/dfir-iris/iris-web.git"
IRIS_DIR="/opt/iris-web"

SHUFFLE_REPO="https://github.com/Shuffle/Shuffle.git"
SHUFFLE_DIR="/opt/shuffle"

SS_DIR="/home/$STRIKE_USER/strikeshield-commercial"

log() { echo "[$(date -u +%H:%M:%S)] $*" | tee -a "$LOG"; }
ok()  { echo "    OK  $*" | tee -a "$LOG"; }
err() { echo "    ERR $*" | tee -a "$LOG"; exit 1; }

echo "================================================"
echo "  Strike_Shield Commercial -- Full Stack Installer"
echo "  Log: $LOG"
echo "================================================"
echo "" | tee -a "$LOG"

# ── STEP 1: Prerequisites ────────────────────────────────────────────────────
log "[1/10] Checking prerequisites..."

. /etc/os-release
if [[ "$ID" != "ubuntu" || "$VERSION_ID" != "22.04" ]]; then
  err "Requires Ubuntu 22.04. Found: $PRETTY_NAME"
fi
ok "OS: $PRETTY_NAME"

TOTAL_RAM_GB=$(awk '/MemTotal/ {printf "%d", $2/1024/1024}' /proc/meminfo)
if [ "$TOTAL_RAM_GB" -lt 8 ]; then
  err "Minimum 8 GB RAM required. Found: ${TOTAL_RAM_GB}GB"
fi
ok "RAM: ${TOTAL_RAM_GB}GB"

FREE_DISK_GB=$(df / --output=avail -BG | tail -1 | tr -d 'G ')
if [ "$FREE_DISK_GB" -lt 40 ]; then
  err "Minimum 40 GB free disk required. Found: ${FREE_DISK_GB}GB free"
fi
ok "Disk: ${FREE_DISK_GB}GB free"

if ! sudo -n true 2>/dev/null; then
  err "Passwordless sudo required. Add: $STRIKE_USER ALL=(ALL) NOPASSWD:ALL"
fi
ok "sudo: OK"

# ── STEP 2: Docker ───────────────────────────────────────────────────────────
log "[2/10] Checking Docker..."
if ! command -v docker &>/dev/null; then
  log "    Docker not found -- installing..."
  sudo apt-get update -qq
  sudo apt-get install -y ca-certificates curl gnupg lsb-release
  sudo install -m 0755 -d /etc/apt/keyrings
  curl -fsSL https://download.docker.com/linux/ubuntu/gpg | sudo gpg --dearmor -o /etc/apt/keyrings/docker.gpg
  echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.gpg] https://download.docker.com/linux/ubuntu $(lsb_release -cs) stable" \
    | sudo tee /etc/apt/sources.list.d/docker.list > /dev/null
  sudo apt-get update -qq
  sudo apt-get install -y docker-ce docker-ce-cli containerd.io docker-compose-plugin
  sudo usermod -aG docker "$STRIKE_USER"
  log "    Docker installed."
fi
ok "Docker: $(docker --version)"

# ── STEP 3: Clone repos ──────────────────────────────────────────────────────
log "[3/10] Cloning tool repositories..."

clone_or_skip() {
  local repo=$1 dir=$2 tag=${3:-""}
  if [ -d "$dir/.git" ]; then
    log "    $dir already exists -- skipping clone"
  else
    sudo mkdir -p "$(dirname "$dir")"
    sudo git clone "$repo" "$dir" 2>&1 | tee -a "$LOG"
    if [ -n "$tag" ]; then
      sudo git -C "$dir" checkout "$tag" 2>&1 | tee -a "$LOG"
    fi
    sudo chown -R "$STRIKE_USER:$STRIKE_USER" "$dir"
  fi
}

clone_or_skip "$WAZUH_REPO"   "$WAZUH_DIR"   "$WAZUH_TAG"
ok "Wazuh repo ready"
clone_or_skip "$MISP_REPO"    "$MISP_DIR"
ok "MISP repo ready"
clone_or_skip "$IRIS_REPO"    "$IRIS_DIR"
ok "IRIS repo ready"
clone_or_skip "$SHUFFLE_REPO" "$SHUFFLE_DIR"
ok "Shuffle repo ready"

# ── STEP 4: Apply Strike_Shield config overlays ──────────────────────────────
log "[4/10] Applying Strike_Shield config overlays..."

sudo cp "$DEPLOY/wazuh-docker-compose.yml"  "$WAZUH_DIR/single-node/docker-compose.yml"
sudo cp "$DEPLOY/wazuh-local_rules.xml"     "$WAZUH_DIR/single-node/local_rules.xml"
sudo chown "$STRIKE_USER:$STRIKE_USER" "$WAZUH_DIR/single-node/docker-compose.yml"
ok "Wazuh compose + rules applied"

cp "$DEPLOY/misp-docker-compose.yml" "$MISP_DIR/docker-compose.yml"
ok "MISP compose applied"

sudo cp "$DEPLOY/iris-docker-compose.yml" "$IRIS_DIR/docker-compose.yml"
ok "IRIS compose applied"

sudo cp "$DEPLOY/shuffle-docker-compose.yml" "$SHUFFLE_DIR/docker-compose.yml"
sudo cp "$DEPLOY/shuffle.env"               "$SHUFFLE_DIR/.env"
ok "Shuffle compose + env applied"

# Generate Wazuh SSL certs if not present
if [ ! -f "$WAZUH_DIR/single-node/config/wazuh_indexer_ssl_certs/wazuh.manager.pem" ]; then
  log "    Generating Wazuh SSL certificates..."
  (cd "$WAZUH_DIR" && sudo docker compose -f generate-indexer-certs.yml run --rm generator 2>&1 | tee -a "$LOG") || true
fi
ok "Wazuh SSL certs ready"

if [ ! -f "$IRIS_DIR/.env" ]; then
  sudo cp "$IRIS_DIR/.env.model" "$IRIS_DIR/.env" 2>/dev/null || true
fi

# ── STEP 5: Secrets setup ────────────────────────────────────────────────────
log "[5/10] Setting up secrets..."
SECRETS_FILE="/root/strikeshield-secrets.env"

if sudo test -f "$SECRETS_FILE"; then
  log "    Secrets file already exists -- skipping"
  ok "Secrets: /root/strikeshield-secrets.env (existing)"
else
  echo ""
  echo "  You will be prompted for service credentials."
  echo "  Stored in $SECRETS_FILE (root:root chmod 600 -- never readable by others)."
  echo ""
  read -rp  "  Shuffle admin username [admin]: " SHUFFLE_USER
  SHUFFLE_USER="${SHUFFLE_USER:-admin}"
  read -rsp "  Shuffle admin password: " SHUFFLE_PASS; echo
  read -rsp "  MISP API key: " MISP_KEY; echo
  read -rsp "  IRIS API key: " IRIS_KEY; echo

  sudo bash -c "cat > $SECRETS_FILE" << SECRETS
SHUFFLE_ADMIN_1=${SHUFFLE_USER}:${SHUFFLE_PASS}
MISP_API_KEY=${MISP_KEY}
IRIS_API_KEY=${IRIS_KEY}
SECRETS
  sudo chmod 600 "$SECRETS_FILE"
  sudo chown root:root "$SECRETS_FILE"
  ok "Secrets written to $SECRETS_FILE"
fi

# ── STEP 6: Start the stack ──────────────────────────────────────────────────
log "[6/10] Starting Strike_Shield stack..."
sudo bash "$SS_DIR/strike_up.sh" 2>&1 | tee -a "$LOG"
ok "Stack started"

# ── STEP 7: Wait for health checks ──────────────────────────────────────────
log "[7/10] Waiting for services to be healthy (up to 5 min)..."

wait_for() {
  local name=$1 url=$2 max=${3:-300}
  local elapsed=0
  printf "    Waiting for %s " "$name"
  while [ "$elapsed" -lt "$max" ]; do
    if curl -sk --max-time 5 "$url" -o /dev/null 2>/dev/null; then
      echo " up"
      ok "$name is up"
      return 0
    fi
    sleep 10; elapsed=$((elapsed + 10)); printf "."
  done
  echo " timeout"
  log "    WARNING: $name did not respond within ${max}s -- continuing anyway"
}

HOST_IP=$(ip route get 1 | awk '{print $7; exit}')

wait_for "Wazuh"   "https://$HOST_IP:443"
wait_for "MISP"    "https://$HOST_IP:8443"
wait_for "IRIS"    "https://$HOST_IP:9443"
wait_for "Shuffle" "https://$HOST_IP:3443"

# ── STEP 8: Import Shuffle workflows + register webhooks ─────────────────────
# Two pipelines share the same Wazuh alerts via two webhooks:
#   shuffle_workflow.json            -> full pipeline (MISP->IRIS->block->email)
#   shuffle_workflow_commercial.json -> commercial pipeline (MISP->IRIS, fixed 5Ws body)
# Shuffle assigns fresh workflow + webhook IDs on import, so we capture them from
# the import response and register each webhook before wiring Wazuh to them.
log "[8/10] Importing Shuffle workflows and registering webhooks..."

SHUFFLE_CREDS=$(sudo grep "^SHUFFLE_ADMIN_1=" "$SECRETS_FILE" | cut -d= -f2-)
SH_USER=$(echo "$SHUFFLE_CREDS" | cut -d: -f1)
SH_PASS=$(echo "$SHUFFLE_CREDS" | cut -d: -f2-)
COOKIE_JAR=$(mktemp)
curl -sk -c "$COOKIE_JAR" -X POST http://localhost:5001/api/v1/login \
  -H "Content-Type: application/json" \
  -d "{\"username\":\"$SH_USER\",\"password\":\"$SH_PASS\"}" -o /dev/null

# import_and_register <workflow.json> -> prints the registered webhook id (empty on failure)
import_and_register() {
  local file="$1"
  [ -f "$file" ] || { log "    WARNING: $(basename "$file") not found -- skipping" >&2; echo ""; return; }
  local resp code wid hook start
  resp=$(mktemp)
  code=$(curl -sk -b "$COOKIE_JAR" -X POST http://localhost:5001/api/v1/workflows \
    -H "Content-Type: application/json" -d @"$file" -o "$resp" -w "%{http_code}")
  if [ "$code" != "200" ] && [ "$code" != "201" ]; then
    log "    WARNING: import of $(basename "$file") returned HTTP $code" >&2
    rm -f "$resp"; echo ""; return
  fi
  wid=$(python3  -c "import json;print(json.load(open('$resp')).get('id',''))")
  hook=$(python3 -c "import json;t=json.load(open('$resp')).get('triggers',[]);print(t[0]['id'] if t else '')")
  start=$(python3 -c "import json;print(json.load(open('$resp')).get('start',''))")
  rm -f "$resp"
  [ -n "$wid" ] && [ -n "$hook" ] || { echo ""; return; }
  # Register the webhook so Wazuh can POST alerts to it
  curl -sk -b "$COOKIE_JAR" -X POST http://localhost:5001/api/v1/hooks/new \
    -H "Content-Type: application/json" \
    -d "{\"id\":\"$hook\",\"name\":\"webhook_$hook\",\"start\":\"$start\",\"type\":\"webhook\",\"status\":\"running\",\"running\":true,\"environment\":\"Shuffle\",\"workflow\":\"$wid\",\"workflows\":[\"$wid\"],\"info\":{\"url\":\"http://$HOST_IP:5001/api/v1/hooks/webhook_$hook\",\"name\":\"$(basename "$file" .json)\"}}" \
    -o /dev/null
  echo "$hook"
}

FULL_HOOK=$(import_and_register "$SS_DIR/configs/shuffle_workflow.json")
[ -n "$FULL_HOOK" ] && ok "Full pipeline imported (webhook ${FULL_HOOK:0:8})" \
                    || log "    WARNING: full workflow not imported"

COMMERCIAL_HOOK=$(import_and_register "$SS_DIR/configs/shuffle_workflow_commercial.json")
[ -n "$COMMERCIAL_HOOK" ] && ok "Commercial pipeline imported (webhook ${COMMERCIAL_HOOK:0:8})" \
                         || log "    WARNING: commercial workflow not imported"

shred -u "$COOKIE_JAR" 2>/dev/null || rm -f "$COOKIE_JAR"

# ── STEP 9: Wire Wazuh -> both webhooks (ossec.conf) ─────────────────────────
# Appends one <ossec_config> block with a <integration> per registered webhook,
# using the host IP + the dynamically-assigned hook IDs. Idempotent (marker guard).
log "[9/10] Configuring Wazuh integrations (dual webhook)..."
WAZUH_CT=$(sudo docker ps --filter "name=wazuh.manager" --format "{{.Names}}" | head -1)
INT_MARKER="STRIKE_SHIELD dual-webhook integrations"

if [ -z "$WAZUH_CT" ]; then
  log "    WARNING: Wazuh manager container not found -- skipping integration config"
elif [ -z "${FULL_HOOK}${COMMERCIAL_HOOK}" ]; then
  log "    WARNING: no webhook IDs captured -- skipping integration config"
elif sudo docker exec "$WAZUH_CT" grep -q "$INT_MARKER" /var/ossec/etc/ossec.conf 2>/dev/null; then
  ok "Wazuh integrations already present -- skipping"
else
  INT_BLOCK="<!-- $INT_MARKER -->\n<ossec_config>\n"
  for h in "$FULL_HOOK" "$COMMERCIAL_HOOK"; do
    [ -z "$h" ] && continue
    INT_BLOCK="${INT_BLOCK}  <integration>\n    <name>shuffle</name>\n    <hook_url>http://$HOST_IP:5001/api/v1/hooks/webhook_$h</hook_url>\n    <rule_id>100001,100002,100003</rule_id>\n    <alert_format>json</alert_format>\n  </integration>\n"
  done
  INT_BLOCK="${INT_BLOCK}</ossec_config>"
  printf "%b\n" "$INT_BLOCK" | sudo docker exec -i "$WAZUH_CT" sh -c 'cat >> /var/ossec/etc/ossec.conf'
  sudo docker exec "$WAZUH_CT" /var/ossec/bin/wazuh-control restart >/dev/null 2>&1 || true
  ok "Wazuh now feeds both webhooks; manager restarted"
fi

# ── STEP 10: Done ────────────────────────────────────────────────────────────
log "[10/10] Installation complete."
echo ""
echo "================================================"
echo "  Strike_Shield SOC is RUNNING"
echo "================================================"
echo ""
echo "  Host IP : $HOST_IP"
echo ""
echo "  Wazuh     https://$HOST_IP:443"
echo "            default: admin / SecretPassword"
echo ""
echo "  MISP      https://$HOST_IP:8443"
echo "            default: admin@admin.test / admin"
echo ""
echo "  IRIS      https://$HOST_IP:9443"
echo "            default: administrator / MySuperAdmin12!"
echo ""
echo "  Shuffle   https://$HOST_IP:3443"
echo "            (credentials you entered during setup)"
echo ""
echo "  IMPORTANT: Change ALL default passwords on first login."
echo "  Secrets : /root/strikeshield-secrets.env (root only)"
echo "  Log     : $LOG"
echo "================================================"
