#!/bin/bash
#
# rdkFlow installer
# Installs the rdkFlow Network Intelligence & Flow Analytics platform on Linux.
# Repository: https://github.com/rsdenck/rdkflow.git
#
set -euo pipefail

VERSION="${RDKFLOW_VERSION:-latest}"
INSTALL_DIR="${RDKFLOW_INSTALL_DIR:-/opt/rdkflow}"
CONFIG_DIR="${RDKFLOW_CONFIG_DIR:-/etc/rdkflow}"
DATA_DIR="${RDKFLOW_DATA_DIR:-/var/lib/rdkflow}"
LOG_DIR="${RDKFLOW_LOG_DIR:-/var/log/rdkflow}"
RUN_USER="${RDKFLOW_USER:-rdkflow}"
RUN_GROUP="${RDKFLOW_GROUP:-rdkflow}"

log() { echo "[rdkflow-install] $*"; }
err() { echo "[rdkflow-install][ERROR] $*" >&2; exit 1; }

# Detect distribution
DETECTED_ID=""
if [ -f /etc/os-release ]; then
    . /etc/os-release
    DETECTED_ID="${ID}"
fi
log "Detected distribution: ${DETECTED_ID:-unknown}"

# Check root
if [ "$(id -u)" -ne 0 ]; then
    err "This installer must be run as root."
fi

# Check architecture
ARCH="$(uname -m)"
case "${ARCH}" in
    x86_64|amd64) ARCH="amd64" ;;
    aarch64|arm64) ARCH="arm64" ;;
    *) err "Unsupported architecture: ${ARCH}" ;;
esac
log "Architecture: ${ARCH}"

# Install dependencies
log "Installing dependencies..."
if command -v dnf >/dev/null 2>&1; then
    dnf install -y golang libpcap-devel net-snmp net-snmp-utils ca-certificates || err "dnf install failed"
elif command -v yum >/dev/null 2>&1; then
    yum install -y golang libpcap-devel net-snmp net-snmp-utils ca-certificates || err "yum install failed"
elif command -v apt-get >/dev/null 2>&1; then
    apt-get update && apt-get install -y golang libpcap-dev snmp snmp-mibs-downloader ca-certificates || err "apt-get install failed"
else
    err "No supported package manager found (dnf/yum/apt-get)."
fi

# Check Go version
GO_VER="$(go version 2>/dev/null | awk '{print $3}' | sed 's/go//')"
log "Go version: ${GO_VER}"

# Create directories
log "Creating directories..."
mkdir -p "${INSTALL_DIR}" "${CONFIG_DIR}" "${DATA_DIR}" "${LOG_DIR}"

# Create service user
if ! id "${RUN_USER}" >/dev/null 2>&1; then
    useradd --system --shell /usr/sbin/nologin --home "${DATA_DIR}" "${RUN_USER}" || log "useradd failed (may already exist)"
fi
groupadd -f "${RUN_GROUP}" 2>/dev/null || true
usermod -aG "${RUN_GROUP}" "${RUN_USER}" 2>/dev/null || true

# Copy files from source (if running from repo) or download
if [ -f "$(dirname "$0")/go.mod" ]; then
    REPO_DIR="$(cd "$(dirname "$0")" && pwd)"
    log "Copying from repository: ${REPO_DIR}"
    cp -a "${REPO_DIR}/." "${INSTALL_DIR}/"
else
    log "No local repository found; expecting artifacts in ${INSTALL_DIR}"
fi

# Build binaries if source present
if [ -f "${INSTALL_DIR}/go.mod" ]; then
    log "Building rdkFlow binaries..."
    (cd "${INSTALL_DIR}" && go build -o bin/rdkflowd ./cmd/rdkflowd \
        && go build -o bin/rdkipfixd ./cmd/rdkipfixd \
        && go build -o bin/rdksnmpd ./cmd/rdksnmpd \
        && go build -o bin/rdkpcapd ./cmd/rdkpcapd \
        && go build -o bin/rdkprobe ./cmd/rdkprobe \
        && go build -o bin/rdkbgp ./cmd/rdkbgp) || err "Build failed"
fi

# Install binaries to /usr/local/bin
for b in rdkflowd rdkipfixd rdksnmpd rdkpcapd rdkprobe rdkbgp; do
    if [ -f "${INSTALL_DIR}/bin/${b}" ]; then
        cp "${INSTALL_DIR}/bin/${b}" "/usr/local/bin/${b}"
        chmod 0755 "/usr/local/bin/${b}"
    else
        err "Binary ${b} not found after build."
    fi
done

# Configuration
log "Writing configuration..."
cat > "${CONFIG_DIR}/rdkflow.env" <<EOF
RDKFLOW_ADDR=:9500
RDKIPFIX_LISTEN=:2055,:4739,:6343
RDKFLOW_ENDPOINT=http://127.0.0.1:9500/api/ingest/flows
RDKIPFIX_STATS_ADDR=127.0.0.1:9502
RDKSNMP_TARGET=127.0.0.1
RDKSNMP_COMMUNITY=public
RDKPCAP_IFACE=eth0
RDKPROBE_ADDR=:9503
RDKBGP_ADDR=:9504
RDK_SESSION_SECRET=change-me-in-production
RDK_ADMIN_USER=admin
RDK_ADMIN_PASS=rdkflow
EOF
chmod 0600 "${CONFIG_DIR}/rdkflow.env"

# Systemd units
log "Installing systemd units..."
for svc in rdkflowd rdkipfixd rdksnmpd rdkpcapd rdkprobe rdkbgp; do
    cat > "/etc/systemd/system/${svc}.service" <<UNIT
[Unit]
Description=rdkFlow ${svc}
After=network.target

[Service]
Type=simple
User=${RUN_USER}
Group=${RUN_GROUP}
EnvironmentFile=${CONFIG_DIR}/rdkflow.env
ExecStart=/usr/local/bin/${svc}
Restart=always
RestartSec=3
WorkingDirectory=${DATA_DIR}

[Install]
WantedBy=multi-user.target
UNIT
done

# Set ownership
chown -R "${RUN_USER}:${RUN_GROUP}" "${DATA_DIR}" "${LOG_DIR}" "${CONFIG_DIR}" 2>/dev/null || true

# Enable and start services
log "Enabling and starting services..."
systemctl daemon-reload
for svc in rdkflowd rdkipfixd rdksnmpd rdkpcapd rdkprobe rdkbgp; do
    systemctl enable "${svc}.service" 2>/dev/null || true
    systemctl restart "${svc}.service" || log "Warning: ${svc} failed to start (check logs)"
done

# Wait and verify
sleep 3
log "Verifying installation..."
OK=0
for svc in rdkflowd rdkipfixd rdksnmpd rdkpcapd rdkprobe rdkbgp; do
    if systemctl is-active --quiet "${svc}.service"; then
        log "  ${svc}: active"
        OK=$((OK+1))
    else
        log "  ${svc}: INACTIVE (check journalctl -u ${svc})"
    fi
done

echo ""
echo "=============================================="
echo " rdkFlow installation complete (v${VERSION})"
echo "=============================================="
echo " Dashboard:    http://127.0.0.1:9500/overview"
echo " Login:        admin / rdkflow (change RDK_ADMIN_PASS)"
echo " Config:       ${CONFIG_DIR}/rdkflow.env"
echo " Binaries:     /usr/local/bin/rdkflowd, rdkipfixd, rdksnmpd, rdkpcapd, rdkprobe, rdkbgp"
echo " Services:     systemctl status rdkflowd rdkipfixd rdksnmpd rdkpcapd rdkprobe rdkbgp"
echo " Active:       ${OK}/6 services"
echo "=============================================="

if [ "${OK}" -lt 6 ]; then
    err "Some services failed to start. Review logs with: journalctl -u <service> -f"
fi
