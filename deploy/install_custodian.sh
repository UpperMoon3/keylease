#!/bin/sh
# Installs a KeyLease custodian (lease.server) as a systemd service on a
# fresh Ubuntu 22.04/24.04 host. Run as root from a directory that holds the
# repository's lease/ package and requirements.txt:
#   sh install_custodian.sh CID [PORT]
set -e
CID=${1:?custodian id}; PORT=${2:-8443}
apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq python3-venv curl >/dev/null
install -d /opt/keylease && cp -r lease requirements.txt /opt/keylease/
python3 -m venv /opt/keylease/venv
/opt/keylease/venv/bin/pip install -q --upgrade pip
/opt/keylease/venv/bin/pip install -q "cryptography==51.0.1"
cat > /etc/systemd/system/keylease.service <<UNIT
[Unit]
Description=KeyLease custodian $CID
After=network-online.target
[Service]
WorkingDirectory=/opt/keylease
ExecStart=/opt/keylease/venv/bin/python -m lease.server --cid $CID --port $PORT --state /opt/keylease/state
Restart=on-failure
[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload && systemctl enable -q --now keylease
command -v ufw >/dev/null && ufw status | grep -q active && ufw allow "$PORT"/tcp >/dev/null || true
sleep 2; journalctl -u keylease -o cat -n 5 | grep '"pin"' | tail -1
