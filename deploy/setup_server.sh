#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SRC_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
APP_DIR="${APP_DIR:-/opt/mg4-proxy}"
SERVER_IP="${SERVER_IP:-SERVER_IP}"
RULES_FILE="${RULES_FILE:-store_rules.json}"

echo "[*] 源目录: $SRC_DIR"
echo "[*] 安装目录: $APP_DIR"
echo "[*] DNS 指向: $SERVER_IP"

command -v apt-get >/dev/null || { echo "[!] 需要 apt 系发行版"; exit 1; }
apt-get update -y
apt-get install -y python3 python3-pip dnsmasq ufw

python3 -m pip install --upgrade pip
python3 -m pip install cryptography brotli

install -d "$APP_DIR"
install -m 644 "$SRC_DIR/proxy_server.py" "$APP_DIR/"
install -m 644 "$SRC_DIR/$RULES_FILE" "$APP_DIR/store_rules.json"
cp -r "$SRC_DIR/pki" "$APP_DIR/"
if [ -d "$SRC_DIR/apk" ]; then cp -r "$SRC_DIR/apk" "$APP_DIR/"; else install -d "$APP_DIR/apk"; fi

install -m 644 "$SCRIPT_DIR/proxy.service" /etc/systemd/system/mg4-proxy.service
sed -e "s|SERVER_IP|$SERVER_IP|g" -e "s|/opt/mg4-proxy|$APP_DIR|g" "$SCRIPT_DIR/dnsmasq.conf.example" > /etc/dnsmasq.conf

systemctl daemon-reload
systemctl enable --now mg4-proxy
systemctl enable --now dnsmasq
ufw allow 443/tcp >/dev/null || true
ufw allow 53/udp >/dev/null || true

echo "[OK] 完成。检查: systemctl status mg4-proxy && journalctl -u mg4-proxy -f"
