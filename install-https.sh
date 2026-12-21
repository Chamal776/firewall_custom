#!/usr/bin/env bash
# Local-LAN TLS proxy; certificate is self-signed until a trusted one is installed.
set -Eeuo pipefail
[[ $EUID -eq 0 ]] || { echo 'Run with sudo' >&2; exit 1; }
ip -4 addr show dev br0 | grep -q '10.5.200.200/16' || { echo 'Management IP missing.' >&2; exit 1; }
curl -fsS --max-time 5 -o /dev/null http://127.0.0.1:8787/login || { echo 'Dashboard is not running.' >&2; exit 1; }
[[ ! -e /etc/nginx/conf.d/aegira.conf ]] || { echo 'Aegira HTTPS config already exists; inspect before replacing.' >&2; exit 1; }
if ss -lnt | grep -qE '[:.]8443[[:space:]]'; then echo 'Port 8443 is in use.' >&2; exit 1; fi
export DEBIAN_FRONTEND=noninteractive
apt-get install -y nginx openssl
if [[ -L /etc/nginx/sites-enabled/default && "$(readlink -f /etc/nginx/sites-enabled/default)" == /etc/nginx/sites-available/default ]]; then
  unlink /etc/nginx/sites-enabled/default
fi
install -d -m 0700 /etc/ssl/firewallcentral
if [[ ! -f /etc/ssl/firewallcentral/server.key || ! -f /etc/ssl/firewallcentral/server.crt ]]; then
  openssl req -x509 -newkey rsa:3072 -sha256 -nodes -days 3650 \
    -subj '/CN=10.5.200.200' -addext 'subjectAltName=IP:10.5.200.200' \
    -addext 'extendedKeyUsage=serverAuth' \
    -keyout /etc/ssl/firewallcentral/server.key -out /etc/ssl/firewallcentral/server.crt
  chmod 0600 /etc/ssl/firewallcentral/server.key
fi
cat > /etc/nginx/conf.d/aegira.conf <<'NGINX'
server {
    listen 10.5.200.200:8443 ssl;
    server_name 10.5.200.200;
    ssl_certificate /etc/ssl/firewallcentral/server.crt;
    ssl_certificate_key /etc/ssl/firewallcentral/server.key;
    ssl_protocols TLSv1.2 TLSv1.3;
    allow 10.5.0.0/16;
    deny all;
    location / {
        proxy_pass http://127.0.0.1:8787;
        proxy_http_version 1.1;
        proxy_set_header Host $http_host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto https;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_read_timeout 90s;
    }
}
NGINX
if ! nginx -t; then rm -f /etc/nginx/conf.d/aegira.conf; exit 1; fi
systemctl enable nginx
if systemctl is-active --quiet nginx; then systemctl reload nginx; else systemctl start nginx; fi
openssl x509 -in /etc/ssl/firewallcentral/server.crt -noout -fingerprint -sha256
echo 'Dashboard: https://10.5.200.200:8443/ (self-signed certificate; import/trust fingerprint if appropriate)'
