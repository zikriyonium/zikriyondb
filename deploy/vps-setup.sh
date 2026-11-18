#!/usr/bin/env bash
# One-time setup of a fresh Ubuntu 24.04 VPS for the ZikriyonDB relay.
# Run as root:   bash deploy/vps-setup.sh
set -euo pipefail

if [ "$(id -u)" -ne 0 ]; then
  echo "run as root: sudo bash $0" >&2
  exit 1
fi

export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get -y upgrade
apt-get -y install ufw caddy certbot rsync build-essential pkg-config curl git \
                   dnsutils openssl unattended-upgrades fail2ban

# A swap file makes Rust builds possible on 1-2 GB machines.
if [ "$(swapon --show | wc -l)" -eq 0 ]; then
  fallocate -l 2G /swapfile
  chmod 600 /swapfile
  mkswap /swapfile
  swapon /swapfile
  echo '/swapfile none swap sw 0 0' >> /etc/fstab
fi

# Service account and folders.
getent group zikriyon >/dev/null || groupadd --system zikriyon
id zikriyon >/dev/null 2>&1 || useradd --system --gid zikriyon \
  --home /var/lib/zikriyon-relay --shell /usr/sbin/nologin zikriyon
install -d -m 750 -o zikriyon -g zikriyon /var/lib/zikriyon-relay
install -d -m 750 -o root -g zikriyon /etc/zikriyon/tls
install -d -m 755 /var/www/acme /var/www/zikriyondb

# Firewall: SSH (rate limited), HTTP, HTTPS and the tunnel port.
ufw default deny incoming
ufw default allow outgoing
ufw limit 22/tcp
ufw allow 80/tcp
ufw allow 443/tcp
ufw allow 7861/tcp
ufw --force enable

systemctl enable --now fail2ban
echo "Setup done. Next: copy the source, build, and install the binaries."