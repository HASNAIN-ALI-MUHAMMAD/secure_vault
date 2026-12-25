#!/usr/bin/env bash
# SecureVault Micro-Finance — Linux Server Hardening & Default-Deny UFW Policy
# Aligned with Lab 14 (Firewall Configuration & Nmap Verification)

set -euo pipefail

LAN_SUBNET="192.168.10.0/24"
ITOPS_IP="192.168.10.30"

echo "=== Applying SecureVault Default-Deny UFW Policy ==="
sudo ufw --force reset
sudo ufw default deny incoming
sudo ufw default allow outgoing

# Allow HTTPS only from office LAN
sudo ufw allow from "$LAN_SUBNET" to any port 443 proto tcp comment "SecureVault HTTPS LAN"
sudo ufw allow from "$LAN_SUBNET" to any port 8443 proto tcp comment "SecureVault HTTPS Dev"

# Restrict SSH strictly to IT Operations Workstation (.30)
sudo ufw allow from "$ITOPS_IP" to any port 22 proto tcp comment "SSH IT Ops Only"

# Explicitly deny plaintext HTTP & legacy protocols
sudo ufw deny 80/tcp
sudo ufw deny 21/tcp
sudo ufw deny 23/tcp

sudo ufw logging on
sudo ufw --force enable
sudo ufw status verbose

echo "Verify with Nmap: nmap -sV -p 21,22,23,80,443,8443 192.168.10.10"
