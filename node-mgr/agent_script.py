"""Sing-box server inbound generator and node sync script templates."""

import os
import sys
import json
import uuid
import sqlite3
import secrets
import base64
import time
import subprocess
import urllib.parse
import urllib.request
import concurrent.futures
import threading
import socket
import ssl
import re
import io
import zipfile
import shutil
import html
import gzip
import hashlib
from contextlib import contextmanager
from datetime import datetime, timezone
import config
from db_ops import get_active_users

def build_sing_box_config(nodes_for_server):
    inbounds = []
    seen_ports = set()
    cert_path = "/etc/sing-box/cert.pem"
    key_path = "/etc/sing-box/cert.key"

    # Gather all active users from subscriptions to allow multi-user authorization
    active_users = get_active_users()
    user_outbound_tags = set()

    for n in nodes_for_server:
        if not n.get("enabled"):
            continue
        if n.get("is_external") or n.get("server_uuid") == "external":
            continue
        proto = n.get("protocol")
        if proto == "tsubasa":
            continue
        port = n.get("port")
        if port in seen_ports:
            continue
        seen_ports.add(port)
        tag = f"{proto}-{n.get('id')}"
        default_u = n.get("uuid_or_passwd")
        sni = n.get("sni") or "addons.mozilla.org"

        users_list = []
        active_uuids = set()
        for u in active_users:
            active_uuids.add(u["uuid"])
            user_outbound_tags.add(u["id"])
            if proto == "vless_reality":
                users_list.append({"name": f"sub_{u['id']}", "uuid": u["uuid"], "flow": n.get("flow") or "xtls-rprx-vision"})
            elif proto == "hysteria2":
                users_list.append({"name": f"sub_{u['id']}", "password": u["uuid"]})
            elif proto == "tuic":
                users_list.append({"name": f"sub_{u['id']}", "uuid": u["uuid"], "password": u["uuid"]})
            elif proto == "trojan":
                users_list.append({"name": f"sub_{u['id']}", "password": u["uuid"]})
            elif proto == "vmess_ws":
                users_list.append({"name": f"sub_{u['id']}", "uuid": u["uuid"]})

        if default_u and default_u not in active_uuids:
            if proto == "vless_reality":
                users_list.append({"name": "default", "uuid": default_u, "flow": n.get("flow") or "xtls-rprx-vision"})
            elif proto == "hysteria2":
                users_list.append({"name": "default", "password": default_u})
            elif proto == "tuic":
                users_list.append({"name": "default", "uuid": default_u, "password": default_u})
            elif proto == "trojan":
                users_list.append({"name": "default", "password": default_u})
            elif proto == "vmess_ws":
                users_list.append({"name": "default", "uuid": default_u})
        
        if proto == "vless_reality":
            inbounds.append({
                "type": "vless",
                "tag": tag,
                "listen": "::",
                "listen_port": port,
                "users": users_list,
                "tls": {
                    "enabled": True,
                    "server_name": sni,
                    "reality": {
                        "enabled": True,
                        "handshake": {
                            "server": sni,
                            "server_port": 443
                        },
                        "private_key": n.get("private_key"),
                        "short_id": [n.get("short_id") or ""]
                    }
                }
            })
        elif proto == "hysteria2":
            inbounds.append({
                "type": "hysteria2",
                "tag": tag,
                "listen": "::",
                "listen_port": port,
                "users": users_list,
                "tls": {
                    "enabled": True,
                    "certificate_path": cert_path,
                    "key_path": key_path
                }
            })
        elif proto == "tuic":
            inbounds.append({
                "type": "tuic",
                "tag": tag,
                "listen": "::",
                "listen_port": port,
                "users": users_list,
                "congestion_control": "bbr",
                "tls": {
                    "enabled": True,
                    "certificate_path": cert_path,
                    "key_path": key_path
                }
            })
        elif proto == "trojan":
            inbounds.append({
                "type": "trojan",
                "tag": tag,
                "listen": "::",
                "listen_port": port,
                "users": users_list,
                "tls": {
                    "enabled": True,
                    "certificate_path": cert_path,
                    "key_path": key_path
                }
            })
        elif proto == "vmess_ws":
            inbounds.append({
                "type": "vmess",
                "tag": tag,
                "listen": "::",
                "listen_port": port,
                "users": users_list,
                "transport": {
                    "type": "ws",
                    "path": n.get("ws_path") or "/vmess"
                }
            })

    outbounds = [{"type": "direct", "tag": f"out-sub-{uid}"} for uid in sorted(user_outbound_tags)]
    outbounds.append({"type": "direct", "tag": "direct"})

    route_rules = [{"auth_user": [f"sub_{uid}"], "outbound": f"out-sub-{uid}"} for uid in sorted(user_outbound_tags)]
    if user_outbound_tags:
        route_rules.append({"auth_user": ["default"], "outbound": f"out-sub-{min(user_outbound_tags)}"})

    config = {
        "log": {"level": "warn", "timestamp": True},
        "experimental": {
            "clash_api": {
                "external_controller": "127.0.0.1:9090"
            }
        },
        "inbounds": inbounds,
        "outbounds": outbounds
    }
    if route_rules:
        config["route"] = {
            "rules": route_rules,
            "final": "direct"
        }
    return config

INSTALL_SCRIPT_TEMPLATE = r'''#!/bin/bash
set -e

# Komari & Sing-box All-In-One Installer (Universal: systemd & OpenRC/Alpine musl/glibc)
# Domain: {DOMAIN}

TOKEN=""
MASTER_URL="https://{DOMAIN}"
INSTALL_PROBE=1
INSTALL_SINGBOX=1
INSTALL_REALM=0
ENABLE_BBR=1
CUSTOM_IP=""
CUSTOM_IPV6=""

EXTRA_ARGS=()
while [[ $# -gt 0 ]]; do
  case $1 in
    --token|-t)
      TOKEN="$2"
      shift 2
      ;;
    -e|--endpoint)
      MASTER_URL="$2"
      shift 2
      ;;
    --ip|-ip|--custom-ipv4)
      CUSTOM_IP="$2"
      shift 2
      ;;
    --ipv6|-ipv6|--custom-ipv6|-6)
      CUSTOM_IPV6="$2"
      shift 2
      ;;
    --skip-probe)
      INSTALL_PROBE=0
      shift
      ;;
    --skip-singbox)
      INSTALL_SINGBOX=0
      shift
      ;;
    --with-realm|--install-realm)
      INSTALL_REALM=1
      shift
      ;;
    --skip-bbr)
      ENABLE_BBR=0
      shift
      ;;
    *)
      EXTRA_ARGS+=("$1")
      shift
      ;;
  esac
done

if [ -z "$TOKEN" ]; then
  echo "[Error] --token is required!"
  echo "Usage: curl -fsSL $MASTER_URL/install-node.sh | bash -s -- --token <KOMARI_SERVER_TOKEN>"
  exit 1
fi

# 0. Intelligent IP Detection & Cloudflare WARP Shield (永恒防错机制)
if [ -z "$CUSTOM_IP" ]; then
  DEF_IF=$(ip route show default 2>/dev/null | grep -v 'warp\|wgcf' | head -n1 | awk '{for(i=1;i<=NF;i++) if($i=="dev") print $(i+1)}')
  if [ -n "$DEF_IF" ]; then
    NIC_IP=$(ip -4 addr show dev "$DEF_IF" scope global 2>/dev/null | grep -oE 'inet [0-9]+\.[0-9]+\.[0-9]+\.[0-9]+' | head -n1 | awk '{print $2}')
    EGRESS_IP=$(curl -s4 -m 3 https://api.ipify.org 2>/dev/null || curl -s4 -m 3 https://ifconfig.me 2>/dev/null || true)
    if [[ "$EGRESS_IP" =~ ^104\.28\. ]] || [[ "$EGRESS_IP" =~ ^162\.158\. ]] || [[ "$EGRESS_IP" =~ ^172\.(6[4-9]|7[0-1])\. ]]; then
      if [ -n "$NIC_IP" ] && ! [[ "$NIC_IP" =~ ^(10\.|172\.(1[6-9]|2[0-9]|3[0-1])\.|192\.168\.|100\.(6[4-9]|[7-9][0-9]|1[0-1][0-9]|12[0-7])\.) ]]; then
        CUSTOM_IP="$NIC_IP"
        echo "[WARP Shield] 检测到当前出口为 Cloudflare WARP 虚拟 IP ($EGRESS_IP)，已自动锁定物理网卡公网 IP: $CUSTOM_IP"
      fi
    fi
  fi
fi

# Detect public IPv6 address (Global unicast 2000::/3 or public API)
if [ -z "$CUSTOM_IPV6" ]; then
  # 1. Check all network interfaces for global unicast IPv6 starting with 2 or 3
  NIC_IPV6=$(ip -6 -o addr show scope global 2>/dev/null | grep -v 'warp\|wgcf' | awk '{print $4}' | cut -d/ -f1 | grep -E '^[23][0-9a-fA-F]{3}:' | head -n1)
  if [ -n "$NIC_IPV6" ]; then
    CUSTOM_IPV6="$NIC_IPV6"
  fi
fi
if [ -z "$CUSTOM_IPV6" ]; then
  # 2. Check default IPv6 route interface
  DEF_IF6=$(ip -6 route show default 2>/dev/null | grep -v 'warp\|wgcf' | head -n1 | awk '{for(i=1;i<=NF;i++) if($i=="dev") print $(i+1)}')
  if [ -n "$DEF_IF6" ]; then
    NIC_IPV6_DEF=$(ip -6 addr show dev "$DEF_IF6" scope global 2>/dev/null | grep -v 'fd..:' | grep -v 'fe80:' | grep -oE 'inet6 [0-9a-fA-F:]+' | head -n1 | awk '{print $2}')
    if [ -n "$NIC_IPV6_DEF" ]; then
      CUSTOM_IPV6="$NIC_IPV6_DEF"
    fi
  fi
fi
if [ -z "$CUSTOM_IPV6" ]; then
  # 3. Query multiple external public IPv6 mirrors
  EGRESS_IPV6=$(curl -s6 -m 4 https://api64.ipify.org 2>/dev/null || curl -s6 -m 4 https://ifconfig.me 2>/dev/null || curl -s6 -m 4 https://icanhazip.com 2>/dev/null || curl -s6 -m 4 https://ipv6.icanhazip.com 2>/dev/null || wget -6 -qO- https://api64.ipify.org 2>/dev/null || true)
  if [[ "$EGRESS_IPV6" =~ : ]] && ! [[ "$EGRESS_IPV6" =~ ^(fd|fe80) ]]; then
    CUSTOM_IPV6="$EGRESS_IPV6"
  fi
fi

if [ -n "$CUSTOM_IP" ] || [ -n "$CUSTOM_IPV6" ]; then
  echo "[Info] 本机公网入站 IPv4: ${CUSTOM_IP:-未分配}, IPv6: ${CUSTOM_IPV6:-未分配}"
  curl -s -m 6 -H "X-Agent-Token: $TOKEN" "$MASTER_URL/api/node-mgr/agent/set-server-ip?ip=$CUSTOM_IP&ipv6=$CUSTOM_IPV6" >/dev/null 2>&1 || true
fi

echo "======================================================"
echo " Starting Komari + Sing-box Node Agent Installation   "
echo "======================================================"

# Detect init system & libc type
INIT_SYSTEM="systemd"
if [ -f /etc/alpine-release ] || (command -v rc-service >/dev/null 2>&1 && ! command -v systemctl >/dev/null 2>&1); then
  INIT_SYSTEM="openrc"
fi
echo "[Info] Detected init system: $INIT_SYSTEM"

# 1. Install prerequisites
echo "[1/5] Installing system dependencies..."
if [ -x "$(command -v apt-get)" ]; then
  apt-get update -qq && apt-get install -y -qq curl wget tar openssl jq python3 ca-certificates >/dev/null 2>&1 || true
elif [ -x "$(command -v yum)" ]; then
  yum install -y curl wget tar openssl jq python3 ca-certificates >/dev/null 2>&1 || true
elif [ -x "$(command -v dnf)" ]; then
  dnf install -y curl wget tar openssl jq python3 ca-certificates >/dev/null 2>&1 || true
elif [ -x "$(command -v apk)" ]; then
  apk update >/dev/null 2>&1 || true
  apk add --no-cache curl wget tar openssl jq python3 bash ca-certificates gcompat >/dev/null 2>&1 || true
fi

# 2. Enable TCP BBR Congestion Control
if [ "$ENABLE_BBR" -eq 1 ]; then
  echo "[2/5] Optimizing TCP congestion control: Checking & Enabling BBR..."
  CURRENT_CC=$(sysctl -n net.ipv4.tcp_congestion_control 2>/dev/null || true)
  if [ "$CURRENT_CC" = "bbr" ]; then
    echo "[Info] TCP BBR is already enabled and active."
  else
    modprobe tcp_bbr >/dev/null 2>&1 || true
    if [ -d /etc/modules-load.d ]; then
      echo "tcp_bbr" > /etc/modules-load.d/bbr.conf 2>/dev/null || true
    fi

    sed -i '/net.core.default_qdisc/d' /etc/sysctl.conf 2>/dev/null || true
    sed -i '/net.ipv4.tcp_congestion_control/d' /etc/sysctl.conf 2>/dev/null || true
    echo "net.core.default_qdisc = fq" >> /etc/sysctl.conf
    echo "net.ipv4.tcp_congestion_control = bbr" >> /etc/sysctl.conf

    if [ -d /etc/sysctl.d ]; then
      echo "net.core.default_qdisc = fq" > /etc/sysctl.d/99-bbr.conf 2>/dev/null || true
      echo "net.ipv4.tcp_congestion_control = bbr" >> /etc/sysctl.d/99-bbr.conf 2>/dev/null || true
    fi

    sysctl -w net.core.default_qdisc=fq >/dev/null 2>&1 || true
    sysctl -w net.ipv4.tcp_congestion_control=bbr >/dev/null 2>&1 || true
    sysctl -e -p /etc/sysctl.conf >/dev/null 2>&1 || sysctl --system >/dev/null 2>&1 || true

    NEW_CC=$(sysctl -n net.ipv4.tcp_congestion_control 2>/dev/null || true)
    if [ "$NEW_CC" = "bbr" ]; then
      echo "[Success] TCP BBR congestion control successfully enabled and persisted!"
    else
      echo "[Notice] Failed to activate BBR (current: ${NEW_CC:-unknown}), kernel may lack tcp_bbr module or virtualization container (LXC/OpenVZ) is restricted."
    fi
  fi
fi

# 3. Install Sing-box core
if [ "$INSTALL_SINGBOX" -eq 1 ]; then
  echo "[3/5] Installing Sing-box high performance core..."
ARCH=$(uname -m)
case $ARCH in
  x86_64) SING_ARCH="amd64" ;;
  aarch64|arm64) SING_ARCH="arm64" ;;
  *) echo "Unsupported arch: $ARCH"; exit 1 ;;
esac

MUSL_SUFFIX=""
if [ -f /etc/alpine-release ] || (ldd --version 2>&1 | grep -qi musl); then
  MUSL_SUFFIX="-musl"
  echo "[Info] Musl libc detected (Alpine), using musl binary build"
fi

mkdir -p /etc/sing-box
if [ ! -f /etc/sing-box/cert.key ] || [ ! -f /etc/sing-box/cert.pem ]; then
  if command -v openssl >/dev/null 2>&1; then
    openssl req -x509 -newkey rsa:2048 -nodes -keyout /etc/sing-box/cert.key -out /etc/sing-box/cert.pem -days 3650 \
      -subj "/CN=bing.com" \
      -addext "subjectAltName=DNS:bing.com,DNS:*.bing.com,DNS:addons.mozilla.org,DNS:gateway.icloud.com,DNS:www.apple.com,IP:127.0.0.1" >/dev/null 2>&1 || \
    openssl req -x509 -newkey rsa:2048 -nodes -keyout /etc/sing-box/cert.key -out /etc/sing-box/cert.pem -days 3650 \
      -subj "/CN=bing.com" >/dev/null 2>&1 || true
  fi
fi

# Ensure sing-box binary is valid and runnable
if [ ! -f /usr/local/bin/sing-box ] || ! /usr/local/bin/sing-box version >/dev/null 2>&1; then
  echo "Downloading Sing-box binary (${SING_ARCH}${MUSL_SUFFIX})..."
  mkdir -p /usr/local/bin
  TAR_URL="https://github.com/SagerNet/sing-box/releases/download/v1.14.4/sing-box-1.14.4-linux-${SING_ARCH}${MUSL_SUFFIX}.tar.gz"
  rm -f /tmp/sing-box.tar.gz

  HAS_IPV4_OUT=0
  if command -v curl >/dev/null 2>&1 && curl -s4 -m 2 https://api.ipify.org >/dev/null 2>&1; then
    HAS_IPV4_OUT=1
  fi
  if [ "$HAS_IPV4_OUT" -eq 1 ]; then
    SB_URLS=("https://ghfast.top/${TAR_URL}" "${TAR_URL}" "${MASTER_URL}/api/node-mgr/dl/sing-box-1.14.4-linux-${SING_ARCH}${MUSL_SUFFIX}.tar.gz")
  else
    echo "[Info] IPv6-only environment detected, prioritizing Master cached mirror..."
    SB_URLS=("${MASTER_URL}/api/node-mgr/dl/sing-box-1.14.4-linux-${SING_ARCH}${MUSL_SUFFIX}.tar.gz" "https://ghfast.top/${TAR_URL}")
  fi

  for dl_url in "${SB_URLS[@]}"; do
    echo "[Info] Trying Sing-box download from: ${dl_url}"
    if command -v curl >/dev/null 2>&1; then
      curl -fsSL -m 45 "$dl_url" -o /tmp/sing-box.tar.gz 2>/dev/null && [ -s /tmp/sing-box.tar.gz ] && break
    elif command -v wget >/dev/null 2>&1; then
      wget -qO /tmp/sing-box.tar.gz -T 45 "$dl_url" 2>/dev/null && [ -s /tmp/sing-box.tar.gz ] && break
    fi
    rm -f /tmp/sing-box.tar.gz
  done

  if [ -s /tmp/sing-box.tar.gz ]; then
    tar -xzf /tmp/sing-box.tar.gz -C /tmp
    cp /tmp/sing-box-*/sing-box /usr/local/bin/sing-box
    chmod +x /usr/local/bin/sing-box
    rm -rf /tmp/sing-box*
    echo "[Success] Sing-box binary installed."
  else
    echo "[Warning] Failed to download Sing-box binary from all sources!"
  fi
fi

# Ensure base empty config
if [ ! -f /etc/sing-box/config.json ]; then
  echo '{"log":{"level":"warn"},"inbounds":[],"outbounds":[{"type":"direct","tag":"direct"}]}' > /etc/sing-box/config.json
fi

# Configure Sing-box Service
if [ "$INIT_SYSTEM" = "openrc" ]; then
  cat << 'EOF' > /etc/init.d/sing-box
#!/sbin/openrc-run
name="Sing-box Service"
description="Sing-box Service"
command="/usr/local/bin/sing-box"
command_args="run -c /etc/sing-box/config.json"
pidfile="/run/sing-box.pid"
supervisor=supervise-daemon
supervise_daemon_args="--respawn-max 0 --respawn-delay 5"

depend() {
    need net
    after network
}
EOF
  chmod +x /etc/init.d/sing-box
  rc-update add sing-box default >/dev/null 2>&1 || true
  rc-service sing-box restart >/dev/null 2>&1 || rc-service sing-box start >/dev/null 2>&1 || true
else
  mkdir -p /etc/systemd/system
  cat << EOF > /etc/systemd/system/sing-box.service
[Unit]
Description=Sing-box Service
After=network.target

[Service]
Type=simple
ExecStart=/usr/local/bin/sing-box run -c /etc/sing-box/config.json
Restart=always
RestartSec=3
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload
  systemctl enable sing-box.service >/dev/null 2>&1 || true
  systemctl restart sing-box.service || true
fi

fi

# 4. Install Komari Monitor Agent using official installer
if [ "$INSTALL_PROBE" -eq 1 ]; then
  echo "[4/5] Installing Komari Monitor Agent..."
  # Clean up any prior/duplicate komari-agent units or processes before reinstalling
  if [ "$INIT_SYSTEM" = "openrc" ]; then
    for svc in /etc/init.d/komari-agent*; do
      [ -e "$svc" ] || continue
      sname=$(basename "$svc")
      rc-service "$sname" stop >/dev/null 2>&1 || true
      rc-update del "$sname" default >/dev/null 2>&1 || true
    done
  else
    for unit_f in /etc/systemd/system/komari-agent*.service /lib/systemd/system/komari-agent*.service; do
      [ -e "$unit_f" ] || continue
      uname_svc=$(basename "$unit_f")
      systemctl stop "$uname_svc" >/dev/null 2>&1 || true
      systemctl disable "$uname_svc" >/dev/null 2>&1 || true
      rm -f "$unit_f"
    done
    systemctl daemon-reload >/dev/null 2>&1 || true
  fi
DOWNLOADER=""
if command -v curl >/dev/null 2>&1; then
  DOWNLOADER="curl -fsSL -m 20"
elif command -v wget >/dev/null 2>&1; then
  DOWNLOADER="wget -qO- -T 20"
fi
PROBE_ARGS=("-e" "$MASTER_URL" "-t" "$TOKEN")
if [ -n "$CUSTOM_IP" ]; then
  PROBE_ARGS+=("--custom-ipv4" "$CUSTOM_IP")
fi
if [ -n "$CUSTOM_IPV6" ]; then
  PROBE_ARGS+=("--custom-ipv6" "$CUSTOM_IPV6")
fi

RAW_AGENT_URL="https://raw.githubusercontent.com/komari-monitor/komari-agent/refs/heads/main/install.sh"
HAS_IPV4_OUT=0
if command -v curl >/dev/null 2>&1 && curl -s4 -m 2 https://api.ipify.org >/dev/null 2>&1; then
  HAS_IPV4_OUT=1
fi

if [ "$HAS_IPV4_OUT" -eq 1 ]; then
  AGENT_SCRIPT=""
  if [ -n "$DOWNLOADER" ]; then
    AGENT_SCRIPT=$($DOWNLOADER "https://ghfast.top/${RAW_AGENT_URL}" 2>/dev/null || true)
    if [ -z "$AGENT_SCRIPT" ] || ! echo "$AGENT_SCRIPT" | grep -q "komari"; then
      AGENT_SCRIPT=$($DOWNLOADER "${RAW_AGENT_URL}" 2>/dev/null || true)
    fi
  fi
  if [ -n "$AGENT_SCRIPT" ]; then
    echo "$AGENT_SCRIPT" | bash -s -- "${PROBE_ARGS[@]}" "${EXTRA_ARGS[@]}" || true
  fi
else
  echo "[Info] IPv6-only host detected: skipping IPv4-only GitHub agent mirrors, using Master proxy cache..."
fi

# Master Proxy Fallback (for IPv6-only servers or GitHub-blocked regions)
if [ ! -x /opt/komari/agent ]; then
  case $(uname -m) in
    x86_64|amd64) A_ARCH="amd64" ;;
    aarch64|arm64) A_ARCH="arm64" ;;
    *) A_ARCH="amd64" ;;
  esac
  mkdir -p /opt/komari
  AGENT_DL_URL="${MASTER_URL}/api/node-mgr/dl/komari-agent-linux-${A_ARCH}"
  echo "[Info] Downloading komari-agent from Master cache: ${AGENT_DL_URL}"
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL -m 45 "$AGENT_DL_URL" -o /opt/komari/agent || true
  elif command -v wget >/dev/null 2>&1; then
    wget -qO /opt/komari/agent -T 45 "$AGENT_DL_URL" || true
  fi
  if [ -s /opt/komari/agent ]; then
    chmod +x /opt/komari/agent
    AGENT_CMD_LINE="/opt/komari/agent"
    for arg in "${PROBE_ARGS[@]}" "${EXTRA_ARGS[@]}"; do
      AGENT_CMD_LINE="${AGENT_CMD_LINE} ${arg}"
    done
    if [ "$INIT_SYSTEM" = "openrc" ]; then
      cat << EOF > /etc/init.d/komari-agent
#!/sbin/openrc-run
name="Komari Agent Service"
command="/opt/komari/agent"
command_args="${AGENT_CMD_LINE#/opt/komari/agent }"
directory="/opt/komari"
pidfile="/run/komari-agent.pid"
supervisor=supervise-daemon
depend() {
    need net
    after network
}
EOF
      chmod +x /etc/init.d/komari-agent
      rc-update add komari-agent default >/dev/null 2>&1 || true
      rc-service komari-agent restart >/dev/null 2>&1 || rc-service komari-agent start >/dev/null 2>&1 || true
    else
      cat << EOF > /etc/systemd/system/komari-agent.service
[Unit]
Description=Komari Agent Service
After=network.target

[Service]
Type=simple
ExecStart=${AGENT_CMD_LINE}
WorkingDirectory=/opt/komari
Restart=always
RestartSec=5
User=root

[Install]
WantedBy=multi-user.target
EOF
      systemctl daemon-reload
      systemctl enable komari-agent.service >/dev/null 2>&1 || true
      systemctl restart komari-agent.service || true
    fi
    echo "[Success] Komari Agent installed & started via Master IPv6-capable cache!"
  else
    echo "[Error] Failed to download komari-agent from ${AGENT_DL_URL}!"
  fi
fi

fi

# 5. Install Node-Sync Agent Daemon
if [ "$INSTALL_SINGBOX" -eq 1 ] || [ "$INSTALL_REALM" -eq 1 ]; then
  echo "[5/5] Installing Node Configuration Sync Daemon..."
  if [ "$INIT_SYSTEM" = "openrc" ]; then
    rc-service komari-pro-node-sync stop >/dev/null 2>&1 || true
    rc-service komari-node-sync stop >/dev/null 2>&1 || true
    rc-update del komari-node-sync default >/dev/null 2>&1 || true
    rm -f /etc/init.d/komari-node-sync /usr/local/bin/komari-node-sync.sh
  else
    systemctl stop komari-pro-node-sync.service >/dev/null 2>&1 || true
    systemctl stop komari-node-sync.service >/dev/null 2>&1 || true
    systemctl disable komari-node-sync.service >/dev/null 2>&1 || true
    rm -f /etc/systemd/system/komari-node-sync.service /usr/local/bin/komari-node-sync.sh
  fi
  pkill -f komari-pro-node-sync.sh >/dev/null 2>&1 || true
  pkill -f komari-node-sync.sh >/dev/null 2>&1 || true

cat << 'EOF' > /usr/local/bin/komari-pro-node-sync.sh
#!/bin/bash
# Komari Pro Node Sync Service (komari-pro-node-sync)
MASTER_URL="__MASTER_URL__"
TOKEN="__TOKEN__"
CONFIG_FILE="/etc/sing-box/config.json"
MD5_FILE="/etc/sing-box/config.md5"

restart_sing_box() {
  if [ -f "$CONFIG_FILE" ]; then
    PORTS=$(grep -oE '"listen_port"[[:space:]]*:[[:space:]]*[0-9]+' "$CONFIG_FILE" 2>/dev/null | grep -oE '[0-9]+' | sort -u)
    for p in $PORTS; do
      fuser -k -9 ${p}/tcp >/dev/null 2>&1 || true
    done
  fi
  if command -v systemctl >/dev/null 2>&1; then
    systemctl restart sing-box.service >/dev/null 2>&1 || systemctl start sing-box.service >/dev/null 2>&1 || true
  elif command -v rc-service >/dev/null 2>&1; then
    rc-service sing-box restart >/dev/null 2>&1 || {
      killall -9 sing-box >/dev/null 2>&1 || true
      rc-service sing-box zap >/dev/null 2>&1 || true
      rc-service sing-box start >/dev/null 2>&1 || true
    }
  fi
}

restart_realm() {
  if [ -x /usr/local/bin/realm ]; then
    if [ "$INIT_SYSTEM" = "openrc" ] || (command -v rc-service >/dev/null 2>&1 && ! command -v systemctl >/dev/null 2>&1); then
      if [ -f /etc/init.d/realm ]; then
        rc-service realm restart >/dev/null 2>&1 || {
          killall -9 realm >/dev/null 2>&1 || pkill -9 -f "realm -c" >/dev/null 2>&1 || true
          rc-service realm zap >/dev/null 2>&1 || true
          rc-service realm start >/dev/null 2>&1 || true
        }
      fi
    elif command -v systemctl >/dev/null 2>&1; then
      if [ -f /etc/systemd/system/realm.service ]; then
        systemctl restart realm.service >/dev/null 2>&1 || systemctl start realm.service >/dev/null 2>&1 || true
      fi
    fi
  fi
  if ! is_process_running realm && [ -x /usr/local/bin/realm ] && [ -f /etc/realm/config.toml ]; then
    killall -9 realm >/dev/null 2>&1 || pkill -9 -f "realm -c" >/dev/null 2>&1 || true
    (/usr/local/bin/realm -c /etc/realm/config.toml >/dev/null 2>&1 &)
  fi
}

is_process_running() {
  pidof "$1" >/dev/null 2>&1 || killall -0 "$1" >/dev/null 2>&1 || pgrep -x "$1" >/dev/null 2>&1
}

TICK=0
UNAUTH_FAIL_COUNT=0
while true; do
  TICK=$((TICK + 1))
  if [ $TICK -ge 300 ]; then TICK=1; fi

  # 1. Fast Traffic Reporting Loop (Runs EVERY 5 seconds)
  if curl -s -m 2 http://127.0.0.1:9090/connections >/dev/null 2>&1; then
    if command -v python3 >/dev/null 2>&1; then
      python3 - "$MASTER_URL" "$TOKEN" << 'PY_TRAFFIC_EOF' >/dev/null 2>&1 || true
import urllib.request, urllib.parse, json, sys, os, re, time, ssl

STATE_FILE = os.environ.get("KOMARI_SB_STATE_FILE", "").strip()
if not STATE_FILE:
    _legacy_state = "/tmp/sb_traffic_state.json"
    if os.path.exists(_legacy_state):
        try:
            os.unlink(_legacy_state)
        except Exception:
            pass
    for _cand_dir in ("/var/lib/komari-node-sync", "/etc/sing-box"):
        try:
            os.makedirs(_cand_dir, mode=0o700, exist_ok=True)
            if os.access(_cand_dir, os.W_OK | os.X_OK):
                STATE_FILE = os.path.join(_cand_dir, ".sb_traffic_state.json" if _cand_dir == "/etc/sing-box" else "sb_traffic_state.json")
                break
        except Exception:
            continue
    if not STATE_FILE:
        STATE_FILE = "/var/lib/komari-node-sync/sb_traffic_state.json"
try:
    with open(STATE_FILE, "r") as f:
        state = json.load(f)
except Exception:
    state = {}

ip_to_sub = state.get("ip_to_sub") or {}
ipport_to_sub = state.get("ipport_to_sub") or {}
pending = state.get("pending_sessions") or {}
log_offset = int(state.get("log_offset") or 0)
tracked = state.get("conns") or {}
recent_subs = state.get("recent_subs") or {}
last_sub = state.get("last_sub")
now = time.time()

# 1. Parse sing-box access log to map IP/Port directly to user ID
sb_log = "/var/log/sing-box/access.log"
if os.path.exists(sb_log):
    try:
        sz = os.path.getsize(sb_log)
        if sz < log_offset:
            log_offset = 0
        elif sz > 10 * 1024 * 1024:
            with open(sb_log, "w") as f_trunc: pass
            log_offset = 0
        with open(sb_log, "r", encoding="utf-8", errors="ignore") as f:
            f.seek(log_offset)
            for line in f:
                m_cid = re.search(r"\[(\d+)\s+[^\]]+\]", line)
                m_conn = re.search(r"inbound connection from ([\d\.:a-fA-F]+):(\d+)", line)
                m_user = re.search(r"\[(sub_\d+|default)\]", line)
                m_ukw = re.search(r"user:\s*(sub_\d+|default)", line)
                if m_cid:
                    cid = m_cid.group(1)
                    if m_conn:
                        ip = m_conn.group(1).strip()
                        port = m_conn.group(2).strip()
                        if cid in pending and "sub" in pending[cid]:
                            sub = pending.pop(cid)["sub"]
                            ip_to_sub[ip] = sub
                            ipport_to_sub[f"{ip}:{port}"] = sub
                            last_sub = sub
                            recent_subs[str(sub)] = now
                        else:
                            pending[cid] = {"ip": ip, "port": port, "time": now}
                    elif m_user or m_ukw:
                        u_str = (m_user or m_ukw).group(1)
                        sub = 1 if u_str == "default" else int(u_str.replace("sub_", ""))
                        if cid in pending and "ip" in pending[cid]:
                            sess = pending.pop(cid)
                            ip = sess["ip"]
                            port = sess["port"]
                            ip_to_sub[ip] = sub
                            ipport_to_sub[f"{ip}:{port}"] = sub
                            last_sub = sub
                            recent_subs[str(sub)] = now
                        else:
                            pending[cid] = {"sub": sub, "time": now}
                elif m_conn and (m_user or m_ukw):
                    ip = m_conn.group(1).strip()
                    port = m_conn.group(2).strip()
                    u_str = (m_user or m_ukw).group(1)
                    sub = 1 if u_str == "default" else int(u_str.replace("sub_", ""))
                    ip_to_sub[ip] = sub
                    ipport_to_sub[f"{ip}:{port}"] = sub
                    last_sub = sub
                    recent_subs[str(sub)] = now
            log_offset = f.tell()
    except Exception:
        pass

for k in list(pending.keys()):
    if now - pending[k].get("time", 0) > 60:
        pending.pop(k, None)
if len(ip_to_sub) > 500:
    ip_to_sub = dict(list(ip_to_sub.items())[-200:])
if len(ipport_to_sub) > 2000:
    ipport_to_sub = dict(list(ipport_to_sub.items())[-500:])

# 2. Query Clash API for active sockets and global byte totals
try:
    req = urllib.request.Request("http://127.0.0.1:9090/connections")
    with urllib.request.urlopen(req, timeout=2) as resp:
        data = json.loads(resp.read().decode())
except Exception:
    sys.exit(0)

dl_total = int(data.get("downloadTotal") or 0)
up_total = int(data.get("uploadTotal") or 0)
global_total = dl_total + up_total

current_ids = set()
deltas = {}
node_deltas = {}
active_clients = {}
conn_lookup = []
sum_active_deltas = 0

def extract_node_id(c):
    meta = c.get("metadata") or {}
    inb = str(meta.get("inbound") or meta.get("inboundTag") or "")
    m = re.search(r"-(\d+)$", inb)
    if m:
        try: return int(m.group(1))
        except ValueError: pass
    dst_port = meta.get("destinationPort")
    if dst_port:
        try: return int(dst_port)
        except ValueError: pass
    return None

def extract_sub_id(c):
    for ch in c.get("chains") or []:
        s_ch = str(ch)
        if "out-sub-" in s_ch:
            m = re.search(r"out-sub-(\d+)", s_ch)
            if m: return int(m.group(1))

    rule = str(c.get("rule") or "")
    m = re.search(r"sub_(\d+)", rule)
    if m: return int(m.group(1))

    rp = str(c.get("rulePayload") or "")
    m = re.search(r"sub_(\d+)", rp)
    if m: return int(m.group(1))

    meta = c.get("metadata") or {}
    src_ip = meta.get("sourceIP") or ""
    src_port = str(meta.get("sourcePort") or "")
    if src_ip and src_port and f"{src_ip}:{src_port}" in ipport_to_sub:
        return ipport_to_sub[f"{src_ip}:{src_port}"]
    if src_ip and src_ip in ip_to_sub:
        return ip_to_sub[src_ip]

    meta_user = str(meta.get("user") or "")
    if meta_user.startswith("sub_"):
        try: return int(meta_user.replace("sub_", ""))
        except ValueError: pass
    elif meta_user == "default": return 1

    u = str(c.get("user") or "")
    if u.startswith("sub_"):
        try: return int(u.replace("sub_", ""))
        except ValueError: pass
    elif u == "default": return 1
    return None

for c in data.get("connections", []):
    cid = c.get("id")
    if not cid: continue
    current_ids.add(cid)

    sub_id = extract_sub_id(c)
    if sub_id is None and cid in tracked and len(tracked[cid]) > 2:
        sub_id = tracked[cid][2]

    node_id = extract_node_id(c)
    if node_id is None and cid in tracked and len(tracked[cid]) > 3:
        node_id = tracked[cid][3]

    meta = c.get("metadata") or {}
    src_ip = str(meta.get("sourceIP") or "").strip()
    if sub_id is not None and src_ip:
        sid_str = str(sub_id)
        active_clients.setdefault(sid_str, set()).add(src_ip)
        conn_lookup.append((cid, sid_str, src_ip))

    u = int(c.get("upload") or 0)
    d = int(c.get("download") or 0)

    if cid in tracked:
        lu, ld = tracked[cid][0], tracked[cid][1]
        du = max(0, u - lu)
        dd = max(0, d - ld)
    else:
        du = u
        dd = d

    tracked[cid] = [u, d, sub_id, node_id]
    d_total = du + dd

    if sub_id is not None:
        sid_str = str(sub_id)
        recent_subs[sid_str] = now
        last_sub = sub_id
        if d_total > 0:
            deltas[sid_str] = deltas.get(sid_str, 0) + d_total
            sum_active_deltas += d_total
    else:
        sum_active_deltas += d_total

    if node_id is not None and d_total > 0:
        nid_str = str(node_id)
        node_deltas[nid_str] = node_deltas.get(nid_str, 0) + d_total

closed = [cid for cid in tracked if cid not in current_ids]
for cid in closed:
    del tracked[cid]

has_prev_global = "global_total" in state
last_global = int(state.get("global_total") or 0)
g_delta = 0
if global_total < last_global:
    tracked.clear()
    last_global = global_total
elif has_prev_global and global_total >= last_global:
    g_delta = global_total - last_global
    if g_delta > sum_active_deltas:
        unacc = g_delta - sum_active_deltas
        if len(deltas) == 1:
            uid = next(iter(deltas.keys()))
            deltas[uid] = deltas.get(uid, 0) + unacc
        elif len(deltas) > 1:
            total_active = sum(deltas.values()) or 1
            for uid in list(deltas.keys()):
                deltas[uid] += int(unacc * (deltas[uid] / total_active))
        else:
            target = str(last_sub) if last_sub else None
            if not target and recent_subs:
                target = max(recent_subs.keys(), key=lambda k: recent_subs[k])
            if not target:
                target = "1"
            deltas[target] = deltas.get(target, 0) + unacc

        if len(node_deltas) == 1:
            nid = next(iter(node_deltas.keys()))
            node_deltas[nid] = node_deltas.get(nid, 0) + unacc
        elif len(node_deltas) > 1:
            tot_act_n = sum(node_deltas.values()) or 1
            for nid in list(node_deltas.keys()):
                node_deltas[nid] += int(unacc * (node_deltas[nid] / tot_act_n))

recent_subs = {k: v for k, v in recent_subs.items() if now - v < 600}

if not has_prev_global:
    # Cold start or state reset: persist baseline without dumping prior lifetime totals
    deltas.clear()
    node_deltas.clear()
    g_delta = 0

state["conns"] = tracked
state["global_total"] = global_total
state["last_sub"] = last_sub
state["recent_subs"] = recent_subs
state["ip_to_sub"] = ip_to_sub
state["ipport_to_sub"] = ipport_to_sub
state["pending_sessions"] = pending
state["log_offset"] = log_offset
state_saved = False
_tmp_state_file = f"{STATE_FILE}.tmp.{os.getpid()}"
try:
    _state_dir = os.path.dirname(os.path.abspath(STATE_FILE))
    if _state_dir:
        os.makedirs(_state_dir, mode=0o700, exist_ok=True)
    with open(_tmp_state_file, "w") as f:
        json.dump(state, f)
    os.replace(_tmp_state_file, STATE_FILE)
    state_saved = True
except Exception:
    try:
        if os.path.exists(_tmp_state_file):
            os.unlink(_tmp_state_file)
    except Exception:
        pass

if not state_saved:
    sys.exit(0)

tot_d = max(g_delta, sum(deltas.values()), sum(node_deltas.values()))
if deltas or node_deltas or tot_d > 0 or active_clients:
    try:
        master_url = sys.argv[1]
        token = sys.argv[2]
        post_data = json.dumps({
            "token": token,
            "traffic": deltas,
            "node_traffic": node_deltas,
            "server_traffic": tot_d,
            "active_clients": {k: sorted(list(v)) for k, v in active_clients.items()},
        }).encode()
        post_req = urllib.request.Request(
            f"{master_url}/api/node-mgr/agent/report-traffic",
            data=post_data,
            headers={
                "Content-Type": "application/json",
                "X-Agent-Token": token,
                "User-Agent": "komari-node-sync/1.0",
            }
        )
        with urllib.request.urlopen(post_req, timeout=5) as resp:
            try:
                resp_json = json.loads(resp.read().decode() or "{}")
            except Exception:
                resp_json = {}
            kick_map = resp_json.get("kick_devices") if isinstance(resp_json, dict) else None
            if isinstance(kick_map, dict) and kick_map:
                for cid, sid_str, src_ip in conn_lookup:
                    k_list = kick_map.get(sid_str)
                    if k_list and (src_ip in k_list or "*" in k_list):
                        try:
                            del_req = urllib.request.Request(
                                f"http://127.0.0.1:9090/connections/{urllib.parse.quote(cid, safe='')}",
                                method="DELETE"
                            )
                            urllib.request.urlopen(del_req, timeout=1.5).close()
                        except Exception:
                            pass
    except Exception: pass
PY_TRAFFIC_EOF
    fi
  fi

  # 1b. Tsubasa Fast Traffic Loop (queries /v1/users over unix control sockets every 5s)
  if ls /run/komari-tsubasa-*.sock >/dev/null 2>&1 && command -v python3 >/dev/null 2>&1; then
    python3 - "$MASTER_URL" "$TOKEN" << 'PY_TSUBASA_TRAFFIC_EOF' >/dev/null 2>&1 || true
import glob, http.client, json, os, re, socket, sys, time, urllib.request

class UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, unix_path, timeout=2):
        super().__init__("localhost", timeout=timeout)
        self.unix_path = unix_path
    def connect(self):
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(self.timeout)
        s.connect(self.unix_path)
        self.sock = s

STATE_FILE = "/var/lib/komari-node-sync/tsubasa_traffic_state.json"
os.makedirs("/var/lib/komari-node-sync", mode=0o700, exist_ok=True)
try:
    with open(STATE_FILE, "r") as f:
        state = json.load(f)
except Exception:
    state = {}

prev_totals = state.get("totals") or {}
new_totals = {}
deltas = {}
node_deltas = {}
active_clients = {}
initialized = bool(state.get("initialized"))

for sock_path in sorted(glob.glob("/run/komari-tsubasa-*.sock")):
    m_nid = re.search(r"komari-tsubasa-(\d+)\.sock$", sock_path)
    if not m_nid:
        continue
    nid_str = m_nid.group(1)
    try:
        conn = UnixHTTPConnection(sock_path, timeout=2)
        conn.request("GET", "/v1/users")
        resp = conn.getresponse()
        if resp.status != 200:
            conn.close()
            continue
        users = json.loads(resp.read().decode() or "[]")
        conn.close()
    except Exception:
        continue

    for u in users:
        uname = str(u.get("name") or "")
        if uname.startswith("sub_"):
            sid_str = uname[4:]
        elif uname == "default":
            sid_str = "1"
        else:
            continue
        tot = int(u.get("bytes_from_client") or 0) + int(u.get("bytes_to_client") or 0)
        key = f"{nid_str}:{sid_str}"
        new_totals[key] = tot
        prev = int(prev_totals.get(key) or 0)
        delta = tot if tot < prev else max(0, tot - prev)
        if initialized and delta > 0:
            deltas[sid_str] = deltas.get(sid_str, 0) + delta
            node_deltas[nid_str] = node_deltas.get(nid_str, 0) + delta
        if int(u.get("sessions") or 0) > 0:
            active_clients.setdefault(sid_str, set()).add(f"tsubasa-node-{nid_str}")

state["totals"] = new_totals
state["initialized"] = True
tmp_sf = f"{STATE_FILE}.tmp.{os.getpid()}"
try:
    with open(tmp_sf, "w") as f:
        json.dump(state, f)
    os.replace(tmp_sf, STATE_FILE)
except Exception:
    pass

tot_d = sum(node_deltas.values())
if initialized and (deltas or node_deltas or tot_d > 0 or active_clients):
    try:
        master_url = sys.argv[1]
        token = sys.argv[2]
        post_data = json.dumps({
            "token": token,
            "traffic": deltas,
            "node_traffic": node_deltas,
            "server_traffic": tot_d,
            "active_clients": {k: sorted(list(v)) for k, v in active_clients.items()},
        }).encode()
        req = urllib.request.Request(
            f"{master_url}/api/node-mgr/agent/report-traffic",
            data=post_data,
            headers={
                "Content-Type": "application/json",
                "X-Agent-Token": token,
                "User-Agent": "komari-node-sync/1.0",
            },
        )
        urllib.request.urlopen(req, timeout=5).close()
    except Exception:
        pass
PY_TSUBASA_TRAFFIC_EOF
  fi

  # 2. Config & Health Checks (Runs every 30 seconds or on first tick)
  if [ $TICK -eq 1 ] || [ $((TICK % 6)) -eq 0 ]; then
    # Ensure TLS certificate exists for Hysteria2 / TUIC / Trojan
    if [ ! -f /etc/sing-box/cert.key ] || [ ! -f /etc/sing-box/cert.pem ]; then
      if command -v openssl >/dev/null 2>&1; then
        mkdir -p /etc/sing-box
        openssl req -x509 -newkey rsa:2048 -nodes -keyout /etc/sing-box/cert.key -out /etc/sing-box/cert.pem -days 3650 \
          -subj "/CN=bing.com" \
          -addext "subjectAltName=DNS:bing.com,DNS:*.bing.com,DNS:addons.mozilla.org,DNS:gateway.icloud.com,DNS:www.apple.com,IP:127.0.0.1" >/dev/null 2>&1 || \
        openssl req -x509 -newkey rsa:2048 -nodes -keyout /etc/sing-box/cert.key -out /etc/sing-box/cert.pem -days 3650 \
          -subj "/CN=bing.com" >/dev/null 2>&1 || true
      fi
    fi

    CFG_ETAG=$(cat /etc/sing-box/config.etag 2>/dev/null || true)
    if [ -n "$CFG_ETAG" ] && [ -f "$CONFIG_FILE" ]; then
      HTTP_CODE=$(curl -s -m 10 -D /tmp/node_cfg.hdr -H "X-Agent-Token: $TOKEN" -H "If-None-Match: $CFG_ETAG" -o /tmp/node_cfg.tmp -w "%{http_code}" "$MASTER_URL/api/node-mgr/agent/config" 2>/dev/null || echo "000")
    else
      HTTP_CODE=$(curl -s -m 10 -D /tmp/node_cfg.hdr -H "X-Agent-Token: $TOKEN" -o /tmp/node_cfg.tmp -w "%{http_code}" "$MASTER_URL/api/node-mgr/agent/config" 2>/dev/null || echo "000")
    fi
    if [ "$HTTP_CODE" = "401" ] || [ "$HTTP_CODE" = "403" ]; then
      UNAUTH_FAIL_COUNT=$((UNAUTH_FAIL_COUNT + 1))
      echo "[NodeSync] Token unauthorized ($HTTP_CODE). Server might be deleted on master (attempt $UNAUTH_FAIL_COUNT/5)."
      if [ $UNAUTH_FAIL_COUNT -ge 5 ]; then
        echo "[NodeSync Defense] Server confirmed deleted from master! Auto-terminating service to eliminate resource usage."
        if command -v systemctl >/dev/null 2>&1; then
          systemctl stop komari-pro-node-sync.service >/dev/null 2>&1 &
        elif command -v rc-service >/dev/null 2>&1; then
          rc-service komari-pro-node-sync stop >/dev/null 2>&1 &
        fi
        exit 0
      fi
      sleep 20
      continue
    fi

    if [ "$HTTP_CODE" = "304" ]; then
      UNAUTH_FAIL_COUNT=0
    elif [ "$HTTP_CODE" = "200" ]; then
      UNAUTH_FAIL_COUNT=0
      RES=$(cat /tmp/node_cfg.tmp 2>/dev/null || true)
      NEW_ETAG=$(grep -i '^etag:' /tmp/node_cfg.hdr 2>/dev/null | head -n1 | sed 's/^[eE][tT][aA][gG]:[[:space:]]*//;s/\r//g' || true)
      if [ -n "$RES" ] && echo "$RES" | grep -q '"inbounds"'; then
      NEW_MD5=$(echo "$RES" | md5sum | awk '{print $1}')
      OLD_MD5=$(cat "$MD5_FILE" 2>/dev/null || true)
      if [ "$NEW_MD5" != "$OLD_MD5" ]; then
        echo "[NodeSync] New config received, validating..."
        echo "$RES" > /tmp/new_config.json
        if /usr/local/bin/sing-box check -c /tmp/new_config.json >/dev/null 2>&1; then
          mv /tmp/new_config.json "$CONFIG_FILE"
          echo "$NEW_MD5" > "$MD5_FILE"
          [ -n "$NEW_ETAG" ] && echo "$NEW_ETAG" > /etc/sing-box/config.etag

          # Auto open firewall ports for all inbounds only when port list changes
          PORTS=$(grep -oE '"listen_port"[[:space:]]*:[[:space:]]*[0-9]+' "$CONFIG_FILE" | grep -oE '[0-9]+' | sort -u)
          OLD_PORTS=$(cat /etc/sing-box/ports.txt 2>/dev/null || true)
          if [ "$PORTS" != "$OLD_PORTS" ]; then
            echo "$PORTS" > /etc/sing-box/ports.txt
            for p in $PORTS; do
              if command -v firewall-cmd >/dev/null 2>&1 && systemctl is-active --quiet firewalld 2>/dev/null; then
                firewall-cmd --add-port=${p}/tcp --permanent >/dev/null 2>&1 || true
                firewall-cmd --add-port=${p}/udp --permanent >/dev/null 2>&1 || true
              fi
              if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active"; then
                ufw allow ${p}/tcp >/dev/null 2>&1 || true
                ufw allow ${p}/udp >/dev/null 2>&1 || true
              fi
              iptables -C INPUT -p tcp --dport ${p} -j ACCEPT 2>/dev/null || iptables -I INPUT 1 -p tcp --dport ${p} -j ACCEPT >/dev/null 2>&1 || true
              iptables -C INPUT -p udp --dport ${p} -j ACCEPT 2>/dev/null || iptables -I INPUT 1 -p udp --dport ${p} -j ACCEPT >/dev/null 2>&1 || true
              ip6tables -C INPUT -p tcp --dport ${p} -j ACCEPT 2>/dev/null || ip6tables -I INPUT 1 -p tcp --dport ${p} -j ACCEPT >/dev/null 2>&1 || true
              ip6tables -C INPUT -p udp --dport ${p} -j ACCEPT 2>/dev/null || ip6tables -I INPUT 1 -p udp --dport ${p} -j ACCEPT >/dev/null 2>&1 || true
            done
            if command -v firewall-cmd >/dev/null 2>&1 && systemctl is-active --quiet firewalld 2>/dev/null; then
              firewall-cmd --reload >/dev/null 2>&1 || true
            fi
          fi

          restart_sing_box
          echo "[NodeSync] Sing-box restarted successfully!"
        else
          echo "[NodeSync] Invalid config from master, skipping."
        fi
      else
        [ -n "$NEW_ETAG" ] && echo "$NEW_ETAG" > /etc/sing-box/config.etag
      fi
    fi
  fi

    # Sync Realm port forward rules
    REALM_ETAG=$(cat /etc/realm/config.etag 2>/dev/null || true)
    if [ -n "$REALM_ETAG" ] && [ -f /etc/realm/config.toml ]; then
      REALM_HTTP=$(curl -s -m 10 -D /tmp/realm_cfg.hdr -H "X-Agent-Token: $TOKEN" -H "If-None-Match: $REALM_ETAG" -o /tmp/realm_cfg.tmp -w "%{http_code}" "$MASTER_URL/api/node-mgr/agent/realm-config" 2>/dev/null || echo "000")
    else
      REALM_HTTP=$(curl -s -m 10 -D /tmp/realm_cfg.hdr -H "X-Agent-Token: $TOKEN" -o /tmp/realm_cfg.tmp -w "%{http_code}" "$MASTER_URL/api/node-mgr/agent/realm-config" 2>/dev/null || echo "000")
    fi
    REALM_RES=""
    if [ "$REALM_HTTP" = "200" ]; then
      REALM_RES=$(cat /tmp/realm_cfg.tmp 2>/dev/null || true)
      NEW_REALM_ETAG=$(grep -i '^etag:' /tmp/realm_cfg.hdr 2>/dev/null | head -n1 | sed 's/^[eE][tT][aA][gG]:[[:space:]]*//;s/\r//g' || true)
      if [ -n "$NEW_REALM_ETAG" ]; then
        mkdir -p /etc/realm
        echo "$NEW_REALM_ETAG" > /etc/realm/config.etag
      fi
    fi
    if [ -n "$REALM_RES" ] && echo "$REALM_RES" | grep -q '\[network\]'; then
      ARCH=$(uname -m)
      case "$ARCH" in
        x86_64|amd64) REALM_BIN="realm-x86_64"; REALM_ARCH="x86_64-unknown-linux-musl" ;;
        aarch64|arm64) REALM_BIN="realm-aarch64"; REALM_ARCH="aarch64-unknown-linux-musl" ;;
        *) REALM_BIN="realm-x86_64"; REALM_ARCH="x86_64-unknown-linux-musl" ;;
      esac

      if [ ! -x /usr/local/bin/realm ] || ! /usr/local/bin/realm --version >/dev/null 2>&1; then
        mkdir -p /etc/realm /usr/local/bin
        rm -f /usr/local/bin/realm
        # 1. Download pre-compiled binary from Master VPS mirror first
        curl -fsSL -m 15 "$MASTER_URL/api/node-mgr/dl/$REALM_BIN" -o /usr/local/bin/realm 2>/dev/null || \
        wget -qO /usr/local/bin/realm -T 15 "$MASTER_URL/api/node-mgr/dl/$REALM_BIN" 2>/dev/null || true

        # 2. Fallback to GitHub release if mirror download is missing/too small/invalid
        if [ ! -s /usr/local/bin/realm ] || [ $(wc -c < /usr/local/bin/realm 2>/dev/null || echo 0) -lt 100000 ] || ! (chmod 755 /usr/local/bin/realm && /usr/local/bin/realm --version >/dev/null 2>&1); then
          rm -f /usr/local/bin/realm
          curl -fsSL -m 20 "https://ghfast.top/https://github.com/zhboner/realm/releases/download/v2.9.6/realm-${REALM_ARCH}.tar.gz" -o /tmp/realm.tar.gz 2>/dev/null || \
          curl -fsSL -m 20 "https://github.com/zhboner/realm/releases/download/v2.9.6/realm-${REALM_ARCH}.tar.gz" -o /tmp/realm.tar.gz 2>/dev/null || \
          wget -qO /tmp/realm.tar.gz -T 20 "https://ghfast.top/https://github.com/zhboner/realm/releases/download/v2.9.6/realm-${REALM_ARCH}.tar.gz" 2>/dev/null || \
          wget -qO /tmp/realm.tar.gz -T 20 "https://github.com/zhboner/realm/releases/download/v2.9.6/realm-${REALM_ARCH}.tar.gz" 2>/dev/null || true
          if [ -s /tmp/realm.tar.gz ]; then
            tar -xzf /tmp/realm.tar.gz -C /usr/local/bin/ realm 2>/dev/null || true
            rm -f /tmp/realm.tar.gz
          fi
        fi
        chmod 755 /usr/local/bin/realm 2>/dev/null || true
      fi

      # Ensure service unit exists
      if [ -x /usr/local/bin/realm ]; then
        if [ "$INIT_SYSTEM" = "openrc" ] || (command -v rc-service >/dev/null 2>&1 && ! command -v systemctl >/dev/null 2>&1); then
          if [ ! -f /etc/init.d/realm ]; then
            cat << 'REOF' > /etc/init.d/realm
#!/sbin/openrc-run
name="Realm Forwarder"
description="Realm Port Forwarding Service"
command="/usr/local/bin/realm"
command_args="-c /etc/realm/config.toml"
pidfile="/run/realm.pid"
supervisor=supervise-daemon
supervise_daemon_args="--respawn-max 0 --respawn-delay 5"
depend() { need net; after network; }
REOF
            chmod +x /etc/init.d/realm
            rc-update add realm default >/dev/null 2>&1 || true
          fi
        elif command -v systemctl >/dev/null 2>&1; then
          if [ ! -f /etc/systemd/system/realm.service ]; then
            cat << 'REOF' > /etc/systemd/system/realm.service
[Unit]
Description=Realm Port Forwarding Service
After=network.target

[Service]
Type=simple
ExecStart=/usr/local/bin/realm -c /etc/realm/config.toml
Restart=always
RestartSec=3
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
REOF
            systemctl daemon-reload >/dev/null 2>&1 || true
            systemctl enable realm.service >/dev/null 2>&1 || true
          fi
        fi
      fi

      REALM_MD5=$(echo "$REALM_RES" | md5sum | awk '{print $1}')
      OLD_REALM_MD5=$(cat /etc/realm/config.md5 2>/dev/null || true)
      if [ "$REALM_MD5" != "$OLD_REALM_MD5" ] || ! is_process_running realm; then
        mkdir -p /etc/realm
        echo "$REALM_RES" > /etc/realm/config.toml
        echo "$REALM_MD5" > /etc/realm/config.md5
        R_PORTS=$(grep -oE ':[0-9]+"' /etc/realm/config.toml | tr -d ':"' | sort -u)
        for rp in $R_PORTS; do
          iptables -I INPUT 1 -p tcp --dport ${rp} -j ACCEPT >/dev/null 2>&1 || true
          iptables -I INPUT 1 -p udp --dport ${rp} -j ACCEPT >/dev/null 2>&1 || true
          ip6tables -I INPUT 1 -p tcp --dport ${rp} -j ACCEPT >/dev/null 2>&1 || true
          ip6tables -I INPUT 1 -p udp --dport ${rp} -j ACCEPT >/dev/null 2>&1 || true
        done
        restart_realm
        echo "[RealmSync] Realm forwarded endpoints updated and service reloaded!"
      fi
    fi

    # Sync Tsubasa (tsubasa-tun) multi-user exit instances
    TSB_ETAG=$(cat /etc/tsubasa/config.etag 2>/dev/null || true)
    mkdir -p /etc/tsubasa
    if [ -n "$TSB_ETAG" ] && [ -f /etc/tsubasa/bundle.json ]; then
      TSB_HTTP=$(curl -s -m 10 -D /tmp/tsb_cfg.hdr -H "X-Agent-Token: $TOKEN" -H "If-None-Match: $TSB_ETAG" -o /tmp/tsb_cfg.tmp -w "%{http_code}" "$MASTER_URL/api/node-mgr/agent/tsubasa-config" 2>/dev/null || echo "000")
    else
      TSB_HTTP=$(curl -s -m 10 -D /tmp/tsb_cfg.hdr -H "X-Agent-Token: $TOKEN" -o /tmp/tsb_cfg.tmp -w "%{http_code}" "$MASTER_URL/api/node-mgr/agent/tsubasa-config" 2>/dev/null || echo "000")
    fi
    if [ "$TSB_HTTP" = "200" ] && [ -s /tmp/tsb_cfg.tmp ]; then
      NEW_TSB_ETAG=$(grep -i '^etag:' /tmp/tsb_cfg.hdr 2>/dev/null | head -n1 | sed 's/^[eE][tT][aA][gG]:[[:space:]]*//;s/\r//g' || true)
      mv -f /tmp/tsb_cfg.tmp /etc/tsubasa/bundle.json
      [ -n "$NEW_TSB_ETAG" ] && echo "$NEW_TSB_ETAG" > /etc/tsubasa/config.etag
      TSB_CHANGED=1
    else
      TSB_CHANGED=0
      rm -f /tmp/tsb_cfg.tmp
    fi

    if [ -f /etc/tsubasa/bundle.json ] && command -v python3 >/dev/null 2>&1; then
      TSB_NEED_BIN=$(python3 -c "import json; d=json.load(open('/etc/tsubasa/bundle.json')); print('1' if d.get('enabled') else '0')" 2>/dev/null || echo "0")
      if [ "$TSB_NEED_BIN" = "1" ]; then
        if [ ! -x /usr/local/bin/tsubasa-tun ] || ! /usr/local/bin/tsubasa-tun -version >/dev/null 2>&1; then
          ARCH=$(uname -m)
          case "$ARCH" in
            x86_64|amd64) TSB_ARCH="amd64" ;;
            aarch64|arm64) TSB_ARCH="arm64" ;;
            *) TSB_ARCH="amd64" ;;
          esac
          TSB_TAR="tsubasa-310.34-linux-${TSB_ARCH}.tar.gz"
          TSB_GH="https://github.com/AFK-in-RL/tsubasa/releases/download/v310.34/${TSB_TAR}"
          rm -f /tmp/tsubasa.tar.gz
          for t_dl in "${MASTER_URL}/api/node-mgr/dl/${TSB_TAR}" "https://ghfast.top/${TSB_GH}" "${TSB_GH}"; do
            curl -fsSL -m 45 "$t_dl" -o /tmp/tsubasa.tar.gz 2>/dev/null && [ -s /tmp/tsubasa.tar.gz ] && break
            wget -qO /tmp/tsubasa.tar.gz -T 45 "$t_dl" 2>/dev/null && [ -s /tmp/tsubasa.tar.gz ] && break
            rm -f /tmp/tsubasa.tar.gz
          done
          if [ -s /tmp/tsubasa.tar.gz ]; then
            tar -xzf /tmp/tsubasa.tar.gz -C /tmp 2>/dev/null || true
            TSB_BIN_PATH=$(find /tmp -maxdepth 2 -type f -name tsubasa-tun 2>/dev/null | head -n1)
            if [ -n "$TSB_BIN_PATH" ]; then
              cp "$TSB_BIN_PATH" /usr/local/bin/tsubasa-tun
              chmod 755 /usr/local/bin/tsubasa-tun
              echo "[TsubasaSync] Installed tsubasa-tun binary."
            fi
            rm -rf /tmp/tsubasa* 2>/dev/null || true
          fi
        fi

        modprobe tun >/dev/null 2>&1 || true
        if command -v systemctl >/dev/null 2>&1 && [ ! -f /etc/systemd/system/komari-tsubasa@.service ]; then
          cat << 'TEOF' > /etc/systemd/system/komari-tsubasa@.service
[Unit]
Description=Komari Managed Tsubasa Tunnel (%i)
After=network.target

[Service]
Type=simple
ExecStart=/usr/local/bin/tsubasa-tun -config /etc/tsubasa/exit-%i.toml
Restart=always
RestartSec=3
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
TEOF
          systemctl daemon-reload >/dev/null 2>&1 || true
        fi
      fi

      if [ "$TSB_CHANGED" = "1" ] || [ "$TSB_NEED_BIN" = "1" ]; then
        python3 - << 'PY_TSB_APPLY' 2>&1 || true
import glob, http.client, json, os, re, shutil, signal, socket, subprocess

bundle_path = "/etc/tsubasa/bundle.json"
if not os.path.exists(bundle_path):
    raise SystemExit(0)
bundle = json.load(open(bundle_path, "r", encoding="utf-8"))
instances = bundle.get("instances") or []
active_ids = {str(inst["id"]) for inst in instances if inst.get("id") is not None}
has_systemd = bool(shutil.which("systemctl") and os.path.isdir("/run/systemd/system"))

# Stop & clean removed instances
for exit_f in glob.glob("/etc/tsubasa/exit-*.toml"):
    m = re.search(r"exit-(\d+)\.toml$", exit_f)
    if not m:
        continue
    old_id = m.group(1)
    if old_id not in active_ids:
        if has_systemd:
            subprocess.run(["systemctl", "disable", "--now", f"komari-tsubasa@{old_id}.service"], capture_output=True)
        pid_f = f"/run/komari-tsubasa-{old_id}.pid"
        if os.path.exists(pid_f):
            try:
                os.kill(int(open(pid_f).read().strip()), signal.SIGTERM)
            except Exception:
                pass
            try: os.unlink(pid_f)
            except Exception: pass
        for fp in (exit_f, f"/etc/tsubasa/peers-{old_id}.toml", f"/run/komari-tsubasa-{old_id}.sock"):
            if os.path.exists(fp):
                try: os.unlink(fp)
                except Exception: pass

if not os.path.exists("/usr/local/bin/tsubasa-tun"):
    raise SystemExit(0)

def _open_port(port):
    p = str(int(port))
    for cmd in (
        ["firewall-cmd", f"--add-port={p}/udp", "--permanent"],
        ["firewall-cmd", f"--add-port={p}/tcp", "--permanent"],
        ["ufw", "allow", f"{p}/udp"],
        ["ufw", "allow", f"{p}/tcp"],
    ):
        if shutil.which(cmd[0]):
            subprocess.run(cmd, capture_output=True)
    for ipt in ("iptables", "ip6tables"):
        if not shutil.which(ipt):
            continue
        for proto in ("udp", "tcp"):
            chk = subprocess.run([ipt, "-C", "INPUT", "-p", proto, "--dport", p, "-j", "ACCEPT"], capture_output=True)
            if chk.returncode != 0:
                subprocess.run([ipt, "-I", "INPUT", "1", "-p", proto, "--dport", p, "-j", "ACCEPT"], capture_output=True)

def _hot_reload_peers(sock_path):
    if not os.path.exists(sock_path):
        return False
    try:
        class _UConn(http.client.HTTPConnection):
            def connect(self):
                s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                s.settimeout(2)
                s.connect(sock_path)
                self.sock = s
        c = _UConn("localhost", timeout=2)
        c.request("POST", "/v1/reload")
        r = c.getresponse()
        c.close()
        return r.status == 200
    except Exception:
        return False

def _is_alive(iid):
    if has_systemd:
        r = subprocess.run(["systemctl", "is-active", "--quiet", f"komari-tsubasa@{iid}.service"])
        return r.returncode == 0
    pid_f = f"/run/komari-tsubasa-{iid}.pid"
    if not os.path.exists(pid_f):
        return False
    try:
        pid = int(open(pid_f).read().strip())
        os.kill(pid, 0)
        return True
    except Exception:
        return False

for inst in instances:
    iid = str(inst["id"])
    exit_p = f"/etc/tsubasa/exit-{iid}.toml"
    peers_p = f"/etc/tsubasa/peers-{iid}.toml"
    sock_p = inst.get("control_sock") or f"/run/komari-tsubasa-{iid}.sock"

    old_exit = open(exit_p, "r", encoding="utf-8").read() if os.path.exists(exit_p) else ""
    old_peers = open(peers_p, "r", encoding="utf-8").read() if os.path.exists(peers_p) else ""
    new_exit = inst.get("exit_toml") or ""
    new_peers = inst.get("peers_toml") or ""

    exit_changed = (old_exit != new_exit)
    peers_changed = (old_peers != new_peers)
    if exit_changed:
        with open(exit_p, "w", encoding="utf-8") as f: f.write(new_exit)
        os.chmod(exit_p, 0o600)
        _open_port(inst["port"])
    if peers_changed:
        with open(peers_p, "w", encoding="utf-8") as f: f.write(new_peers)
        os.chmod(peers_p, 0o600)

    alive = _is_alive(iid)
    if alive and not exit_changed:
        if peers_changed:
            _hot_reload_peers(sock_p)
        continue

    if has_systemd:
        subprocess.run(["systemctl", "enable", f"komari-tsubasa@{iid}.service"], capture_output=True)
        res = subprocess.run(["systemctl", "restart", f"komari-tsubasa@{iid}.service"], capture_output=True, text=True)
        if res.returncode != 0:
            print(f"[TsubasaSync] Failed to start instance {iid}: {res.stderr.strip() or res.stdout.strip()}")
        else:
            print(f"[TsubasaSync] Applied config and started instance {iid} on port {inst.get('port')}")
    else:
        pid_f = f"/run/komari-tsubasa-{iid}.pid"
        if os.path.exists(pid_f):
            try: os.kill(int(open(pid_f).read().strip()), signal.SIGTERM)
            except Exception: pass
        log_f = open(f"/var/log/tsubasa-{iid}.log", "ab")
        proc = subprocess.Popen(["/usr/local/bin/tsubasa-tun", "-config", exit_p], stdout=log_f, stderr=log_f, start_new_session=True)
        with open(pid_f, "w") as pf: pf.write(str(proc.pid))
PY_TSB_APPLY
      fi
    fi

    # Active Health Check & Self-Healing
    if [ -f "$CONFIG_FILE" ] && grep -q '"listen_port"' "$CONFIG_FILE"; then
      if ! is_process_running sing-box; then
        echo "[AutoHeal] Sing-box down detected, restarting..."
        restart_sing_box
      fi
    fi
    if [ -f /etc/realm/config.toml ] && grep -q '\[\[endpoints\]\]' /etc/realm/config.toml; then
      if ! is_process_running realm; then
        echo "[AutoHeal] Realm down detected, restarting..."
        restart_realm
      fi
    fi

    # Auto-detect and sync IPv6 (Global unicast or external mirrors)
    if [ $TICK -eq 1 ] || [ $((TICK % 30)) -eq 0 ]; then
      SYNC_IPV6=""
      # 1. Global unicast 2000::/3 on physical interfaces
      NIC_V6_ALL=$(ip -6 -o addr show scope global 2>/dev/null | grep -v 'warp\|wgcf' | awk '{print $4}' | cut -d/ -f1 | grep -E '^[23][0-9a-fA-F]{3}:' | head -n1)
      if [ -n "$NIC_V6_ALL" ]; then
        SYNC_IPV6="$NIC_V6_ALL"
      fi
      # 2. Default route interface
      if [ -z "$SYNC_IPV6" ]; then
        DEF_IF6=$(ip -6 route show default 2>/dev/null | grep -v 'warp\|wgcf' | head -n1 | awk '{for(i=1;i<=NF;i++) if($i=="dev") print $(i+1)}')
        if [ -n "$DEF_IF6" ]; then
          NIC_IPV6_DEF=$(ip -6 addr show dev "$DEF_IF6" scope global 2>/dev/null | grep -v 'fd..:' | grep -v 'fe80:' | grep -oE 'inet6 [0-9a-fA-F:]+' | head -n1 | awk '{print $2}')
          if [ -n "$NIC_IPV6_DEF" ]; then
            SYNC_IPV6="$NIC_IPV6_DEF"
          fi
        fi
      fi
      # 3. Public IPv6 mirrors
      if [ -z "$SYNC_IPV6" ]; then
        SYNC_IPV6=$(curl -s6 -m 4 https://api64.ipify.org 2>/dev/null || curl -s6 -m 4 https://ifconfig.me 2>/dev/null || curl -s6 -m 4 https://icanhazip.com 2>/dev/null || curl -s6 -m 4 https://ipv6.icanhazip.com 2>/dev/null || wget -6 -qO- https://api64.ipify.org 2>/dev/null || true)
      fi
      if [[ "$SYNC_IPV6" =~ : ]] && ! [[ "$SYNC_IPV6" =~ ^(fd|fe80) ]]; then
        curl -s -m 6 -H "X-Agent-Token: $TOKEN" "$MASTER_URL/api/node-mgr/agent/set-server-ip?ipv6=$SYNC_IPV6" >/dev/null 2>&1 || true
      fi
    fi
  fi

  # 3. Auto-update Sync Script Check (every 60s, i.e., TICK % 12 == 0)
  if [ $((TICK % 12)) -eq 0 ]; then
    NEW_SYNC=$(curl -s -m 10 -H "X-Agent-Token: $TOKEN" "$MASTER_URL/api/node-mgr/agent/sync-script" 2>/dev/null || true)
    if [[ "$NEW_SYNC" == *"komari-pro-node-sync"* ]]; then
      SYNC_MD5=$(printf '%s\n' "$NEW_SYNC" | md5sum | awk '{print $1}')
      CUR_MD5=$(md5sum /usr/local/bin/komari-pro-node-sync.sh 2>/dev/null | awk '{print $1}')
      if [ "$SYNC_MD5" != "$CUR_MD5" ]; then
        printf '%s\n' "$NEW_SYNC" > /usr/local/bin/komari-pro-node-sync.sh.new
        if bash -n /usr/local/bin/komari-pro-node-sync.sh.new >/dev/null 2>&1; then
          chmod +x /usr/local/bin/komari-pro-node-sync.sh.new
          mv /usr/local/bin/komari-pro-node-sync.sh.new /usr/local/bin/komari-pro-node-sync.sh
          echo "[NodeSync] Sync script updated to latest version. Executing new version in-place..."
          exec /bin/bash /usr/local/bin/komari-pro-node-sync.sh
        else
          rm -f /usr/local/bin/komari-pro-node-sync.sh.new
        fi
      fi
    fi
  fi

  sleep 5
done
EOF

sed -i "s|__MASTER_URL__|$MASTER_URL|g" /usr/local/bin/komari-pro-node-sync.sh
sed -i "s|__TOKEN__|$TOKEN|g" /usr/local/bin/komari-pro-node-sync.sh
chmod +x /usr/local/bin/komari-pro-node-sync.sh

# Fetch and apply initial config immediately
echo "Fetching initial proxy configuration..."
INIT_CFG=$(curl -s -m 10 -H "X-Agent-Token: $TOKEN" "$MASTER_URL/api/node-mgr/agent/config" 2>/dev/null || true)
if [ -n "$INIT_CFG" ] && echo "$INIT_CFG" | grep -q '"inbounds"'; then
  echo "$INIT_CFG" > /etc/sing-box/config.json
  echo "$INIT_CFG" | md5sum | awk '{print $1}' > /etc/sing-box/config.md5
  PORTS=$(grep -oE '"listen_port"[[:space:]]*:[[:space:]]*[0-9]+' /etc/sing-box/config.json | grep -oE '[0-9]+' | sort -u)
  for p in $PORTS; do
    iptables -I INPUT 1 -p tcp --dport ${p} -j ACCEPT >/dev/null 2>&1 || true
    iptables -I INPUT 1 -p udp --dport ${p} -j ACCEPT >/dev/null 2>&1 || true
  done
  if [ "$INIT_SYSTEM" = "openrc" ]; then
    rc-service sing-box restart >/dev/null 2>&1 || rc-service sing-box start >/dev/null 2>&1 || true
  else
    systemctl restart sing-box.service >/dev/null 2>&1 || true
  fi
  echo "[Success] Sing-box initial configuration applied!"
fi

if [ "$INIT_SYSTEM" = "openrc" ]; then
  cat << 'EOF' > /etc/init.d/komari-pro-node-sync
#!/sbin/openrc-run
name="Komari Node Sync Service"
description="Komari Node Sync Service"
command="/bin/bash"
command_args="/usr/local/bin/komari-pro-node-sync.sh"
pidfile="/run/komari-node-sync.pid"
supervisor=supervise-daemon
supervise_daemon_args="--respawn-max 0 --respawn-delay 5"

depend() {
    need net
    after network sing-box
}
EOF
  chmod +x /etc/init.d/komari-pro-node-sync
  rc-update add komari-pro-node-sync default >/dev/null 2>&1 || true
  rc-service komari-pro-node-sync restart >/dev/null 2>&1 || rc-service komari-pro-node-sync start >/dev/null 2>&1 || true
else
  cat << EOF > /etc/systemd/system/komari-pro-node-sync.service
[Unit]
Description=Komari Node Configuration Sync Service
After=network.target

[Service]
Type=simple
ExecStart=/bin/bash /usr/local/bin/komari-pro-node-sync.sh
Restart=always
RestartSec=5
KillMode=process

[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload
  systemctl enable komari-pro-node-sync.service >/dev/null 2>&1 || true
  systemctl restart komari-pro-node-sync.service
fi
fi

# 6. Install Realm High-Performance Port Forwarder
if [ "$INSTALL_REALM" -eq 1 ]; then
  echo ""
  echo "[6/6] Installing Realm high-performance port forwarder..."
  ARCH=$(uname -m)
  case $ARCH in
    x86_64) REALM_ARCH="x86_64" ;;
    aarch64|arm64) REALM_ARCH="aarch64" ;;
    *) echo "[Warn] Unsupported arch for Realm: $ARCH, skipping Realm installation"; REALM_ARCH="" ;;
  esac

  if [ -n "$REALM_ARCH" ]; then
    mkdir -p /etc/realm /usr/local/bin
    if [ ! -f /etc/realm/config.toml ]; then
      cat << 'EOF' > /etc/realm/config.toml
[log]
level = "warn"

[network]
no_tcp = false
use_udp = true

endpoints = []
EOF
    fi

    echo "Downloading Realm binary (realm-${REALM_ARCH}-unknown-linux-musl.tar.gz)..."
    REALM_URL="https://github.com/zhboner/realm/releases/download/v2.9.6/realm-${REALM_ARCH}-unknown-linux-musl.tar.gz"
    rm -f /tmp/realm.tar.gz
    for r_dl in "https://ghfast.top/${REALM_URL}" "${REALM_URL}" "${MASTER_URL}/api/node-mgr/dl/realm-${REALM_ARCH}"; do
      echo "[Info] Trying Realm download from: ${r_dl}"
      if command -v curl >/dev/null 2>&1; then
        curl -fsSL -m 25 "$r_dl" -o /tmp/realm.tar.gz 2>/dev/null && [ -s /tmp/realm.tar.gz ] && break
      elif command -v wget >/dev/null 2>&1; then
        wget -qO /tmp/realm.tar.gz -T 25 "$r_dl" 2>/dev/null && [ -s /tmp/realm.tar.gz ] && break
      fi
    done
    if [ -s /tmp/realm.tar.gz ]; then
      if tar -xzf /tmp/realm.tar.gz -C /usr/local/bin/ realm 2>/dev/null; then
        chmod +x /usr/local/bin/realm
      fi
      rm -f /tmp/realm.tar.gz
    fi

    # Fetch and apply initial Realm rules immediately
    echo "Fetching initial Realm forwarding configuration..."
    INIT_REALM=$(curl -s -m 10 -H "X-Agent-Token: $TOKEN" "$MASTER_URL/api/node-mgr/agent/realm-config" 2>/dev/null || true)
    if [ -n "$INIT_REALM" ] && echo "$INIT_REALM" | grep -q '\[network\]'; then
      echo "$INIT_REALM" > /etc/realm/config.toml
      echo "$INIT_REALM" | md5sum | awk '{print $1}' > /etc/realm/config.md5
      R_PORTS=$(grep -oE ':[0-9]+"' /etc/realm/config.toml | tr -d ':"' | sort -u)
      for rp in $R_PORTS; do
        iptables -I INPUT 1 -p tcp --dport ${rp} -j ACCEPT >/dev/null 2>&1 || true
        iptables -I INPUT 1 -p udp --dport ${rp} -j ACCEPT >/dev/null 2>&1 || true
      done
    fi

    if [ "$INIT_SYSTEM" = "openrc" ]; then
      cat << 'EOF' > /etc/init.d/realm
#!/sbin/openrc-run
name="Realm Forwarder"
description="Realm Port Forwarding Service"
command="/usr/local/bin/realm"
command_args="-c /etc/realm/config.toml"
pidfile="/run/realm.pid"
supervisor=supervise-daemon
supervise_daemon_args="--respawn-max 0 --respawn-delay 5"
depend() { need net; after network; }
EOF
      chmod +x /etc/init.d/realm
      rc-update add realm default >/dev/null 2>&1 || true
      rc-service realm restart >/dev/null 2>&1 || rc-service realm start >/dev/null 2>&1 || true
    else
      cat << 'EOF' > /etc/systemd/system/realm.service
[Unit]
Description=Realm Port Forwarding Service
After=network.target

[Service]
Type=simple
ExecStart=/usr/local/bin/realm -c /etc/realm/config.toml
Restart=always
RestartSec=3
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
EOF
      systemctl daemon-reload
      systemctl enable realm.service >/dev/null 2>&1 || true
      systemctl restart realm.service || true
    fi
    echo "[Success] Realm port forwarding service successfully installed and running!"
  fi
fi

echo ""
echo "======================================================"
echo " Installation Complete! Node is connected to Master!  "
echo "======================================================"
'''


def build_node_sync_script(master_url, token):
    marker_start = "cat << 'EOF' > /usr/local/bin/komari-pro-node-sync.sh\n"
    marker_end = "\nEOF\n"
    if marker_start in INSTALL_SCRIPT_TEMPLATE:
        part = INSTALL_SCRIPT_TEMPLATE.split(marker_start, 1)[1]
        raw_script = part.split(marker_end, 1)[0]
    else:
        raw_script = ""
    return raw_script.replace("__MASTER_URL__", master_url).replace("__TOKEN__", token)

