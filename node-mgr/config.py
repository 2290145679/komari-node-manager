"""Shared runtime configuration, paths, caches, locks, and pure helpers."""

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
import ipaddress
import stat
from contextlib import contextmanager
from datetime import datetime, timezone
from urllib.parse import urlparse, parse_qs

# Inject default timeout to prevent SQLite database locked errors under concurrency
_orig_sqlite_connect = sqlite3.connect
def _sqlite_connect_with_timeout(*args, **kwargs):
    if "timeout" not in kwargs:
        kwargs["timeout"] = 30.0
    return _orig_sqlite_connect(*args, **kwargs)
sqlite3.connect = _sqlite_connect_with_timeout

@contextmanager
def _db_conn(db_path):
    """Context manager guaranteeing SQLite connections close even on error."""
    conn = sqlite3.connect(db_path)
    try:
        yield conn
    finally:
        conn.close()

BASE_DIR = "/opt/komari-pro" if os.path.exists("/opt/komari-pro") else "/opt/komari"
DATA_DIR = os.environ.get("KOMARI_DATA_DIR", "").strip() or os.path.join(BASE_DIR, "data")
NODES_DB = os.path.join(DATA_DIR, "nodes.db")
KOMARI_DB = os.path.join(DATA_DIR, "komari.db") if (os.environ.get("KOMARI_DATA_DIR") or os.path.exists(os.path.join(DATA_DIR, "komari.db"))) else "/opt/komari/data/komari.db"
METRICS_DB = os.path.join(DATA_DIR, "metrics.db") if (os.environ.get("KOMARI_DATA_DIR") or os.path.exists(os.path.join(DATA_DIR, "metrics.db"))) else "/opt/komari/data/metrics.db"
CERT_DIR = os.path.join(DATA_DIR, "certs")
PORT = 25775

def get_system_domain():
    env_dom = os.environ.get("KOMARI_DOMAIN", "").strip()
    if env_dom:
        return env_dom
    for conf_p in ["/etc/nginx/sites-available/komari.conf", "/etc/nginx/conf.d/komari.conf", "/etc/nginx/sites-enabled/komari.conf"]:
        if os.path.exists(conf_p):
            try:
                with open(conf_p, "r", encoding="utf-8") as f:
                    for line in f:
                        line = line.strip()
                        if line.startswith("server_name "):
                            names = line.replace("server_name", "").replace(";", "").split()
                            for n in names:
                                n = n.strip()
                                if n and n != "_" and not re.match(r"^\d+\.\d+\.\d+\.\d+$", n):
                                    return n
                            for n in names:
                                n = n.strip()
                                if n and n != "_":
                                    return n
            except Exception:
                pass
    if os.path.exists("/etc/letsencrypt/live"):
        try:
            for d in os.listdir("/etc/letsencrypt/live"):
                if d and d != "README" and not d.startswith("."):
                    return d
        except Exception:
            pass
    return "127.0.0.1"

DOMAIN = get_system_domain()

APP_VERSION = "1.1.0"
APP_NAME = "Komari Node Manager"
GITHUB_REPO = "2290145679/komari-node-manager"
VERSION_CACHE = {
    "ts": 0,
    "data": None
}


# Security & Sanitization Helpers
def sanitize_node_field(val, max_len=128):
    if not val:
        return ""
    val_str = str(val).strip()
    val_str = re.sub(r"[\r\n\x00-\x1f\x7f]", "", val_str)
    val_str = val_str.replace('"', '\\"').replace("'", "")
    return val_str[:max_len].strip()

# Smart Failover Tracker (node_id -> failure_count)
_failover_blocked_nodes = set()
_failover_lock = threading.Lock()

def mark_node_failover_status(node_id, is_failed):
    global _failover_blocked_nodes
    with _failover_lock:
        if is_failed:
            _failover_blocked_nodes.add(node_id)
        else:
            _failover_blocked_nodes.discard(node_id)

def is_node_in_failover(node_id):
    with _failover_lock:
        return node_id in _failover_blocked_nodes


BLOCKED_IPS_FILE = os.path.join(DATA_DIR, "blocked_ips.txt")
THEME_DIR = os.path.join(DATA_DIR, "theme")
if not os.path.exists(THEME_DIR) and os.path.exists("./data/theme"):
    THEME_DIR = "./data/theme"
os.makedirs(CERT_DIR, exist_ok=True)
os.makedirs(DATA_DIR, exist_ok=True)
os.makedirs(THEME_DIR, exist_ok=True)

_stats_cache = {"ts": 0, "data": None}
_stats_cache_lock = threading.Lock()
_basic_servers_cache = {"ts": 0, "data": []}
_node_latency_cache = {}
_probe_inflight = set()
_probe_inflight_lock = threading.Lock()

def invalidate_stats_cache():
    """Clear both full server stats and lightweight server metadata caches."""
    with _stats_cache_lock:
        _stats_cache["ts"] = 0
        _stats_cache["data"] = None
        _basic_servers_cache["ts"] = 0
        _basic_servers_cache["data"] = []


_traffic_lock = threading.Lock()
_token_fail_tracker = {}
_fail_tracker_lock = threading.Lock()
_user_login_fails = {}
_user_login_lock = threading.Lock()
_market_cache = {"ts": 0, "data": []}

_PWD_PREFIX = "pbkdf2_sha256$"
_PWD_ITERS = 120000

def hash_user_password(plain_pwd):
    """Hash a user portal password with random salt and PBKDF2-HMAC-SHA256."""
    pwd_str = str(plain_pwd or "")
    if not pwd_str:
        return ""
    salt = secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac("sha256", pwd_str.encode("utf-8"), salt.encode("ascii"), _PWD_ITERS).hex()
    return f"{_PWD_PREFIX}{_PWD_ITERS}${salt}${digest}"

def verify_user_password(plain_pwd, stored):
    """Verify password against PBKDF2 hash or legacy plaintext. Returns (matched, needs_rehash)."""
    pwd_str = str(plain_pwd or "")
    stored_str = str(stored or "")
    if not pwd_str or not stored_str:
        return False, False
    if stored_str.startswith(_PWD_PREFIX):
        try:
            _, iters_s, salt, hex_digest = stored_str.split("$", 3)
            calc = hashlib.pbkdf2_hmac(
                "sha256", pwd_str.encode("utf-8"), salt.encode("ascii"), int(iters_s)
            ).hex()
            return secrets.compare_digest(calc, hex_digest), False
        except Exception:
            return False, False
    return secrets.compare_digest(pwd_str, stored_str), True

def _safe_join_under(base_dir, rel_path):
    """Resolve rel_path safely inside base_dir, returning None on traversal or invalid path."""
    if not rel_path or "\x00" in rel_path:
        return None
    norm_rel = rel_path.replace("\\", "/").lstrip("/")
    if not norm_rel:
        return None
    base_real = os.path.realpath(base_dir)
    dest_real = os.path.realpath(os.path.join(base_real, norm_rel))
    try:
        if os.path.commonpath([base_real, dest_real]) != base_real or dest_real == base_real:
            return None
    except ValueError:
        return None
    return dest_real

def _validate_ip_literal(ip_str, version=None):
    """Validate an IPv4/IPv6 string and reject loopback, unspecified, link-local, or multicast."""
    s = str(ip_str or "").strip()
    if not s:
        return False
    try:
        ip_obj = ipaddress.ip_address(s)
    except ValueError:
        return False
    if version is not None and ip_obj.version != version:
        return False
    if ip_obj.is_loopback or ip_obj.is_unspecified or ip_obj.is_link_local or ip_obj.is_multicast:
        return False
    return True

def _validate_req_host(raw_host, fallback="127.0.0.1"):
    """Validate HTTP Host header for safe inclusion inside generated URLs/scripts."""
    cand = str(raw_host or "").strip()
    if not cand:
        return fallback
    if cand.startswith("[") and "]" in cand:
        bracket_ip = cand[1:cand.index("]")]
        try:
            ipaddress.IPv6Address(bracket_ip)
            return f"[{bracket_ip}]"
        except ValueError:
            return fallback
    host_only = cand.split(":")[0].strip()
    if host_only and len(host_only) <= 253 and re.match(r"^[a-zA-Z0-9.-]+$", host_only) and not host_only.startswith(".") and ".." not in host_only:
        return host_only
    return fallback

def format_bytes(b):
    if not b or b <= 0:
        return "0 B"
    b = float(b)
    units = ["B", "KB", "MB", "GB", "TB", "PB"]
    i = 0
    while b >= 1024.0 and i < len(units) - 1:
        b /= 1024.0
        i += 1
    return f"{b:.2f} {units[i]}"

def parse_iso_or_ts(val):
    if not val:
        return 0
    if isinstance(val, (int, float)):
        return int(val)
    val_str = str(val).strip()
    # Clamp nanosecond (>6 digits) fractions so datetime.fromisoformat parses Go timestamps reliably
    norm_str = re.sub(r"\.(\d{6})\d*", r".\1", val_str)
    try:
        dt = datetime.fromisoformat(norm_str)
        if dt.tzinfo is None:
            # Naive timestamps from SQLite CURRENT_TIMESTAMP are UTC
            dt = dt.replace(tzinfo=timezone.utc)
        return int(dt.timestamp())
    except Exception:
        pass
    s = val_str.split(".")[0].replace("Z", "").replace("+00:00", "")
    for fmt in ("%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M:%S"):
        try:
            dt = datetime.strptime(s, fmt)
            dt = dt.replace(tzinfo=timezone.utc)
            return int(dt.timestamp())
        except Exception:
            pass
    return 0

