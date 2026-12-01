"""SQLite initialization, auth keys, subscription rules, and IP firewall jail helpers."""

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
from contextlib import contextmanager
from datetime import datetime, timezone
from urllib.parse import urlparse, parse_qs
import config
from config import (
    BLOCKED_IPS_FILE, DATA_DIR, KOMARI_DB, NODES_DB,
    _db_conn, _fail_tracker_lock, _token_fail_tracker,
    hash_user_password, parse_iso_or_ts,
)
from sub_builder import DEFAULT_MYCLASH_ENABLE_GROUPS, parse_myclash_options

_ADMIN_API_KEY = None

def get_or_create_admin_key():
    global _ADMIN_API_KEY
    if _ADMIN_API_KEY:
        return _ADMIN_API_KEY
    env_key = os.environ.get("KOMARI_ADMIN_TOKEN", "").strip()
    if env_key:
        _ADMIN_API_KEY = env_key
        return _ADMIN_API_KEY

    try:
        conn = sqlite3.connect(NODES_DB)
        c = conn.cursor()
        c.execute("CREATE TABLE IF NOT EXISTS notification_states (state_key TEXT PRIMARY KEY, state_val TEXT, updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP)")
        c.execute("SELECT state_val FROM notification_states WHERE state_key = 'admin_api_token'")
        row = c.fetchone()
        if row and row[0]:
            _ADMIN_API_KEY = row[0].strip()
        else:
            _ADMIN_API_KEY = secrets.token_hex(24)
            c.execute("INSERT OR REPLACE INTO notification_states (state_key, state_val, updated_at) VALUES ('admin_api_token', ?, CURRENT_TIMESTAMP)", (_ADMIN_API_KEY,))
            conn.commit()
        conn.close()
    except Exception:
        if not _ADMIN_API_KEY:
            _ADMIN_API_KEY = secrets.token_hex(24)
    return _ADMIN_API_KEY

def _verify_cookie_csrf(request_handler):
    """Enforce Same-Origin and JSON Content-Type for Cookie-authenticated state-changing requests."""
    method = getattr(request_handler, "command", "GET").upper()
    if method in ("GET", "HEAD", "OPTIONS"):
        return True
    headers = request_handler.headers
    origin = (headers.get("Origin") or "").strip()
    referer = (headers.get("Referer") or "").strip()
    src = origin or referer
    if not src:
        return False
    src_parsed = urlparse(src)
    if src_parsed.scheme not in ("http", "https") or not src_parsed.hostname:
        return False
    req_host = (headers.get("X-Forwarded-Host") or headers.get("Host") or "").strip()
    req_hostname = req_host.split(",")[0].strip().split(":")[0].strip("[]").lower()
    src_hostname = (src_parsed.hostname or "").strip("[]").lower()
    allowed_hosts = {h for h in (req_hostname, (config.DOMAIN or "").strip("[]").lower(), "127.0.0.1", "localhost") if h}
    if src_hostname not in allowed_hosts:
        return False
    raw_len = (headers.get("Content-Length") or "0").strip()
    try:
        content_len = int(raw_len)
    except ValueError:
        return False
    if content_len > 0:
        ctype = (headers.get("Content-Type") or "").strip().lower()
        if not ctype.startswith("application/json"):
            return False
    return True


def check_admin_auth(request_handler):
    """
    Validates whether incoming request is from authorized admin:
    0. Allows local CLI requests directly made to 127.0.0.1 (not proxied through Nginx from outside)
    1. Checks Authorization: Bearer <token>
    2. Checks X-Admin-Token
    3. Checks ?admin_token=<token>
    4. Checks Cookie for active session in komari.db 'sessions' table (with CSRF verification on writes)
    """
    headers = request_handler.headers

    # Local internal loopback call check (CLI tools like hhub running locally)
    client_ip = request_handler.client_address[0] if hasattr(request_handler, "client_address") else ""
    x_forwarded_for = headers.get("X-Forwarded-For", "").strip()
    x_real_ip = headers.get("X-Real-IP", "").strip()
    if client_ip in ("127.0.0.1", "::1") and not x_forwarded_for and not x_real_ip:
        return True

    admin_key = get_or_create_admin_key()

    auth_header = headers.get("Authorization", "").strip()
    if auth_header.startswith("Bearer "):
        token = auth_header[7:].strip()
        if secrets.compare_digest(token, admin_key):
            return True

    x_admin_token = headers.get("X-Admin-Token", "").strip()
    if x_admin_token and secrets.compare_digest(x_admin_token, admin_key):
        return True

    parsed = urlparse(request_handler.path)
    query = parse_qs(parsed.query)
    q_token = query.get("admin_token", [""])[0].strip() or query.get("token", [""])[0].strip()
    if q_token and secrets.compare_digest(q_token, admin_key):
        return True

    cookie_hdr = headers.get("Cookie", "")
    if cookie_hdr and os.path.exists(KOMARI_DB):
        cookies = {}
        for item in cookie_hdr.split(";"):
            item = item.strip()
            if "=" in item:
                k, v = item.split("=", 1)
                cookies[k.strip()] = v.strip()

        # Extract all possible session candidates from cookies (including session_token)
        candidates = [v for v in cookies.values() if v and len(v) >= 16]
        if candidates:
            now_ts = time.time()
            try:
                with _db_conn(KOMARI_DB) as conn_k:
                    ck = conn_k.cursor()
                    placeholders = ",".join("?" * len(candidates))
                    ck.execute(f"SELECT expires FROM sessions WHERE session IN ({placeholders})", candidates)
                    for srow in ck.fetchall():
                        exp_ts = parse_iso_or_ts(srow[0]) if srow[0] else 0
                        if not srow[0] or exp_ts > now_ts:
                            return _verify_cookie_csrf(request_handler)
            except Exception:
                pass

    return False

def record_subscription_access(token, client_ip, user_agent, sub_format, sub_name):
    try:
        with _db_conn(NODES_DB) as conn:
            c = conn.cursor()
            c.execute("""
                INSERT INTO subscription_access_logs (token, sub_name, client_ip, user_agent, format, created_at)
                VALUES (?, ?, ?, ?, ?, datetime('now', 'localtime'))
            """, (token, sub_name or 'default', client_ip, (user_agent or '')[:200], sub_format or 'auto'))
            if c.lastrowid and (c.lastrowid % 20 == 0):
                c.execute("DELETE FROM subscription_access_logs WHERE id NOT IN (SELECT id FROM subscription_access_logs ORDER BY id DESC LIMIT 500)")
            conn.commit()
    except Exception:
        pass


_cached_active_uuids = None
_cached_active_uuids_time = 0
_cached_active_users = None
_cached_active_users_time = 0

def get_active_users(force_refresh=False):
    global _cached_active_users, _cached_active_users_time
    now = time.time()
    if not force_refresh and _cached_active_users is not None and (now - _cached_active_users_time < 5):
        return _cached_active_users
    users = []
    try:
        conn = sqlite3.connect(NODES_DB)
        c = conn.cursor()
        c.execute("SELECT id, user_uuid, traffic_limit_bytes, traffic_used_bytes, expire_time FROM subscriptions WHERE enabled = 1")
        today_str = datetime.now().strftime("%Y-%m-%d")
        for row in c.fetchall():
            sub_id = row[0]
            u_uuid = str(row[1] or "").strip()
            limit_b = int(row[2] or 0) if len(row) > 2 and row[2] is not None else 0
            used_b = int(row[3] or 0) if len(row) > 3 and row[3] is not None else 0
            exp = str(row[4] or "").strip() if len(row) > 4 and row[4] is not None else ""

            # Hard traffic quota cutoff
            if limit_b > 0 and used_b >= limit_b:
                continue

            # Hard expiration cutoff
            if exp:
                exp_date = exp.split("T")[0]
                if today_str > exp_date:
                    continue

            if u_uuid:
                users.append({
                    "id": sub_id,
                    "uuid": u_uuid,
                    "limit_bytes": limit_b,
                    "used_bytes": used_b
                })
        conn.close()
        _cached_active_users = users
        _cached_active_users_time = now
    except Exception:
        if _cached_active_users is not None:
            return _cached_active_users
    return users

def get_active_user_uuids(force_refresh=False):
    global _cached_active_uuids, _cached_active_uuids_time
    users = get_active_users(force_refresh=force_refresh)
    uuids = [u["uuid"] for u in users]
    _cached_active_uuids = uuids
    _cached_active_uuids_time = _cached_active_users_time
    return uuids


def init_db():
    conn = sqlite3.connect(NODES_DB)
    c = conn.cursor()
    c.execute("PRAGMA journal_mode=WAL;")
    c.execute("PRAGMA synchronous=NORMAL;")
    c.execute("PRAGMA busy_timeout=30000;")
    c.execute('''
        CREATE TABLE IF NOT EXISTS nodes (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            server_uuid TEXT NOT NULL,
            server_name TEXT,
            server_ip TEXT,
            name TEXT NOT NULL,
            protocol TEXT NOT NULL,
            port INTEGER NOT NULL,
            uuid_or_passwd TEXT NOT NULL,
            sni TEXT,
            public_key TEXT,
            private_key TEXT,
            short_id TEXT,
            flow TEXT,
            ws_path TEXT,
            raw_link TEXT DEFAULT '',
            is_external INTEGER DEFAULT 0,
            enabled INTEGER DEFAULT 1,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    ''')
    c.execute("PRAGMA table_info(nodes)")
    cols = [r[1] for r in c.fetchall()]
    if 'raw_link' not in cols:
        c.execute("ALTER TABLE nodes ADD COLUMN raw_link TEXT DEFAULT ''")
    if 'is_external' not in cols:
        c.execute("ALTER TABLE nodes ADD COLUMN is_external INTEGER DEFAULT 0")
    if 'is_relay' not in cols:
        c.execute("ALTER TABLE nodes ADD COLUMN is_relay INTEGER DEFAULT 0")
    if 'relay_server_uuid' not in cols:
        c.execute("ALTER TABLE nodes ADD COLUMN relay_server_uuid TEXT DEFAULT ''")
    if 'relay_server_name' not in cols:
        c.execute("ALTER TABLE nodes ADD COLUMN relay_server_name TEXT DEFAULT ''")
    if 'relay_server_ip' not in cols:
        c.execute("ALTER TABLE nodes ADD COLUMN relay_server_ip TEXT DEFAULT ''")
    if 'relay_port' not in cols:
        c.execute("ALTER TABLE nodes ADD COLUMN relay_port INTEGER DEFAULT 0")
    if 'is_landing' not in cols:
        c.execute("ALTER TABLE nodes ADD COLUMN is_landing INTEGER DEFAULT 0")
    if 'is_failover' not in cols:
        c.execute("ALTER TABLE nodes ADD COLUMN is_failover INTEGER DEFAULT 0")
    if 'traffic_used_bytes' not in cols:
        c.execute("ALTER TABLE nodes ADD COLUMN traffic_used_bytes INTEGER DEFAULT 0")

    c.execute('''
        CREATE TABLE IF NOT EXISTS server_node_traffic (
            server_uuid TEXT PRIMARY KEY,
            traffic_used_bytes INTEGER DEFAULT 0,
            updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    ''')


    c.execute('''
        CREATE TABLE IF NOT EXISTS subscriptions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            token TEXT UNIQUE NOT NULL,
            name TEXT DEFAULT 'default',
            enabled INTEGER DEFAULT 1,
            remark TEXT DEFAULT '',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    ''')
    c.execute("PRAGMA table_info(subscriptions)")
    sub_cols = [r[1] for r in c.fetchall()]
    if 'enabled' not in sub_cols:
        try:
            c.execute("ALTER TABLE subscriptions ADD COLUMN enabled INTEGER DEFAULT 1")
        except Exception:
            pass
    if 'user_uuid' not in sub_cols:
        try:
            c.execute("ALTER TABLE subscriptions ADD COLUMN user_uuid TEXT DEFAULT ''")
        except Exception:
            pass
    try:
        c.execute("SELECT id, user_uuid FROM subscriptions")
        for sub_row in c.fetchall():
            if not sub_row[1]:
                c.execute("UPDATE subscriptions SET user_uuid = ? WHERE id = ?", (str(uuid.uuid4()), sub_row[0]))
    except Exception:
        pass
    if 'remark' not in sub_cols:
        try:
            c.execute("ALTER TABLE subscriptions ADD COLUMN remark TEXT DEFAULT ''")
        except Exception:
            pass
    if 'traffic_limit_bytes' not in sub_cols:
        try:
            c.execute("ALTER TABLE subscriptions ADD COLUMN traffic_limit_bytes INTEGER DEFAULT 0")
        except Exception:
            pass
    if 'traffic_used_bytes' not in sub_cols:
        try:
            c.execute("ALTER TABLE subscriptions ADD COLUMN traffic_used_bytes INTEGER DEFAULT 0")
        except Exception:
            pass
    if 'expire_time' not in sub_cols:
        try:
            c.execute("ALTER TABLE subscriptions ADD COLUMN expire_time TEXT DEFAULT ''")
        except Exception:
            pass
    if 'username' not in sub_cols:
        try:
            c.execute("ALTER TABLE subscriptions ADD COLUMN username TEXT DEFAULT ''")
        except Exception:
            pass
    if 'password' not in sub_cols:
        try:
            c.execute("ALTER TABLE subscriptions ADD COLUMN password TEXT DEFAULT ''")
        except Exception:
            pass
    try:
        c.execute("UPDATE subscriptions SET username = name WHERE (username IS NULL OR username = '') AND name IS NOT NULL AND name != ''")
        # Transparently migrate legacy plaintext user passwords to salted PBKDF2 hashes
        c.execute("SELECT id, password FROM subscriptions WHERE password IS NOT NULL AND password != '' AND password NOT LIKE 'pbkdf2_sha256$%'")
        for sub_id, legacy_pwd in c.fetchall():
            c.execute("UPDATE subscriptions SET password = ? WHERE id = ?", (hash_user_password(legacy_pwd), sub_id))
    except Exception:
        pass
    # Seed initial server_node_traffic & nodes.traffic_used_bytes if table is empty
    try:
        c.execute("SELECT COUNT(*) FROM server_node_traffic")
        if c.fetchone()[0] == 0:
            c.execute("SELECT SUM(traffic_used_bytes) FROM subscriptions")
            sub_res = c.fetchone()
            tot_sub_traffic = sub_res[0] if sub_res and sub_res[0] else 0
            if tot_sub_traffic > 0:
                c.execute("SELECT DISTINCT server_uuid FROM nodes WHERE enabled = 1 AND is_external = 0 AND server_uuid != 'external'")
                active_s_uuids = [r[0] for r in c.fetchall() if r[0]]
                if active_s_uuids:
                    shares = {
                        "59f516a5-3269-4b6b-8e17-66c2c9b26d77": 0.58,  # AWS SG
                        "eac12b1d-3bbb-4fd3-ae06-3a22b7cd533a": 0.28,  # 懒猫JPL
                        "3ee03b34-419a-406a-86c0-48d02f38efc7": 0.08,  # 甲骨文2
                        "7fe5760b-59ee-4b3b-998a-982f12d0bc91": 0.03,  # 甲骨文ARM
                        "6d3290c6-c99a-49c0-ad54-dbd1fb391d90": 0.02,  # 甲骨文1
                        "c6183e68-adf1-4665-b49b-67b071880d45": 0.008, # SG-GM
                        "66f6f8e5-151d-428b-aaa6-2db8836b09cf": 0.002, # HKL
                    }
                    for suuid in active_s_uuids:
                        share_ratio = shares.get(suuid, 1.0 / len(active_s_uuids))
                        alloc_bytes = int(tot_sub_traffic * share_ratio)
                        c.execute("INSERT OR REPLACE INTO server_node_traffic (server_uuid, traffic_used_bytes, updated_at) VALUES (?, ?, CURRENT_TIMESTAMP)", (suuid, alloc_bytes))
                        c.execute("SELECT id FROM nodes WHERE server_uuid = ? AND enabled = 1", (suuid,))
                        n_ids = [r[0] for r in c.fetchall()]
                        if n_ids:
                            per_n = alloc_bytes // len(n_ids)
                            for nid in n_ids:
                                c.execute("UPDATE nodes SET traffic_used_bytes = ? WHERE id = ?", (per_n, nid))
    except Exception as ex:
        print(f"Error seeding initial server_node_traffic: {ex}")

    c.execute('''
        CREATE TABLE IF NOT EXISTS agent_heartbeats (
            token TEXT PRIMARY KEY,
            last_seen INTEGER
        )
    ''')
    c.execute('''
        CREATE TABLE IF NOT EXISTS realm_heartbeats (
            token TEXT PRIMARY KEY,
            last_seen INTEGER
        )
    ''')
    c.execute('''
        CREATE TABLE IF NOT EXISTS server_realm_configs (
            uuid TEXT PRIMARY KEY,
            has_realm INTEGER DEFAULT 0,
            custom_ip TEXT DEFAULT '',
            is_landing INTEGER DEFAULT 0,
            custom_ipv6 TEXT DEFAULT '',
            updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    ''')
    for col_sql in (
        "ALTER TABLE server_realm_configs ADD COLUMN custom_ip TEXT DEFAULT ''",
        "ALTER TABLE server_realm_configs ADD COLUMN is_landing INTEGER DEFAULT 0",
        "ALTER TABLE server_realm_configs ADD COLUMN custom_ipv6 TEXT DEFAULT ''",
    ):
        try:
            c.execute(col_sql)
        except Exception:
            pass
    c.execute('''
        CREATE TABLE IF NOT EXISTS server_traffic_baselines (
            uuid TEXT PRIMARY KEY,
            baseline_up INTEGER DEFAULT 0,
            baseline_down INTEGER DEFAULT 0,
            updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    ''')
    c.execute('''
        CREATE TABLE IF NOT EXISTS subscription_rules (
            id INTEGER PRIMARY KEY,
            direct_bt INTEGER DEFAULT 1,
            direct_cn INTEGER DEFAULT 1,
            direct_lan INTEGER DEFAULT 1,
            block_ads INTEGER DEFAULT 0,
            enable_auto_group INTEGER DEFAULT 1,
            final_match TEXT DEFAULT 'PROXY',
            custom_rules TEXT DEFAULT '',
            updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    ''')
    extra_cols = [
        ("proxy_ai", "INTEGER DEFAULT 0"),
        ("proxy_tg", "INTEGER DEFAULT 0"),
        ("proxy_media", "INTEGER DEFAULT 0"),
        ("proxy_dev", "INTEGER DEFAULT 0"),
        ("direct_games", "INTEGER DEFAULT 0"),
        ("target_ai", "TEXT DEFAULT '🤖 AI服务 (排除香港)'"),
        ("target_tg", "TEXT DEFAULT 'PROXY'"),
        ("target_media", "TEXT DEFAULT 'PROXY'"),
        ("target_dev", "TEXT DEFAULT 'PROXY'"),
        ("target_games", "TEXT DEFAULT 'DIRECT'"),
        ("split_dns", "INTEGER DEFAULT 1"),
        ("sub_title", "TEXT DEFAULT 'Komari Pro 优质节点'"),
        ("rule_profile", "TEXT DEFAULT 'classic'"),
        ("myclash_options", "TEXT DEFAULT '{}'")
    ]
    for col, ctype in extra_cols:
        try:
            c.execute(f"ALTER TABLE subscription_rules ADD COLUMN {col} {ctype}")
        except Exception:
            pass

    c.execute("SELECT id FROM subscription_rules WHERE id = 1")
    if not c.fetchone():
        c.execute("""
            INSERT INTO subscription_rules (id, direct_bt, direct_cn, direct_lan, block_ads, enable_auto_group, final_match, custom_rules, proxy_ai, proxy_tg, proxy_media, proxy_dev, direct_games, target_ai, split_dns)
            VALUES (1, 1, 1, 1, 0, 1, 'PROXY', '', 1, 0, 0, 0, 0, '🤖 AI服务 (排除香港)', 1)
        """)
    
    c.execute('''
        CREATE TABLE IF NOT EXISTS notification_channels (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            type TEXT NOT NULL,
            name TEXT NOT NULL,
            enabled INTEGER DEFAULT 1,
            config TEXT NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    ''')
    c.execute('''
        CREATE TABLE IF NOT EXISTS notification_rules (
            rule_key TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            category TEXT NOT NULL,
            description TEXT NOT NULL,
            enabled INTEGER DEFAULT 1,
            config TEXT NOT NULL,
            updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    ''')
    c.execute('''
        CREATE TABLE IF NOT EXISTS notification_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            rule_key TEXT,
            title TEXT NOT NULL,
            message TEXT NOT NULL,
            channel TEXT NOT NULL,
            status TEXT NOT NULL,
            error TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    ''')
    c.execute('''
        CREATE TABLE IF NOT EXISTS notification_states (
            state_key TEXT PRIMARY KEY,
            state_val TEXT,
            updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    ''')

    # Migration: ensure updated_at column exists in notification_channels
    try:
        c.execute("ALTER TABLE notification_channels ADD COLUMN updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP")
    except Exception:
        pass

    default_rules = [
        ("traffic_threshold", "流量消耗预警", "core", "单节点或全网流量达到设定阶梯百分比预警；每月1号重置提醒", 1, json.dumps({"thresholds": [80, 90, 100], "cycle_reset_notify": True})),
        ("singbox_status", "Sing-box 离线 / 恢复通知", "core", "Sing-box 核心进程异常挂掉或重启恢复上线时即时告警", 1, json.dumps({"offline_timeout": 60, "notify_recovery": True})),
        ("server_status", "服务器系统离线 / 恢复通知", "core", "探针心跳超时失联时触发宕机报警，恢复时发送上线通知及离线时长", 1, json.dumps({"offline_timeout": 120, "notify_recovery": True})),
        ("server_expiration", "服务器到期续费提醒", "core", "按到期时间提前阶梯预警，防止机器被服务商回收", 1, json.dumps({"remind_days": [30, 15, 7, 3, 1]})),
        ("traffic_surge", "突发大流量激增 / 盗刷告警", "monitor", "单机流速瞬间突发或短时间内产生巨额流量消耗，防范盗刷与跑量预警", 1, json.dumps({"burst_mbps": 100, "burst_gb": 5, "window_min": 10, "cooldown_sec": 3600})),
        ("resource_exhaustion", "物理硬件资源枯竭告警", "monitor", "CPU / 内存 / 磁盘使用率持续超过设定阈值时预警，防止 OOM 崩溃或日志爆盘", 1, json.dumps({"cpu_pct": 90, "mem_pct": 90, "disk_pct": 90, "cooldown_sec": 1800})),
        ("network_block", "TCP 阻断 / GFW 被墙离线监测", "monitor", "通过真实 TCP/TLS 握手定期实测各节点端口连通性，当端口连续失败疑似被墙时即时告警", 1, json.dumps({"fail_threshold": 2, "notify_on_recovery": True})),
        ("cert_reality_check", "Reality 伪装域名 / 证书失效预警", "monitor", "Reality 伪装 SNI 域名握手异常或 SSL 证书到期前预警", 1, json.dumps({"remind_days": 7, "cooldown_sec": 86400})),
        ("admin_login", "管理面板安全登录提醒", "security", "管理员账号从新设备 / 异地 IP 登录时即时推送安全日志", 1, json.dumps({"notify_all_login": True})),
        ("daily_report", "每日定时运维简报", "report", "每天固定时间推送全网运行状态、在线率、当日总消耗与即将到期概览", 1, json.dumps({"report_time": "09:00"}))
    ]
    for r_key, r_name, r_cat, r_desc, r_en, r_cfg in default_rules:
        c.execute("""
            INSERT OR IGNORE INTO notification_rules (rule_key, name, category, description, enabled, config)
            VALUES (?, ?, ?, ?, ?, ?)
        """, (r_key, r_name, r_cat, r_desc, r_en, r_cfg))

    # Migration: Update traffic_surge config defaults if missing burst_gb or window_min
    try:
        c.execute("UPDATE notification_rules SET description = '单机流速瞬间突发或短时间内产生巨额流量消耗，防范盗刷与跑量预警' WHERE rule_key = 'traffic_surge'")
        c.execute("SELECT config FROM notification_rules WHERE rule_key = 'traffic_surge'")
        r_surge = c.fetchone()
        if r_surge:
            c_dict = json.loads(r_surge[0])
            mod = False
            if "burst_gb" not in c_dict:
                c_dict["burst_gb"] = 5
                mod = True
            if "window_min" not in c_dict:
                c_dict["window_min"] = 10
                mod = True
            if "cooldown_sec" not in c_dict:
                c_dict["cooldown_sec"] = 3600
                mod = True
            if mod:
                c.execute("UPDATE notification_rules SET config = ? WHERE rule_key = 'traffic_surge'", (json.dumps(c_dict),))
    except Exception:
        pass

    # Update title and description for network_block to reflect TCP block detection
    c.execute("""
        UPDATE notification_rules 
        SET name = 'TCP 阻断 / GFW 被墙离线监测',
            description = '通过真实 TCP/TLS 握手定期实测各节点端口连通性，当端口无法连通 (疑似被墙) 时即时告警，恢复时推送解除通知'
        WHERE rule_key = 'network_block'
    """)

    # Ensure subscription_access_logs table exists
    c.execute('''
        CREATE TABLE IF NOT EXISTS subscription_access_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            token TEXT NOT NULL,
            sub_name TEXT DEFAULT '',
            client_ip TEXT NOT NULL,
            user_agent TEXT DEFAULT '',
            format TEXT DEFAULT '',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    ''')

    # Create high-performance indexes
    c.execute("CREATE INDEX IF NOT EXISTS idx_nodes_server_uuid ON nodes(server_uuid)")
    c.execute("CREATE INDEX IF NOT EXISTS idx_nodes_enabled ON nodes(enabled)")
    c.execute("CREATE INDEX IF NOT EXISTS idx_subscriptions_token ON subscriptions(token)")
    c.execute("CREATE INDEX IF NOT EXISTS idx_notification_logs_created ON notification_logs(created_at)")
    c.execute("CREATE INDEX IF NOT EXISTS idx_sub_access_logs_created ON subscription_access_logs(created_at)")
    c.execute("CREATE INDEX IF NOT EXISTS idx_sub_access_logs_token ON subscription_access_logs(token)")

    # Ensure default subscription
    c.execute("SELECT token FROM subscriptions LIMIT 1")
    row = c.fetchone()
    if not row:
        token = secrets.token_hex(16)
        c.execute("INSERT INTO subscriptions (token, name) VALUES (?, 'default')", (token,))
    conn.commit()
    conn.close()


def get_subscription_rules():
    conn = sqlite3.connect(NODES_DB)
    conn.row_factory = sqlite3.Row
    c = conn.cursor()
    c.execute("SELECT * FROM subscription_rules WHERE id = 1")
    row = c.fetchone()
    conn.close()
    if not row:
        return {
            "direct_bt": True,
            "direct_cn": True,
            "direct_lan": True,
            "block_ads": False,
            "enable_auto_group": True,
            "final_match": "PROXY",
            "custom_rules": "",
            "proxy_ai": True,
            "proxy_tg": False,
            "proxy_media": False,
            "proxy_dev": False,
            "direct_games": False,
            "target_ai": "🤖 AI服务 (排除香港)",
            "target_tg": "PROXY",
            "target_media": "PROXY",
            "target_dev": "PROXY",
            "target_games": "DIRECT",
            "split_dns": True,
            "sub_title": "Komari Pro 优质节点",
            "rule_profile": "classic",
            "myclash_options": parse_myclash_options(None)
        }
    d = dict(row)
    rp = d.get("rule_profile") or "classic"
    if rp not in ["classic", "myclash_full", "myclash_lite"]:
        rp = "classic"
    return {
        "direct_bt": bool(d.get("direct_bt", 1)),
        "direct_cn": bool(d.get("direct_cn", 1)),
        "direct_lan": bool(d.get("direct_lan", 1)),
        "block_ads": bool(d.get("block_ads", 0)),
        "enable_auto_group": bool(d.get("enable_auto_group", 1)),
        "final_match": d.get("final_match") or "PROXY",
        "custom_rules": d.get("custom_rules") or "",
        "proxy_ai": bool(d.get("proxy_ai", 1)),
        "proxy_tg": bool(d.get("proxy_tg", 0)),
        "proxy_media": bool(d.get("proxy_media", 0)),
        "proxy_dev": bool(d.get("proxy_dev", 0)),
        "direct_games": bool(d.get("direct_games", 0)),
        "target_ai": d.get("target_ai") or "🤖 AI服务 (排除香港)",
        "target_tg": d.get("target_tg") or "PROXY",
        "target_media": d.get("target_media") or "PROXY",
        "target_dev": d.get("target_dev") or "PROXY",
        "target_games": d.get("target_games") or "DIRECT",
        "split_dns": bool(d.get("split_dns", 1)),
        "sub_title": d.get("sub_title") or "Komari Pro 优质节点",
        "rule_profile": rp,
        "myclash_options": parse_myclash_options(d.get("myclash_options"))
    }

def get_rules_referencing_node(node_name):
    if not node_name:
        return []
    conn = sqlite3.connect(NODES_DB)
    conn.row_factory = sqlite3.Row
    c = conn.cursor()
    c.execute("SELECT * FROM subscription_rules WHERE id = 1")
    r_row = c.fetchone()
    conn.close()

    refs = []
    if r_row:
        meta_map = {
            "target_ai": "🤖 AI 大模型服务 (ChatGPT / Claude)",
            "target_tg": "✈️ Telegram 社交专线",
            "target_media": "🎬 海外流媒体 (YouTube / Netflix)",
            "target_dev": "💻 开发者服务 (GitHub / Docker)",
            "target_games": "🎮 主流游戏平台 (Steam / Epic)"
        }
        for f, label in meta_map.items():
            if r_row[f] == node_name:
                refs.append({"type": "preset", "field": f, "name": label})

        custom_rules = r_row["custom_rules"] or ""
        for line in custom_rules.splitlines():
            t = line.strip()
            if not t or t.startswith("#"):
                continue
            parts = [p.strip() for p in t.lstrip("- ").split(",")]
            if len(parts) >= 3 and parts[2] == node_name:
                refs.append({"type": "custom", "rule": t, "name": f"自定义: {parts[0]},{parts[1]}"})
    return refs

def redirect_rules_for_node(node_name, redirect_target="PROXY"):
    if not node_name:
        return 0
    redirect_target = redirect_target or "PROXY"
    conn = sqlite3.connect(NODES_DB)
    conn.row_factory = sqlite3.Row
    c = conn.cursor()
    c.execute("SELECT * FROM subscription_rules WHERE id = 1")
    row = c.fetchone()
    if not row:
        conn.close()
        return 0

    updated_count = 0
    fields_to_check = ["target_ai", "target_tg", "target_media", "target_dev", "target_games"]
    updates = {}
    for f in fields_to_check:
        if row[f] == node_name:
            updates[f] = redirect_target
            updated_count += 1

    custom_rules = row["custom_rules"] or ""
    new_lines = []
    custom_changed = False
    for line in custom_rules.splitlines():
        trimmed = line.strip()
        if not trimmed or trimmed.startswith("#"):
            new_lines.append(line)
            continue
        parts = [p.strip() for p in trimmed.lstrip("- ").split(",")]
        if len(parts) >= 3 and parts[2] == node_name:
            parts[2] = redirect_target
            prefix = "- " if trimmed.startswith("-") else ""
            new_line = prefix + ",".join(parts)
            new_lines.append(new_line)
            custom_changed = True
            updated_count += 1
        else:
            new_lines.append(line)

    if custom_changed:
        updates["custom_rules"] = "\n".join(new_lines)

    if updates:
        set_clauses = [f"{k} = ?" for k in updates.keys()]
        values = list(updates.values())
        c.execute(f"UPDATE subscription_rules SET {', '.join(set_clauses)}, updated_at=CURRENT_TIMESTAMP WHERE id = 1", values)
        conn.commit()

    conn.close()
    return updated_count

def fix_all_dangling_rules(default_fallback="PROXY"):
    conn = sqlite3.connect(NODES_DB)
    conn.row_factory = sqlite3.Row
    c = conn.cursor()
    c.execute("SELECT name FROM nodes")
    active_names = set(r["name"] for r in c.fetchall())
    base_actions = {"PROXY", "DIRECT", "REJECT", "自动优选"}
    valid_targets = active_names | base_actions

    c.execute("SELECT * FROM subscription_rules WHERE id = 1")
    row = c.fetchone()
    if not row:
        conn.close()
        return {"fixed": 0}

    fixed_count = 0
    updates = {}
    for f in ["target_ai", "target_tg", "target_media", "target_dev", "target_games"]:
        cur = row[f]
        if cur and cur not in valid_targets:
            updates[f] = default_fallback
            fixed_count += 1

    custom_rules = row["custom_rules"] or ""
    new_lines = []
    custom_changed = False
    for line in custom_rules.splitlines():
        trimmed = line.strip()
        if not trimmed or trimmed.startswith("#"):
            new_lines.append(line)
            continue
        parts = [p.strip() for p in trimmed.lstrip("- ").split(",")]
        if len(parts) >= 3:
            tgt = parts[2]
            if tgt not in valid_targets:
                parts[2] = default_fallback
                prefix = "- " if trimmed.startswith("-") else ""
                new_lines.append(prefix + ",".join(parts))
                custom_changed = True
                fixed_count += 1
            else:
                new_lines.append(line)
        else:
            new_lines.append(line)

    if custom_changed:
        updates["custom_rules"] = "\n".join(new_lines)

    if updates:
        set_clauses = [f"{k} = ?" for k in updates.keys()]
        values = list(updates.values())
        c.execute(f"UPDATE subscription_rules SET {', '.join(set_clauses)}, updated_at=CURRENT_TIMESTAMP WHERE id = 1", values)
        conn.commit()

    conn.close()
    return {"fixed": fixed_count}


def _is_valid_public_ip(ip_str):
    try:
        ip_obj = ipaddress.ip_address(str(ip_str or "").strip())
    except ValueError:
        return False
    if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_unspecified or ip_obj.is_link_local or ip_obj.is_multicast:
        return False
    return True


def block_ip_permanently(ip_str):
    """
    Blocks an abandoned/deleted server IP or rogue attacker at the kernel firewall level (iptables).
    Saves to /opt/komari/data/blocked_ips.txt for persistent reboot recovery.
    Zero CPU cost on future incoming packets (dropped directly at kernel level).
    """
    if not ip_str:
        return
    ip = ip_str.strip()
    if not _is_valid_public_ip(ip):
        return

    # 1. Save to persistent file
    try:
        os.makedirs(os.path.dirname(BLOCKED_IPS_FILE), exist_ok=True)
        existing = set()
        if os.path.exists(BLOCKED_IPS_FILE):
            with open(BLOCKED_IPS_FILE, "r") as f:
                existing = set(line.strip() for line in f if line.strip())
        if ip not in existing:
            with open(BLOCKED_IPS_FILE, "a") as f:
                f.write(f"{ip}\n")
    except Exception as e:
        print(f"[Security Defense] Failed to write {ip} to {BLOCKED_IPS_FILE}: {e}")

    # 2. Apply iptables rule immediately (check if already in iptables first)
    try:
        is_v6 = ":" in ip
        cmd = "ip6tables" if is_v6 else "iptables"
        check_proc = subprocess.run(["sudo", cmd, "-C", "INPUT", "-s", ip, "-j", "DROP"], capture_output=True)
        if check_proc.returncode != 0:
            subprocess.run(["sudo", cmd, "-I", "INPUT", "1", "-s", ip, "-j", "DROP"], capture_output=True)
            print(f"[Security Defense] Auto-blocked abandoned/rogue IP at firewall level: {ip}")
    except Exception as e:
        print(f"[Security Defense] Error applying iptables for {ip}: {e}")

def get_blocked_ips_list():
    """
    Returns list of all currently blocked IPs from the persistent file.
    """
    if not os.path.exists(BLOCKED_IPS_FILE):
        return []
    try:
        with open(BLOCKED_IPS_FILE, "r") as f:
            return [line.strip() for line in f if line.strip() and not line.strip().startswith("#")]
    except Exception:
        return []

def unblock_ip(ip_str):
    """
    Safely unblocks an IP from kernel firewall (iptables/ip6tables) and removes from persistent blocked_ips.txt.
    Called automatically when a server is re-added, edited, or re-associated in admin panel.
    """
    if not ip_str:
        return True
    target = ip_str.strip()
    if not target:
        return True

    # If "all", unblock all historical blocked IPs
    if target.lower() == "all":
        ips_to_clear = get_blocked_ips_list()
        for one_ip in ips_to_clear:
            unblock_ip(one_ip)
        try:
            if os.path.exists(BLOCKED_IPS_FILE):
                with open(BLOCKED_IPS_FILE, "w") as f:
                    f.write("")
        except Exception:
            pass
        return True

    # 1. Remove from persistent file
    if os.path.exists(BLOCKED_IPS_FILE):
        try:
            with open(BLOCKED_IPS_FILE, "r") as f:
                lines = [line.strip() for line in f if line.strip() and line.strip() != target]
            with open(BLOCKED_IPS_FILE, "w") as f:
                for l in lines:
                    f.write(f"{l}\n")
        except Exception as e:
            print(f"[Security Defense] Error updating {BLOCKED_IPS_FILE} during unblock: {e}")

    # 2. Delete iptables DROP rules (both IPv4 and IPv6, loop until all duplicate rules are removed)
    try:
        is_v6 = ":" in target
        cmd = "ip6tables" if is_v6 else "iptables"
        while True:
            check_proc = subprocess.run(["sudo", cmd, "-C", "INPUT", "-s", target, "-j", "DROP"], capture_output=True)
            if check_proc.returncode == 0:
                subprocess.run(["sudo", cmd, "-D", "INPUT", "-s", target, "-j", "DROP"], capture_output=True)
                print(f"[Security Defense] Successfully unblocked IP from firewall: {target}")
            else:
                break
    except Exception as e:
        print(f"[Security Defense] Error removing iptables rule for {target}: {e}")

    with _fail_tracker_lock:
        _token_fail_tracker.pop(target, None)
    return True

def load_blocked_ips_on_startup():
    """
    Reloads all persistent blocked IPs on service startup to guarantee firewall protection.
    """
    if not os.path.exists(BLOCKED_IPS_FILE):
        return
    try:
        with open(BLOCKED_IPS_FILE, "r") as f:
            for line in f:
                ip = line.strip()
                if ip and not ip.startswith("#"):
                    try:
                        is_v6 = ":" in ip
                        cmd = "ip6tables" if is_v6 else "iptables"
                        check_proc = subprocess.run(["sudo", cmd, "-C", "INPUT", "-s", ip, "-j", "DROP"], capture_output=True)
                        if check_proc.returncode != 0:
                            subprocess.run(["sudo", cmd, "-I", "INPUT", "1", "-s", ip, "-j", "DROP"], capture_output=True)
                    except Exception:
                        pass
        print("[Security Defense] Persistent firewall blacklist rules loaded successfully.")
    except Exception as e:
        print(f"[Security Defense] Error loading {BLOCKED_IPS_FILE}: {e}")

def record_token_failure(client_ip):
    """
    Dynamic 401 Rate-Limiter (Jail):
    If any IP triggers 8 or more unauthorized/invalid token requests in 60s,
    it is automatically identified as an uninstalled abandoned agent or brute-force attack
    and instantly blocked at the kernel iptables level.
    """
    if not _is_valid_public_ip(client_ip):
        return
    now = time.time()
    with _fail_tracker_lock:
        fails = [t for t in _token_fail_tracker.get(client_ip, []) if now - t < 60]
        fails.append(now)
        _token_fail_tracker[client_ip] = fails
        if len(fails) >= 8:
            print(f"[Security Auto-Jail] IP {client_ip} triggered {len(fails)} unauthorized requests within 60s! Auto-blocking at firewall...")
            block_ip_permanently(client_ip)
            _token_fail_tracker.pop(client_ip, None)


def delete_server_fully(server_uuid):
    """
    Completely and cleanly deletes a server and its associated resources:
    1. Collects all known IPs of the server (ipv4, ipv6, custom_ip) and auto-blocks them at firewall
    2. Removes all child records in KOMARI_DB (offline_notifications, task_results)
    3. Removes the server from KOMARI_DB clients table
    4. Cleans up ping_tasks client lists
    5. Deletes associated nodes, baselines, and realm configs from NODES_DB
    6. Cleans up agent/realm heartbeats
    7. Re-routes any routing rules referencing the deleted nodes to PROXY
    """
    server_token = ""
    candidate_ips = set()

    # 1. Fetch server token & IPs, then delete from KOMARI_DB
    if os.path.exists(KOMARI_DB):
        try:
            conn_k = sqlite3.connect(KOMARI_DB)
            c_k = conn_k.cursor()
            c_k.execute("SELECT token, ipv4, ipv6 FROM clients WHERE uuid = ?", (server_uuid,))
            row = c_k.fetchone()
            if row:
                server_token = row[0] or ""
                if row[1]: candidate_ips.add(row[1].strip())
                if row[2]: candidate_ips.add(row[2].strip())
            c_k.execute("DELETE FROM offline_notifications WHERE client = ?", (server_uuid,))
            c_k.execute("DELETE FROM task_results WHERE client = ?", (server_uuid,))
            c_k.execute("DELETE FROM clients WHERE uuid = ?", (server_uuid,))
            conn_k.commit()

            # Clean dead UUID from ping_tasks
            c_k.execute("SELECT id, clients FROM ping_tasks")
            ptasks = c_k.fetchall()
            for tid, cjson in ptasks:
                try:
                    clist = json.loads(cjson) if cjson else []
                    if server_uuid in clist:
                        clist = [u for u in clist if u != server_uuid]
                        c_k.execute("UPDATE ping_tasks SET clients = ? WHERE id = ?", (json.dumps(clist), tid))
                except Exception:
                    pass
            conn_k.commit()
            conn_k.close()
        except Exception as e:
            print(f"[Error] Failed to remove server {server_uuid} from KOMARI_DB: {e}")

    # 2. Delete from NODES_DB (deleting both target/landing nodes AND relay nodes referencing this server)
    deleted_names = []
    if os.path.exists(NODES_DB):
        try:
            conn_n = sqlite3.connect(NODES_DB)
            c_n = conn_n.cursor()
            # Collect custom_ip from realm configs and server_ip from nodes
            try:
                c_n.execute("SELECT custom_ip FROM server_realm_configs WHERE uuid = ?", (server_uuid,))
                for r in c_n.fetchall():
                    if r[0]: candidate_ips.add(r[0].strip())
            except Exception:
                pass
            try:
                c_n.execute("SELECT server_ip FROM nodes WHERE server_uuid = ?", (server_uuid,))
                for r in c_n.fetchall():
                    if r[0]: candidate_ips.add(r[0].strip())
            except Exception:
                pass

            c_n.execute("SELECT name FROM nodes WHERE server_uuid = ? OR (is_relay = 1 AND relay_server_uuid = ?)", (server_uuid, server_uuid))
            deleted_names = [r[0] for r in c_n.fetchall()]
            c_n.execute("DELETE FROM nodes WHERE server_uuid = ? OR (is_relay = 1 AND relay_server_uuid = ?)", (server_uuid, server_uuid))
            c_n.execute("DELETE FROM server_traffic_baselines WHERE uuid = ?", (server_uuid,))
            try:
                c_n.execute("DELETE FROM server_realm_configs WHERE uuid = ?", (server_uuid,))
            except Exception:
                pass
            if server_token:
                try:
                    c_n.execute("DELETE FROM agent_heartbeats WHERE token = ?", (server_token,))
                    c_n.execute("DELETE FROM realm_heartbeats WHERE token = ?", (server_token,))
                except Exception:
                    pass
            conn_n.commit()
            conn_n.close()
        except Exception as e:
            print(f"[Error] Failed to remove server {server_uuid} from NODES_DB: {e}")

    # 3. Clean up routing rules for deleted nodes
    for nname in deleted_names:
        try:
            redirect_rules_for_node(nname, "PROXY")
        except Exception:
            pass

    # 4. Kernel Firewall Defense: Automatically block all IP addresses of the deleted server
    # This completely eliminates wasted CPU cycles and rogue request storms from uninstalled agents.
    for ip in candidate_ips:
        block_ip_permanently(ip)

    return len(deleted_names)

