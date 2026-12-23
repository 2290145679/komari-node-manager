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
from datetime import datetime, timedelta, timezone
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
    if 'max_devices' not in sub_cols:
        try:
            c.execute("ALTER TABLE subscriptions ADD COLUMN max_devices INTEGER DEFAULT 0")
        except Exception:
            pass
    if 'email' not in sub_cols:
        try:
            c.execute("ALTER TABLE subscriptions ADD COLUMN email TEXT DEFAULT ''")
        except Exception:
            pass
    try:
        c.execute("CREATE INDEX IF NOT EXISTS idx_subscriptions_email ON subscriptions(LOWER(email))")
    except Exception:
        pass
    for col_def in (
        ("last_seen", "INTEGER DEFAULT 0"),
        ("last_seen_ip", "TEXT DEFAULT ''"),
        ("last_seen_server", "TEXT DEFAULT ''"),
    ):
        if col_def[0] not in sub_cols:
            try:
                c.execute(f"ALTER TABLE subscriptions ADD COLUMN {col_def[0]} {col_def[1]}")
            except Exception:
                pass
    # Backfill subscriptions.last_seen from any existing proxy sessions on upgrade
    try:
        c.execute(
            """
            SELECT s.sub_id, s.last_seen, s.device_ip, s.server_uuid
            FROM user_device_sessions s
            JOIN (
                SELECT sub_id, MAX(last_seen) AS max_seen
                FROM user_device_sessions
                WHERE device_type = 'proxy' AND blocked_until <= ?
                GROUP BY sub_id
            ) m ON s.sub_id = m.sub_id AND s.last_seen = m.max_seen
            WHERE s.device_type = 'proxy'
            """,
            (int(time.time()),),
        )
        for b_sid, b_seen, b_ip, b_srv in c.fetchall():
            c.execute(
                """
                UPDATE subscriptions
                SET last_seen = ?,
                    last_seen_ip = CASE WHEN COALESCE(last_seen_ip, '') = '' THEN ? ELSE last_seen_ip END,
                    last_seen_server = CASE WHEN COALESCE(last_seen_server, '') = '' THEN ? ELSE last_seen_server END
                WHERE id = ? AND COALESCE(last_seen, 0) < ?
                """,
                (int(b_seen or 0), str(b_ip or "")[:64], str(b_srv or "")[:64], int(b_sid), int(b_seen or 0)),
            )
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
                    share_ratio = 1.0 / len(active_s_uuids)
                    for suuid in active_s_uuids:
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
        CREATE TABLE IF NOT EXISTS email_verify_codes (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            email TEXT NOT NULL,
            code_hash TEXT NOT NULL,
            salt TEXT NOT NULL,
            client_ip TEXT DEFAULT '',
            created_at INTEGER NOT NULL,
            expires_at INTEGER NOT NULL,
            attempts INTEGER DEFAULT 0,
            used INTEGER DEFAULT 0
        )
    ''')
    try:
        c.execute("CREATE INDEX IF NOT EXISTS idx_email_verify_lookup ON email_verify_codes(email, used, expires_at)")
    except Exception:
        pass

    c.execute('''
        CREATE TABLE IF NOT EXISTS captcha_challenges (
            captcha_id TEXT PRIMARY KEY,
            code_hash TEXT NOT NULL,
            salt TEXT NOT NULL,
            client_ip TEXT DEFAULT '',
            created_at INTEGER NOT NULL,
            expires_at INTEGER NOT NULL,
            used INTEGER DEFAULT 0
        )
    ''')
    c.execute('''
        CREATE TABLE IF NOT EXISTS auth_rate_limits (
            bucket_key TEXT PRIMARY KEY,
            fail_count INTEGER DEFAULT 0,
            first_fail_ts INTEGER DEFAULT 0,
            last_fail_ts INTEGER DEFAULT 0,
            locked_until INTEGER DEFAULT 0
        )
    ''')
    c.execute('''
        CREATE TABLE IF NOT EXISTS email_send_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            email TEXT DEFAULT '',
            client_ip TEXT DEFAULT '',
            sent_at INTEGER NOT NULL
        )
    ''')
    try:
        c.execute("CREATE INDEX IF NOT EXISTS idx_email_send_events_ts ON email_send_events(sent_at)")
    except Exception:
        pass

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
        ("myclash_options", "TEXT DEFAULT '{}'"),
        ("intranet_mode", "INTEGER DEFAULT 0"),
        ("intranet_dns", "TEXT DEFAULT ''")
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

    c.execute('''
        CREATE TABLE IF NOT EXISTS user_device_sessions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            sub_id INTEGER NOT NULL,
            device_key TEXT NOT NULL,
            device_type TEXT NOT NULL DEFAULT 'proxy',
            device_ip TEXT DEFAULT '',
            server_uuid TEXT DEFAULT '',
            last_seen INTEGER NOT NULL,
            created_at INTEGER NOT NULL,
            blocked_until INTEGER DEFAULT 0,
            UNIQUE(sub_id, device_type, device_key)
        )
    ''')

    # Create high-performance indexes
    c.execute("CREATE INDEX IF NOT EXISTS idx_nodes_server_uuid ON nodes(server_uuid)")
    c.execute("CREATE INDEX IF NOT EXISTS idx_nodes_enabled ON nodes(enabled)")
    c.execute("CREATE INDEX IF NOT EXISTS idx_subscriptions_token ON subscriptions(token)")
    c.execute("CREATE INDEX IF NOT EXISTS idx_notification_logs_created ON notification_logs(created_at)")
    c.execute("CREATE INDEX IF NOT EXISTS idx_sub_access_logs_created ON subscription_access_logs(created_at)")
    c.execute("CREATE INDEX IF NOT EXISTS idx_sub_access_logs_token ON subscription_access_logs(token)")
    c.execute("CREATE INDEX IF NOT EXISTS idx_user_dev_sub_seen ON user_device_sessions(sub_id, last_seen)")

    c.execute('''
        CREATE TABLE IF NOT EXISTS server_ssh_credentials (
            server_uuid TEXT PRIMARY KEY,
            host TEXT NOT NULL DEFAULT '',
            port INTEGER NOT NULL DEFAULT 22,
            username TEXT NOT NULL DEFAULT 'root',
            auth_type TEXT NOT NULL DEFAULT 'password',
            secret_enc TEXT NOT NULL DEFAULT '',
            verified INTEGER NOT NULL DEFAULT 0,
            auto_repair INTEGER NOT NULL DEFAULT 0,
            updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    ''')
    for ssh_col in ("verified INTEGER NOT NULL DEFAULT 0", "auto_repair INTEGER NOT NULL DEFAULT 0"):
        try:
            c.execute(f"ALTER TABLE server_ssh_credentials ADD COLUMN {ssh_col}")
        except Exception:
            pass
    c.execute('''
        CREATE TABLE IF NOT EXISTS trusted_admin_devices (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            device_id TEXT NOT NULL UNIQUE,
            token_hash TEXT NOT NULL,
            user_uuid TEXT NOT NULL,
            label TEXT NOT NULL DEFAULT '',
            user_agent TEXT NOT NULL DEFAULT '',
            ip_addr TEXT NOT NULL DEFAULT '',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            last_used_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            expires_at TIMESTAMP NOT NULL
        )
    ''')
    c.execute("CREATE INDEX IF NOT EXISTS idx_trusted_dev_hash ON trusted_admin_devices(token_hash)")
    c.execute('''
        CREATE TABLE IF NOT EXISTS traffic_period_usage (
            period_type TEXT NOT NULL,
            period_key TEXT NOT NULL,
            scope_type TEXT NOT NULL,
            entity_id TEXT NOT NULL,
            up_bytes INTEGER NOT NULL DEFAULT 0,
            down_bytes INTEGER NOT NULL DEFAULT 0,
            total_bytes INTEGER NOT NULL DEFAULT 0,
            updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            PRIMARY KEY (period_type, period_key, scope_type, entity_id)
        )
    ''')
    c.execute('''
        CREATE TABLE IF NOT EXISTS server_nic_checkpoints (
            server_uuid TEXT PRIMARY KEY,
            last_raw_up INTEGER NOT NULL DEFAULT 0,
            last_raw_down INTEGER NOT NULL DEFAULT 0,
            updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    ''')
    c.execute("CREATE INDEX IF NOT EXISTS idx_traffic_period_lookup ON traffic_period_usage(period_type, period_key, scope_type)")
    try:
        import ssh_ops
        ssh_ops.cleanup_stale_temp_keys()
    except Exception:
        pass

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
            "myclash_options": parse_myclash_options(None),
            "intranet_mode": False,
            "intranet_dns": ""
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
        "myclash_options": parse_myclash_options(d.get("myclash_options")),
        "intranet_mode": bool(d.get("intranet_mode", 0)),
        "intranet_dns": str(d.get("intranet_dns") or "").strip()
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
    if os.path.exists(BLOCKED_IPS_FILE):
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
    try:
        sync_nginx_dead_tokens_conf(reload_nginx=False)
    except Exception:
        pass


BLOCKED_TOKENS_FILE = os.path.join(DATA_DIR, "blocked_agent_tokens.txt")
NGINX_DEAD_TOKENS_CONF = os.environ.get("KOMARI_NGINX_DEAD_TOKENS_CONF", "/etc/nginx/conf.d/komari_dead_tokens.conf")
NGINX_ACCESS_LOG = os.environ.get("KOMARI_NGINX_ACCESS_LOG", "/var/log/nginx/access.log")

_SAFE_AGENT_TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{8,128}$")
_dead_token_fail_tracker = {}
_nginx_log_cursor = {"inode": None, "offset": 0}
_NGINX_401_RE = re.compile(r'^(\S+)\s+\S+\s+\S+\s+\[[^\]]+\]\s+"[A-Z]+\s+([^\s"]+)[^"]*"\s+401\s+')


def _get_active_client_ips_and_tokens():
    ips = set()
    tokens = set()
    if KOMARI_DB and os.path.exists(KOMARI_DB):
        try:
            with _db_conn(KOMARI_DB) as conn_k:
                for ipv4, ipv6, tok in conn_k.execute("SELECT ipv4, ipv6, token FROM clients").fetchall():
                    if ipv4:
                        ips.add(str(ipv4).strip())
                    if ipv6:
                        ips.add(str(ipv6).strip())
                    if tok:
                        tokens.add(str(tok).strip())
        except Exception:
            pass
    return ips, tokens


def is_active_server_ip(ip_str):
    cand = str(ip_str or "").strip()
    if not cand:
        return False
    ips, _ = _get_active_client_ips_and_tokens()
    return cand in ips


def get_blocked_tokens_list():
    path = os.path.join(DATA_DIR, "blocked_agent_tokens.txt")
    if not os.path.exists(path):
        return []
    out = []
    seen = set()
    try:
        with open(path, "r", encoding="utf-8") as f:
            for line in f:
                t = line.strip()
                if t and _SAFE_AGENT_TOKEN_RE.match(t) and t not in seen:
                    seen.add(t)
                    out.append(t)
    except Exception:
        pass
    return out


def sync_nginx_dead_tokens_conf(reload_nginx=True):
    """Render /etc/nginx/conf.d/komari_dead_tokens.conf and safely reload Nginx if changed."""
    _, active_tokens = _get_active_client_ips_and_tokens()
    tokens = [t for t in get_blocked_tokens_list() if t not in active_tokens]
    conf_path = os.environ.get("KOMARI_NGINX_DEAD_TOKENS_CONF", NGINX_DEAD_TOKENS_CONF)
    conf_dir = os.path.dirname(conf_path)
    if not conf_dir or not os.path.isdir(conf_dir):
        return False

    q_entries = "\n".join(f'    "{t}" 1;' for t in tokens)
    content = (
        "# Auto-generated dead/abandoned agent token blocklist\n"
        "map $arg_token $komari_dead_qtok {\n"
        "    default 0;\n"
        f"{q_entries}\n"
        "}\n"
        "map $http_x_agent_token $komari_dead_htok {\n"
        "    default 0;\n"
        f"{q_entries}\n"
        "}\n"
    )
    try:
        prev = ""
        if os.path.exists(conf_path):
            with open(conf_path, "r", encoding="utf-8") as f:
                prev = f.read()
        if prev == content:
            return False
        tmp_path = f"{conf_path}.tmp"
        with open(tmp_path, "w", encoding="utf-8") as f:
            f.write(content)
        os.replace(tmp_path, conf_path)
        if reload_nginx:
            chk = subprocess.run(["sudo", "nginx", "-t"], capture_output=True)
            if chk.returncode == 0:
                subprocess.run(["sudo", "systemctl", "reload", "nginx"], capture_output=True)
        return True
    except Exception as e:
        print(f"[Security Defense] Failed to sync Nginx dead tokens conf: {e}")
        return False


def block_dead_agent_token(token):
    """Persistently block an uninstalled/dead agent token at Nginx without touching active host IPs."""
    tok = str(token or "").strip()
    if not _SAFE_AGENT_TOKEN_RE.match(tok):
        return False
    _, active_tokens = _get_active_client_ips_and_tokens()
    if tok in active_tokens:
        return False
    bt_file = os.path.join(DATA_DIR, "blocked_agent_tokens.txt")
    try:
        os.makedirs(os.path.dirname(bt_file), exist_ok=True)
        existing = set(get_blocked_tokens_list())
        if tok not in existing:
            with open(bt_file, "a", encoding="utf-8") as f:
                f.write(f"{tok}\n")
            print(f"[Security Defense] Auto-blocked dead agent token at Nginx: {tok[:8]}...")
            sync_nginx_dead_tokens_conf(reload_nginx=True)
            return True
    except Exception as e:
        print(f"[Security Defense] Failed to record dead token: {e}")
    return False


def record_token_failure(client_ip, token=""):
    """
    Dynamic 401 Rate-Limiter (Jail):
    - Blocks unknown/deleted IPs triggering >=8 failures in 60s OR >=12 failures in 300s
      (catching 10s-20s periodic pollers cleanly), while never firewalling active server IPs.
    - Blocks confirmed dead agent tokens triggering >=8 failures in 300s at Nginx so shared
      NAT / multi-tenant hosts stop generating upstream 401 floods cleanly.
    """
    now = time.time()
    tok = str(token or "").strip()
    with _fail_tracker_lock:
        if tok and _SAFE_AGENT_TOKEN_RE.match(tok):
            t_fails = [t for t in _dead_token_fail_tracker.get(tok, []) if now - t < 300]
            t_fails.append(now)
            _dead_token_fail_tracker[tok] = t_fails
            if len(t_fails) >= 8:
                _dead_token_fail_tracker.pop(tok, None)
                block_dead_agent_token(tok)

        if not _is_valid_public_ip(client_ip):
            return
        fails = [t for t in _token_fail_tracker.get(client_ip, []) if now - t < 300]
        fails.append(now)
        _token_fail_tracker[client_ip] = fails
        fails_60s = sum(1 for t in fails if now - t < 60)
        if fails_60s >= 8 or len(fails) >= 12:
            if is_active_server_ip(client_ip):
                _token_fail_tracker.pop(client_ip, None)
                print(f"[Security Warning] Active server IP {client_ip} sent repeated 401s (protected from IP ban; stale agent/token should be cleaned).")
            else:
                print(f"[Security Auto-Jail] IP {client_ip} triggered {len(fails)} unauthorized requests (60s={fails_60s}, 300s={len(fails)})! Auto-blocking at firewall...")
                block_ip_permanently(client_ip)
                _token_fail_tracker.pop(client_ip, None)


def scan_nginx_agent_401_log(log_path=None):
    """Incrementally scan new Nginx access log lines for Komari Core / Node Manager agent 401 loops."""
    lp = log_path or os.environ.get("KOMARI_NGINX_ACCESS_LOG", NGINX_ACCESS_LOG)
    if not lp or not os.path.exists(lp):
        return 0
    processed = 0
    try:
        st = os.stat(lp)
        inode = getattr(st, "st_ino", None)
        size = st.st_size
        if _nginx_log_cursor["inode"] != inode or size < _nginx_log_cursor["offset"]:
            # Start from near the end on fresh startup / log rotation
            _nginx_log_cursor["inode"] = inode
            _nginx_log_cursor["offset"] = max(0, size - 256 * 1024)
        with open(lp, "r", encoding="utf-8", errors="ignore") as f:
            f.seek(_nginx_log_cursor["offset"])
            chunk = f.read(1024 * 1024)
            _nginx_log_cursor["offset"] = f.tell()
        for line in chunk.splitlines():
            if " 401 " not in line:
                continue
            m = _NGINX_401_RE.match(line)
            if not m:
                continue
            ip, url = m.groups()
            if not (url.startswith("/api/clients/v2/rpc") or url.startswith("/api/node-mgr/agent/")):
                continue
            tok = ""
            if "?" in url:
                qs = parse_qs(url.split("?", 1)[1])
                tok = (qs.get("token", [""])[0] or "").strip()
            record_token_failure(ip, token=tok)
            processed += 1
    except Exception:
        pass
    return processed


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
            try:
                c_n.execute("DELETE FROM server_ssh_credentials WHERE server_uuid = ?", (server_uuid,))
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

    # 4. Kernel Firewall Defense & Dead Token Block:
    # Automatically block all IPs and the token of the deleted server so old agents cannot flood 401s.
    if server_token:
        block_dead_agent_token(server_token)
    for ip in candidate_ips:
        if not is_active_server_ip(ip):
            block_ip_permanently(ip)

    return len(deleted_names)


# ==============================================================
# DEVICE LIMIT & CONCURRENT SESSION ENFORCEMENT
# ==============================================================
PROXY_DEVICE_WINDOW = 90
PORTAL_DEVICE_WINDOW = 1800
DEVICE_BLOCK_COOLDOWN = 60

_device_lock = threading.Lock()
_pending_kick_subs = {}  # {sub_id: expire_ts}


def _normalize_device_ip(raw_ip):
    """Normalize client IP for device deduplication (IPv6 grouped by /64)."""
    s = str(raw_ip or "").strip().strip("[]")
    if not s:
        return ""
    if "%" in s:
        s = s.split("%", 1)[0]
    try:
        addr = ipaddress.ip_address(s)
        if isinstance(addr, ipaddress.IPv6Address):
            if addr.ipv4_mapped:
                return str(addr.ipv4_mapped)
            if not addr.is_loopback:
                net = ipaddress.IPv6Network(f"{addr}/64", strict=False)
                return str(net)
        return str(addr)
    except ValueError:
        return s[:64]


def extract_portal_device_key(request_handler, body=None, query=None):
    """Derive a stable per-device identifier for portal logins and info checks."""
    raw_dev = ""
    if isinstance(body, dict) and body.get("device_id"):
        raw_dev = str(body.get("device_id")).strip()
    elif isinstance(query, dict) and query.get("device_id"):
        raw_dev = str(query.get("device_id", [""])[0]).strip()
    elif request_handler is not None:
        raw_dev = str(request_handler.headers.get("X-Device-Id") or "").strip()

    if raw_dev and re.match(r"^[a-zA-Z0-9_.\-:]{4,64}$", raw_dev):
        return f"dev:{raw_dev}"

    client_ip = ""
    ua = ""
    if request_handler is not None:
        try:
            client_ip = request_handler.get_client_ip() or ""
        except Exception:
            client_ip = ""
        ua = str(request_handler.headers.get("User-Agent") or "")[:200]
    fp = hashlib.sha256(f"{client_ip}|{ua}".encode("utf-8", errors="ignore")).hexdigest()[:24]
    return f"fp:{fp}"


def _cleanup_stale_device_sessions(cursor, now_ts):
    stale_cutoff = now_ts - max(PROXY_DEVICE_WINDOW, PORTAL_DEVICE_WINDOW)
    cursor.execute(
        "DELETE FROM user_device_sessions WHERE last_seen < ? AND blocked_until < ?",
        (stale_cutoff, now_ts),
    )


def check_and_register_portal_device(sub_id, device_key, client_ip="", now_ts=None):
    """Check and register a portal device login/session against subscriptions.max_devices."""
    if not sub_id or not device_key:
        return {"allowed": True, "online_count": 0, "max_devices": 0}
    now = int(now_ts or time.time())
    with _device_lock:
        with _db_conn(NODES_DB) as conn:
            c = conn.cursor()
            c.execute("SELECT COALESCE(max_devices, 0) FROM subscriptions WHERE id = ?", (sub_id,))
            row = c.fetchone()
            max_dev = max(0, int(row[0] or 0)) if row else 0
            _cleanup_stale_device_sessions(c, now)

            c.execute(
                """
                SELECT device_key, created_at, blocked_until
                FROM user_device_sessions
                WHERE sub_id = ? AND device_type = 'portal'
                  AND last_seen >= ? AND blocked_until <= ?
                ORDER BY created_at ASC, id ASC
                """,
                (sub_id, now - PORTAL_DEVICE_WINDOW, now),
            )
            active_rows = c.fetchall()
            active_keys = [r[0] for r in active_rows]

            if device_key in active_keys:
                c.execute(
                    """
                    UPDATE user_device_sessions
                    SET last_seen = ?, device_ip = ?, blocked_until = 0
                    WHERE sub_id = ? AND device_type = 'portal' AND device_key = ?
                    """,
                    (now, str(client_ip or "")[:64], sub_id, device_key),
                )
                conn.commit()
                return {"allowed": True, "online_count": len(active_keys), "max_devices": max_dev}

            if max_dev > 0 and len(active_keys) >= max_dev:
                conn.commit()
                return {
                    "allowed": False,
                    "online_count": len(active_keys),
                    "max_devices": max_dev,
                    "error": f"已达最大同时登录设备上限 ({max_dev} 台)，请先在其他设备退出登录或联系管理员重置在线设备",
                }

            c.execute(
                """
                INSERT INTO user_device_sessions (sub_id, device_type, device_key, device_ip, server_uuid, last_seen, created_at, blocked_until)
                VALUES (?, 'portal', ?, ?, '', ?, ?, 0)
                ON CONFLICT(sub_id, device_type, device_key) DO UPDATE SET
                    device_ip = excluded.device_ip,
                    last_seen = excluded.last_seen,
                    created_at = ?,
                    blocked_until = 0
                """,
                (sub_id, device_key, str(client_ip or "")[:64], now, now, now),
            )
            conn.commit()
            return {"allowed": True, "online_count": len(active_keys) + 1, "max_devices": max_dev}


def release_portal_device(token, device_key):
    """Release a portal device slot immediately on explicit user logout."""
    if not token or not device_key:
        return False
    with _device_lock:
        with _db_conn(NODES_DB) as conn:
            c = conn.cursor()
            c.execute("SELECT id FROM subscriptions WHERE token = ?", (token,))
            row = c.fetchone()
            if not row:
                return False
            c.execute(
                "DELETE FROM user_device_sessions WHERE sub_id = ? AND device_type = 'portal' AND device_key = ?",
                (row[0], device_key),
            )
            deleted = c.rowcount > 0
            conn.commit()
            return deleted


def clear_user_devices(sub_id):
    """Clear all recorded online device sessions for a user and queue active connection kick."""
    if not sub_id:
        return 0
    now = int(time.time())
    with _device_lock:
        _pending_kick_subs[int(sub_id)] = now + 15
        with _db_conn(NODES_DB) as conn:
            c = conn.cursor()
            c.execute("DELETE FROM user_device_sessions WHERE sub_id = ?", (int(sub_id),))
            removed = c.rowcount
            conn.commit()
            return removed


def sync_and_enforce_proxy_devices(server_uuid, active_clients_map, now_ts=None):
    """Record active node client IPs and return excess IPs to kick per subscription."""
    now = int(now_ts or time.time())
    kick_devices = {}
    exceeded_events = []

    if not isinstance(active_clients_map, dict):
        return kick_devices, exceeded_events

    with _device_lock:
        # Expire stale pending manual kicks
        for sid_k in [k for k, exp in _pending_kick_subs.items() if exp <= now]:
            _pending_kick_subs.pop(sid_k, None)

        with _db_conn(NODES_DB) as conn:
            c = conn.cursor()
            _cleanup_stale_device_sessions(c, now)
            c.execute("SELECT id, COALESCE(name, username, '用户'), COALESCE(max_devices, 0) FROM subscriptions")
            sub_meta = {int(r[0]): (r[1], max(0, int(r[2] or 0))) for r in c.fetchall()}
            seen_sub_updates = {}

            for sid_str, raw_ip_list in active_clients_map.items():
                try:
                    sid = int(sid_str)
                except (TypeError, ValueError):
                    continue
                if not isinstance(raw_ip_list, list) or not raw_ip_list:
                    continue

                norm_to_raws = {}
                for raw_ip in raw_ip_list:
                    rip = str(raw_ip or "").strip()
                    if not rip:
                        continue
                    nip = _normalize_device_ip(rip)
                    if not nip:
                        continue
                    norm_to_raws.setdefault(nip, []).append(rip)

                if not norm_to_raws:
                    continue

                if sid in _pending_kick_subs and _pending_kick_subs[sid] > now:
                    all_raws = []
                    for rlist in norm_to_raws.values():
                        all_raws.extend(rlist)
                    if all_raws:
                        kick_devices[str(sid)] = list(dict.fromkeys(all_raws))
                    continue

                sub_name, max_dev = sub_meta.get(sid, (f"sub_{sid}", 0))

                c.execute(
                    """
                    SELECT device_key, created_at, last_seen, blocked_until
                    FROM user_device_sessions
                    WHERE sub_id = ? AND device_type = 'proxy'
                      AND (last_seen >= ? OR blocked_until > ?)
                    ORDER BY created_at ASC, id ASC
                    """,
                    (sid, now - PROXY_DEVICE_WINDOW, now),
                )
                rows = c.fetchall()
                blocked_keys = {r[0] for r in rows if int(r[3] or 0) > now}
                active_keys = [r[0] for r in rows if int(r[3] or 0) <= now and int(r[2] or 0) >= now - PROXY_DEVICE_WINDOW]
                active_set = list(active_keys)

                kicked_for_sub = []
                for nip, raws in norm_to_raws.items():
                    if nip in blocked_keys:
                        kicked_for_sub.extend(raws)
                        continue
                    if nip in active_set:
                        c.execute(
                            """
                            UPDATE user_device_sessions
                            SET last_seen = ?, device_ip = ?, server_uuid = ?
                            WHERE sub_id = ? AND device_type = 'proxy' AND device_key = ?
                            """,
                            (now, raws[0][:64], str(server_uuid or "")[:64], sid, nip),
                        )
                    elif max_dev > 0 and len(active_set) >= max_dev:
                        # Exceeded limit: mark excess device in cooldown and kick its connections
                        c.execute(
                            """
                            INSERT INTO user_device_sessions (sub_id, device_type, device_key, device_ip, server_uuid, last_seen, created_at, blocked_until)
                            VALUES (?, 'proxy', ?, ?, ?, ?, ?, ?)
                            ON CONFLICT(sub_id, device_type, device_key) DO UPDATE SET
                                device_ip = excluded.device_ip,
                                server_uuid = excluded.server_uuid,
                                last_seen = excluded.last_seen,
                                blocked_until = excluded.blocked_until
                            """,
                            (sid, nip, raws[0][:64], str(server_uuid or "")[:64], now, now, now + DEVICE_BLOCK_COOLDOWN),
                        )
                        kicked_for_sub.extend(raws)
                        exceeded_events.append({
                            "sub_id": sid,
                            "sub_name": sub_name,
                            "max_devices": max_dev,
                            "excess_ip": raws[0],
                            "active_count": len(active_set),
                        })
                    else:
                        c.execute(
                            """
                            INSERT INTO user_device_sessions (sub_id, device_type, device_key, device_ip, server_uuid, last_seen, created_at, blocked_until)
                            VALUES (?, 'proxy', ?, ?, ?, ?, ?, 0)
                            ON CONFLICT(sub_id, device_type, device_key) DO UPDATE SET
                                device_ip = excluded.device_ip,
                                server_uuid = excluded.server_uuid,
                                last_seen = excluded.last_seen,
                                created_at = ?,
                                blocked_until = 0
                            """,
                            (sid, nip, raws[0][:64], str(server_uuid or "")[:64], now, now, now),
                        )
                        active_set.append(nip)

                # If admin lowered max_devices while more devices were already active, evict tail overflow
                if max_dev > 0 and len(active_set) > max_dev:
                    overflow_keys = active_set[max_dev:]
                    for ok_key in overflow_keys:
                        c.execute(
                            """
                            UPDATE user_device_sessions
                            SET blocked_until = ?, last_seen = ?
                            WHERE sub_id = ? AND device_type = 'proxy' AND device_key = ?
                            """,
                            (now + DEVICE_BLOCK_COOLDOWN, now, sid, ok_key),
                        )
                        if ok_key in norm_to_raws:
                            kicked_for_sub.extend(norm_to_raws[ok_key])
                            exceeded_events.append({
                                "sub_id": sid,
                                "sub_name": sub_name,
                                "max_devices": max_dev,
                                "excess_ip": norm_to_raws[ok_key][0],
                                "active_count": max_dev,
                            })

                if kicked_for_sub:
                    kick_devices[str(sid)] = list(dict.fromkeys(kicked_for_sub))

                kicked_set = set(kicked_for_sub)
                active_ip = ""
                for raws in norm_to_raws.values():
                    for r_ip in raws:
                        if r_ip not in kicked_set:
                            active_ip = r_ip[:64]
                            break
                    if active_ip:
                        break
                if active_ip:
                    seen_sub_updates[sid] = (now, active_ip, str(server_uuid or "")[:64])

            if seen_sub_updates:
                try:
                    for upd_sid, (upd_now, upd_ip, upd_srv) in seen_sub_updates.items():
                        c.execute(
                            """
                            UPDATE subscriptions
                            SET last_seen = CASE WHEN COALESCE(last_seen, 0) < ? THEN ? ELSE COALESCE(last_seen, 0) END,
                                last_seen_ip = CASE WHEN ? != '' THEN ? ELSE COALESCE(last_seen_ip, '') END,
                                last_seen_server = CASE WHEN ? != '' THEN ? ELSE COALESCE(last_seen_server, '') END
                            WHERE id = ?
                              AND (COALESCE(last_seen, 0) < ? OR COALESCE(last_seen_ip, '') != ? OR COALESCE(last_seen_server, '') != ?)
                            """,
                            (upd_now, upd_now, upd_ip, upd_ip, upd_srv, upd_srv, upd_sid, upd_now, upd_ip, upd_srv),
                        )
                except Exception:
                    pass

            conn.commit()
    return kick_devices, exceeded_events


def get_server_name_map():
    """Return {server_uuid: server_name} lookup from nodes.db and komari.db."""
    name_map = {}
    try:
        with _db_conn(NODES_DB) as conn:
            for suuid, sname in conn.execute(
                "SELECT server_uuid, server_name FROM nodes WHERE COALESCE(server_uuid, '') != '' AND COALESCE(server_name, '') != ''"
            ):
                if suuid not in name_map:
                    name_map[str(suuid)] = str(sname)
    except Exception:
        pass
    try:
        if KOMARI_DB and os.path.exists(KOMARI_DB):
            with _db_conn(KOMARI_DB) as conn_k:
                for kuuid, kname in conn_k.execute(
                    "SELECT uuid, name FROM clients WHERE COALESCE(uuid, '') != '' AND COALESCE(name, '') != ''"
                ):
                    name_map[str(kuuid)] = str(kname)
    except Exception:
        pass
    return name_map


def get_panel_name():
    """Return customized panel brand name from komari configs, defaulting to 'Komari Pro'."""
    default_name = "Komari Pro"
    try:
        if KOMARI_DB and os.path.exists(KOMARI_DB):
            with _db_conn(KOMARI_DB) as conn_k:
                row = conn_k.execute("SELECT value FROM configs WHERE key = 'panel_name'").fetchone()
                if row and row[0] is not None:
                    raw = row[0]
                    try:
                        val = json.loads(raw)
                    except Exception:
                        val = raw
                    cleaned = str(val or "").strip()[:64]
                    if cleaned:
                        return cleaned
    except Exception:
        pass
    return default_name


_SAFE_LOGO_DATA_RE = re.compile(r"^data:image/(png|jpeg|jpg|gif|webp);base64,[A-Za-z0-9+/=]+$")


def sanitize_panel_logo(raw_val):
    """Validate and normalize custom panel logo (emoji, safe http/relative URL, or raster data URI)."""
    default_logo = "🌸"
    s = str(raw_val or "").strip()
    if not s:
        return default_logo
    low = s.lower()
    if low.startswith(("https://", "http://")) or (s.startswith("/") and not s.startswith("//")):
        cleaned = re.sub(r"[\s<>\"'\x00-\x1f\x7f]", "", s)[:512]
        return cleaned or default_logo
    if low.startswith("data:image/"):
        compact = re.sub(r"\s+", "", s)
        if len(compact) <= 262144 and _SAFE_LOGO_DATA_RE.match(compact):
            return compact
        return default_logo
    cleaned = re.sub(r"[\x00-\x1f\x7f<>\"']", "", s).strip()[:8]
    return cleaned or default_logo


def get_panel_logo():
    """Return customized panel logo from komari configs, defaulting to '🌸'."""
    try:
        if KOMARI_DB and os.path.exists(KOMARI_DB):
            with _db_conn(KOMARI_DB) as conn_k:
                row = conn_k.execute("SELECT value FROM configs WHERE key = 'panel_logo'").fetchone()
                if row and row[0] is not None:
                    raw = row[0]
                    try:
                        val = json.loads(raw)
                    except Exception:
                        val = raw
                    return sanitize_panel_logo(val)
    except Exception:
        pass
    return "🌸"


def get_user_device_stats_map(now_ts=None):
    """Return active device counts and recent session metadata keyed by sub_id."""
    now = int(now_ts or time.time())
    stats = {}
    srv_names = get_server_name_map()
    with _db_conn(NODES_DB) as conn:
        c = conn.cursor()
        try:
            c.execute(
                """
                SELECT sub_id, device_type, device_key, device_ip, server_uuid, last_seen, blocked_until
                FROM user_device_sessions
                WHERE (device_type = 'proxy' AND last_seen >= ?)
                   OR (device_type = 'portal' AND last_seen >= ?)
                   OR blocked_until > ?
                ORDER BY last_seen DESC
                """,
                (now - PROXY_DEVICE_WINDOW, now - PORTAL_DEVICE_WINDOW, now),
            )
            rows = c.fetchall()
        except Exception:
            rows = []

    for sub_id, dev_type, dev_key, dev_ip, srv_uuid, last_seen, blocked_until in rows:
        sid = int(sub_id)
        entry = stats.setdefault(sid, {"proxy_count": 0, "portal_count": 0, "online_count": 0, "proxy_last_seen": 0, "devices": []})
        is_blocked = int(blocked_until or 0) > now
        ls_val = int(last_seen or 0)
        if not is_blocked:
            if dev_type == "proxy":
                entry["proxy_count"] += 1
                if ls_val > entry["proxy_last_seen"]:
                    entry["proxy_last_seen"] = ls_val
            elif dev_type == "portal":
                entry["portal_count"] += 1
        suuid_str = str(srv_uuid or "")
        entry["devices"].append({
            "type": dev_type,
            "ip": dev_ip or dev_key,
            "key": dev_key,
            "server_uuid": suuid_str,
            "server_name": srv_names.get(suuid_str, ""),
            "last_seen": ls_val,
            "blocked": is_blocked,
        })
    for sid, entry in stats.items():
        entry["online_count"] = max(entry["proxy_count"], entry["portal_count"])
    return stats


TRUSTED_DEVICE_COOKIE = "komari_trusted_device"
TRUSTED_DEVICE_TTL_DAYS = 30


def _ensure_trusted_devices_table():
    with _db_conn(NODES_DB) as conn:
        conn.execute('''
            CREATE TABLE IF NOT EXISTS trusted_admin_devices (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                device_id TEXT NOT NULL UNIQUE,
                token_hash TEXT NOT NULL,
                user_uuid TEXT NOT NULL,
                label TEXT NOT NULL DEFAULT '',
                user_agent TEXT NOT NULL DEFAULT '',
                ip_addr TEXT NOT NULL DEFAULT '',
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                last_used_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                expires_at TIMESTAMP NOT NULL
            )
        ''')
        conn.execute("CREATE INDEX IF NOT EXISTS idx_trusted_dev_hash ON trusted_admin_devices(token_hash)")
        conn.commit()


def _parse_cookie_header(headers, name):
    cookie_hdr = (headers.get("Cookie", "") if headers else "") or ""
    for item in cookie_hdr.split(";"):
        item = item.strip()
        if "=" in item:
            k, v = item.split("=", 1)
            if k.strip() == name:
                return v.strip()
    return ""


def _derive_device_label(user_agent=""):
    ua = (user_agent or "").lower()
    browser = "浏览器"
    if "edg/" in ua:
        browser = "Edge"
    elif "firefox/" in ua:
        browser = "Firefox"
    elif "chrome/" in ua and "edg/" not in ua:
        browser = "Chrome"
    elif "safari/" in ua and "chrome/" not in ua:
        browser = "Safari"

    os_name = "设备"
    if "iphone" in ua:
        os_name = "iPhone"
    elif "ipad" in ua:
        os_name = "iPad"
    elif "android" in ua:
        os_name = "Android"
    elif "mac os x" in ua or "macintosh" in ua:
        os_name = "macOS"
    elif "windows" in ua:
        os_name = "Windows"
    elif "linux" in ua:
        os_name = "Linux"
    return f"{browser} · {os_name}"


def build_cookie_header(name, value, max_age=2592000, is_https=True):
    """Build hardened HttpOnly SameSite=Lax Set-Cookie header value."""
    sec = "; Secure" if is_https else ""
    return f"{name}={value}; Path=/; HttpOnly; SameSite=Lax; Max-Age={int(max_age)}{sec}"


def get_komari_user_meta(username):
    """Fetch non-secret user metadata (uuid, username, has_2fa) from KOMARI_DB."""
    u = str(username or "").strip()
    if not u or not os.path.exists(KOMARI_DB):
        return None
    with _db_conn(KOMARI_DB) as conn_k:
        row = conn_k.execute(
            "SELECT uuid, username, COALESCE(two_factor, '') FROM users WHERE username = ? LIMIT 1",
            (u,),
        ).fetchone()
    if not row or not row[0]:
        return None
    return {
        "uuid": str(row[0]),
        "username": str(row[1]),
        "has_2fa": bool(str(row[2] or "").strip()),
    }


def verify_komari_admin_password(username, password):
    """Verify Komari admin credentials directly against KOMARI_DB users table."""
    u = str(username or "").strip()
    p = str(password or "")
    if not u or not p or not os.path.exists(KOMARI_DB):
        return None
    cand_hash = base64.b64encode(hashlib.sha256(p.encode("utf-8")).digest()).decode("utf-8")
    with _db_conn(KOMARI_DB) as conn_k:
        row = conn_k.execute(
            "SELECT uuid, username, passwd, COALESCE(two_factor, '') FROM users WHERE username = ? LIMIT 1",
            (u,),
        ).fetchone()
    if not row or not row[2]:
        return None
    if not secrets.compare_digest(cand_hash, str(row[2])):
        return None
    return {
        "uuid": str(row[0]),
        "username": str(row[1]),
        "has_2fa": bool(str(row[3] or "").strip()),
    }


def get_komari_session_user_uuid(request_handler=None):
    """Resolve current authenticated admin user UUID from session cookie or default primary admin."""
    if not os.path.exists(KOMARI_DB):
        return ""
    headers = getattr(request_handler, "headers", None)
    sess_tok = _parse_cookie_header(headers, "session_token")
    with _db_conn(KOMARI_DB) as conn_k:
        if sess_tok:
            srow = conn_k.execute("SELECT uuid FROM sessions WHERE session = ? LIMIT 1", (sess_tok,)).fetchone()
            if srow and srow[0]:
                return str(srow[0])
        urow = conn_k.execute("SELECT uuid FROM users ORDER BY rowid ASC LIMIT 1").fetchone()
        return str(urow[0]) if urow and urow[0] else ""


def issue_komari_session(user_uuid, user_agent="", ip_addr="", login_method="trusted_device", ttl_days=30):
    """Create a live Komari session row in KOMARI_DB so both Komari Go and node-mgr accept it."""
    if not user_uuid or not os.path.exists(KOMARI_DB):
        return None, 0
    tok = secrets.token_urlsafe(32)
    now_dt = datetime.now(timezone.utc)
    exp_dt = now_dt + timedelta(days=int(ttl_days or 30))
    now_s = now_dt.strftime("%Y-%m-%d %H:%M:%S+00:00")
    exp_s = exp_dt.strftime("%Y-%m-%d %H:%M:%S+00:00")
    with _db_conn(KOMARI_DB) as conn_k:
        conn_k.execute(
            """
            INSERT INTO sessions (uuid, session, user_agent, ip, login_method, latest_online, latest_user_agent, latest_ip, expires, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (user_uuid, tok, (user_agent or "")[:300], (ip_addr or "")[:100], login_method, now_s, (user_agent or "")[:300], (ip_addr or "")[:100], exp_s, now_s),
        )
        conn_k.commit()
    return tok, int(ttl_days or 30) * 86400


def create_trusted_device(user_uuid, user_agent="", ip_addr="", label="", ttl_days=TRUSTED_DEVICE_TTL_DAYS):
    """Register a new trusted admin browser environment and return (raw_cookie_token, device_meta, max_age)."""
    _ensure_trusted_devices_table()
    raw_tok = secrets.token_urlsafe(32)
    tok_hash = hashlib.sha256(raw_tok.encode("utf-8")).hexdigest()
    dev_id = secrets.token_hex(8)
    clean_label = (str(label or "").strip()[:80]) or _derive_device_label(user_agent)
    now_dt = datetime.now(timezone.utc)
    exp_dt = now_dt + timedelta(days=int(ttl_days or TRUSTED_DEVICE_TTL_DAYS))
    exp_s = exp_dt.strftime("%Y-%m-%d %H:%M:%S+00:00")
    with _db_conn(NODES_DB) as conn:
        conn.execute(
            """
            INSERT INTO trusted_admin_devices (device_id, token_hash, user_uuid, label, user_agent, ip_addr, created_at, last_used_at, expires_at)
            VALUES (?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, ?)
            """,
            (dev_id, tok_hash, user_uuid, clean_label, (user_agent or "")[:300], (ip_addr or "")[:100], exp_s),
        )
        conn.execute("DELETE FROM trusted_admin_devices WHERE expires_at <= datetime('now')")
        conn.commit()
    meta = {
        "device_id": dev_id,
        "label": clean_label,
        "ip_addr": (ip_addr or "")[:100],
        "expires_at": exp_s,
    }
    return raw_tok, meta, int(ttl_days or TRUSTED_DEVICE_TTL_DAYS) * 86400


def verify_trusted_device_cookie(headers, user_uuid, ip_addr=""):
    """Validate komari_trusted_device cookie against unexpired DB hash and refresh last_used_at."""
    raw_tok = _parse_cookie_header(headers, TRUSTED_DEVICE_COOKIE)
    if not raw_tok or not user_uuid:
        return None
    _ensure_trusted_devices_table()
    tok_hash = hashlib.sha256(raw_tok.encode("utf-8")).hexdigest()
    now_ts = time.time()
    with _db_conn(NODES_DB) as conn:
        row = conn.execute(
            """
            SELECT device_id, label, user_agent, ip_addr, expires_at
            FROM trusted_admin_devices
            WHERE token_hash = ? AND user_uuid = ?
            LIMIT 1
            """,
            (tok_hash, user_uuid),
        ).fetchone()
        if not row:
            return None
        exp_ts = parse_iso_or_ts(row[4]) if row[4] else 0
        if exp_ts <= now_ts:
            conn.execute("DELETE FROM trusted_admin_devices WHERE token_hash = ?", (tok_hash,))
            conn.commit()
            return None
        conn.execute(
            "UPDATE trusted_admin_devices SET last_used_at = CURRENT_TIMESTAMP, ip_addr = ? WHERE token_hash = ?",
            ((ip_addr or row[3] or "")[:100], tok_hash),
        )
        conn.commit()
    return {
        "device_id": row[0],
        "label": row[1],
        "user_agent": row[2],
        "ip_addr": ip_addr or row[3],
        "expires_at": row[4],
    }


def list_trusted_devices(user_uuid, headers=None):
    """List active trusted admin devices without exposing token hashes or secrets."""
    _ensure_trusted_devices_table()
    raw_tok = _parse_cookie_header(headers, TRUSTED_DEVICE_COOKIE)
    cur_hash = hashlib.sha256(raw_tok.encode("utf-8")).hexdigest() if raw_tok else ""
    now_ts = time.time()
    devices = []
    cur_dev_id = ""
    with _db_conn(NODES_DB) as conn:
        rows = conn.execute(
            """
            SELECT device_id, token_hash, label, user_agent, ip_addr, created_at, last_used_at, expires_at
            FROM trusted_admin_devices
            WHERE user_uuid = ?
            ORDER BY last_used_at DESC, id DESC
            """,
            (user_uuid,),
        ).fetchall()
        expired_ids = []
        for dev_id, thash, label, ua, ip_addr, c_at, l_at, exp_at in rows:
            if parse_iso_or_ts(exp_at) <= now_ts:
                expired_ids.append(dev_id)
                continue
            is_cur = bool(cur_hash and secrets.compare_digest(cur_hash, thash))
            if is_cur:
                cur_dev_id = dev_id
            devices.append({
                "device_id": dev_id,
                "label": label,
                "user_agent": ua,
                "ip_addr": ip_addr,
                "created_at": c_at,
                "last_used_at": l_at,
                "expires_at": exp_at,
                "is_current": is_cur,
            })
        if expired_ids:
            conn.execute(
                f"DELETE FROM trusted_admin_devices WHERE device_id IN ({','.join('?' * len(expired_ids))})",
                expired_ids,
            )
            conn.commit()
    return devices, cur_dev_id


def revoke_trusted_device(user_uuid, device_id=None, revoke_all=False, headers=None):
    """Revoke one or all trusted devices for user_uuid; returns (deleted_count, current_revoked)."""
    _ensure_trusted_devices_table()
    raw_tok = _parse_cookie_header(headers, TRUSTED_DEVICE_COOKIE)
    cur_hash = hashlib.sha256(raw_tok.encode("utf-8")).hexdigest() if raw_tok else ""
    cur_revoked = False
    with _db_conn(NODES_DB) as conn:
        if revoke_all:
            c = conn.execute("DELETE FROM trusted_admin_devices WHERE user_uuid = ?", (user_uuid,))
            cur_revoked = bool(cur_hash)
            deleted = c.rowcount
        elif device_id:
            if cur_hash:
                hit = conn.execute(
                    "SELECT 1 FROM trusted_admin_devices WHERE user_uuid = ? AND device_id = ? AND token_hash = ?",
                    (user_uuid, device_id, cur_hash),
                ).fetchone()
                cur_revoked = bool(hit)
            c = conn.execute(
                "DELETE FROM trusted_admin_devices WHERE user_uuid = ? AND device_id = ?",
                (user_uuid, device_id),
            )
            deleted = c.rowcount
        else:
            deleted = 0
        conn.commit()
    return deleted, cur_revoked


