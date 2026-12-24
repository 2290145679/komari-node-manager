#!/usr/bin/env python3
"""Komari Node Manager HTTP API server and CLI entrypoint."""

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
import urllib.error
import concurrent.futures
import threading
import socket
import shutil
import html
import hashlib
import re
from datetime import datetime, timedelta, timezone

_HERE = os.path.dirname(os.path.abspath(__file__))
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

from http.server import HTTPServer, ThreadingHTTPServer, BaseHTTPRequestHandler
from urllib.parse import urlparse, parse_qs

import config
from config import *  # noqa: F401,F403
from config import (  # noqa: F401
    _db_conn, _node_latency_cache, _safe_join_under, _stats_cache,
    _user_login_fails, _user_login_lock, _validate_req_host,
    hash_user_password, verify_user_password,
)

# Keep explicit top-level DOMAIN assignment for hhub sed compatibility and sync into config
DOMAIN = config.get_system_domain()
config.DOMAIN = DOMAIN

import themes
from themes import *  # noqa: F401,F403
from themes import safe_urlopen_public  # noqa: F401
import sub_builder
from sub_builder import *  # noqa: F401,F403
import db_ops
from db_ops import *  # noqa: F401,F403
import agent_script
from agent_script import *  # noqa: F401,F403
import traffic
from traffic import *  # noqa: F401,F403
import server_ops
from server_ops import *  # noqa: F401,F403
from server_ops import _schedule_async_probe  # noqa: F401
import notifications
from notifications import *  # noqa: F401,F403
import email_ops
from email_ops import *  # noqa: F401,F403
import security_ops
from security_ops import *  # noqa: F401,F403
import backup_ops
import maintenance_ops
import tsubasa_ops

_DL_CACHE_LOCK = threading.Lock()
_ADMIN_AUTH_LOCK = threading.Lock()
_ADMIN_AUTH_FAILS = {}
_ADMIN_LOGIN_LOCK = threading.Lock()
_ADMIN_LOGIN_FAILS = {}
_USER_REG_LOCK = threading.Lock()
_USER_REG_FAILS = {}
_RELEASE_ARTIFACT_URLS = {
    "komari-agent-linux-amd64": "https://github.com/komari-monitor/komari-agent/releases/latest/download/komari-agent-linux-amd64",
    "komari-agent-linux-arm64": "https://github.com/komari-monitor/komari-agent/releases/latest/download/komari-agent-linux-arm64",
    "sing-box-1.14.4-linux-amd64.tar.gz": "https://github.com/SagerNet/sing-box/releases/download/v1.14.4/sing-box-1.14.4-linux-amd64.tar.gz",
    "sing-box-1.14.4-linux-arm64.tar.gz": "https://github.com/SagerNet/sing-box/releases/download/v1.14.4/sing-box-1.14.4-linux-arm64.tar.gz",
    "sing-box-1.14.4-linux-amd64-musl.tar.gz": "https://github.com/SagerNet/sing-box/releases/download/v1.14.4/sing-box-1.14.4-linux-amd64-musl.tar.gz",
    "sing-box-1.14.4-linux-arm64-musl.tar.gz": "https://github.com/SagerNet/sing-box/releases/download/v1.14.4/sing-box-1.14.4-linux-arm64-musl.tar.gz",
    "tsubasa-310.34-linux-amd64.tar.gz": "https://github.com/AFK-in-RL/tsubasa/releases/download/v310.34/tsubasa-310.34-linux-amd64.tar.gz",
    "tsubasa-310.34-linux-arm64.tar.gz": "https://github.com/AFK-in-RL/tsubasa/releases/download/v310.34/tsubasa-310.34-linux-arm64.tar.gz",
}


def get_or_cache_release_artifact(fname):
    """Serve cached release binary from disk or fetch whitelisted upstream artifact on demand."""
    for dl_root in [os.path.join(DATA_DIR, "dl"), "/opt/komari/data/dl", "/opt/komari-pro/data/dl"]:
        cand = _safe_join_under(dl_root, fname)
        if cand and os.path.exists(cand) and os.path.isfile(cand):
            return cand

    upstream_url = _RELEASE_ARTIFACT_URLS.get(fname)
    if not upstream_url:
        return None

    dl_dir = os.path.join(DATA_DIR, "dl")
    dest = _safe_join_under(dl_dir, fname)
    if not dest:
        return None

    with _DL_CACHE_LOCK:
        if os.path.exists(dest) and os.path.isfile(dest):
            return dest
        os.makedirs(dl_dir, exist_ok=True)
        tmp_dest = dest + f".tmp.{secrets.token_hex(4)}"
        try:
            for url in (upstream_url, f"https://ghfast.top/{upstream_url}"):
                try:
                    req = urllib.request.Request(url, headers={"User-Agent": "Komari-Node-Manager"})
                    with urllib.request.urlopen(req, timeout=45) as resp:
                        if resp.status == 200:
                            data = resp.read()
                            if len(data) < 65536:
                                continue
                            if fname.endswith(".tar.gz") and not data.startswith(b"\x1f\x8b"):
                                continue
                            if fname.startswith("komari-agent-") and not data.startswith(b"\x7fELF"):
                                continue
                            with open(tmp_dest, "wb") as f:
                                f.write(data)
                            os.chmod(tmp_dest, 0o755 if not fname.endswith(".tar.gz") else 0o644)
                            os.replace(tmp_dest, dest)
                            return dest
                except Exception:
                    continue
            # Local master binary fallback for amd64 agent
            if fname == "komari-agent-linux-amd64" and os.uname().machine == "x86_64" and os.path.isfile("/opt/komari/agent"):
                shutil.copy2("/opt/komari/agent", tmp_dest)
                os.chmod(tmp_dest, 0o755)
                os.replace(tmp_dest, dest)
                return dest
        finally:
            if os.path.exists(tmp_dest):
                try:
                    os.unlink(tmp_dest)
                except OSError:
                    pass
    return None
try:
    import ssh_ops
except ImportError:
    _ssh_ops_dst = os.path.join(_HERE, "ssh_ops.py")
    if not os.path.exists(_ssh_ops_dst):
        try:
            urllib.request.urlretrieve(
                f"https://raw.githubusercontent.com/{GITHUB_REPO}/main/node-mgr/ssh_ops.py",
                _ssh_ops_dst,
            )
        except Exception:
            pass
    import ssh_ops

db_ops.init_db()

class NodeMgrHandler(BaseHTTPRequestHandler):
    def get_req_domain(self):
        raw = self.headers.get("X-Forwarded-Host") or self.headers.get("Host") or ""
        safe_dom = _validate_req_host(raw, fallback="")
        if safe_dom and safe_dom not in ["127.0.0.1", "localhost", "0.0.0.0"]:
            return safe_dom
        if config.DOMAIN and config.DOMAIN not in ["127.0.0.1", "localhost", "0.0.0.0"]:
            return _validate_req_host(config.DOMAIN, fallback="127.0.0.1")
        return "127.0.0.1"

    def get_req_proto(self):
        proto = (self.headers.get("X-Forwarded-Proto") or "").strip().lower()
        if proto in ("http", "https"):
            return proto
        return "https"

    def get_client_ip(self):
        # Prefer X-Real-IP overwritten by Nginx ($remote_addr after trusted realip resolution);
        # never trust client-controllable leftmost X-Forwarded-For entries.
        xri = (self.headers.get("X-Real-IP") or "").strip()
        if xri:
            return xri
        xff = (self.headers.get("X-Forwarded-For") or "").strip()
        if xff:
            return xff.split(",")[-1].strip()
        if self.client_address and len(self.client_address) > 0:
            return str(self.client_address[0])
        return ""

    def _handle_admin_unauthorized(self, query=None):
        """Rate-limit and escalate repeated invalid admin credentials or 401 floods."""
        client_ip = self.get_client_ip()
        has_explicit_cred = bool(
            (self.headers.get("Authorization") or "").strip()
            or (self.headers.get("X-Admin-Token") or "").strip()
            or (query and ((query.get("admin_token", [""])[0] or "").strip() or (query.get("token", [""])[0] or "").strip()))
        )
        is_throttled = False
        if client_ip and client_ip not in ("127.0.0.1", "::1"):
            now_ts = time.time()
            key = ("tok" if has_explicit_cred else "anon", client_ip)
            limit = 8 if has_explicit_cred else 30
            with _ADMIN_AUTH_LOCK:
                fails = [t for t in _ADMIN_AUTH_FAILS.get(key, []) if now_ts - t < 60]
                fails.append(now_ts)
                _ADMIN_AUTH_FAILS[key] = fails
                if len(fails) >= limit:
                    is_throttled = True
            if has_explicit_cred:
                record_token_failure(client_ip)
            elif is_throttled:
                record_token_failure(client_ip)
        if is_throttled:
            self._send_json({"ok": False, "error": "鉴权失败次数过多，请求已被限制，请稍后再试"}, 429)
        else:
            self._send_json({"ok": False, "error": "未授权访问：请先登录管理员账号或携带有效 Admin Token"}, 401)

    def _extract_agent_token(self, query, body=None):
        """Extract agent token from X-Agent-Token header first, falling back to query/body."""
        hdr_tok = (self.headers.get("X-Agent-Token") or "").strip()
        if hdr_tok:
            return hdr_tok
        q_tok = (query.get("token", [""])[0] or "").strip()
        if q_tok:
            return q_tok
        if isinstance(body, dict):
            return str(body.get("token") or "").strip()
        return ""

    def _verify_agent_token(self, query, body=None):
        """Verify agent credential strictly against authoritative clients.token."""
        token = self._extract_agent_token(query, body)
        if not token:
            return None, None, "missing"
        servers = get_servers()
        matched = next((s for s in servers if s.get("token") and secrets.compare_digest(str(s["token"]), token)), None)
        if not matched:
            record_token_failure(self.get_client_ip(), token=token)
            return token, None, "unauthorized"
        return token, matched, "ok"

    def _read_json_body(self, max_bytes=2 * 1024 * 1024):
        """Safely read and parse JSON request body within max_bytes ceiling."""
        raw_len = (self.headers.get("Content-Length") or "0").strip()
        try:
            length = int(raw_len)
        except ValueError:
            return None, 400
        if length < 0:
            return None, 400
        if length > max_bytes:
            return None, 413
        if length == 0:
            return {}, 200
        raw = self.rfile.read(length)
        try:
            parsed = json.loads(raw.decode("utf-8"))
        except Exception:
            return None, 400
        if not isinstance(parsed, dict):
            return None, 400
        return parsed, 200

    def _send_cors_headers(self):
        """Allow CORS only for matching origin or safe public subscription paths."""
        req_path = urlparse(self.path).path if hasattr(self, "path") else ""
        if req_path.startswith("/sub/") or req_path.startswith("/dl/") or req_path.startswith("/api/node-mgr/dl/") or req_path.startswith("/api/dl/"):
            self.send_header("Access-Control-Allow-Origin", "*")
            return
        origin = (self.headers.get("Origin") or "").strip()
        if origin:
            o_parsed = urlparse(origin)
            allowed_hosts = {"127.0.0.1", "localhost", _validate_req_host(config.DOMAIN, "")}
            if o_parsed.scheme in ("http", "https") and (o_parsed.hostname or "") in allowed_hosts:
                self.send_header("Access-Control-Allow-Origin", origin)
                self.send_header("Vary", "Origin")

    def _is_same_origin_ws(self):
        """Enforce Same-Origin policy on WebSocket upgrades to prevent Cross-Site WebSocket Hijacking."""
        origin = (self.headers.get("Origin") or "").strip()
        if not origin:
            return True
        o_parsed = urlparse(origin)
        if o_parsed.scheme not in ("http", "https") or not o_parsed.hostname:
            return False
        req_host = (self.headers.get("X-Forwarded-Host") or self.headers.get("Host") or "").strip()
        req_hostname = req_host.split(",")[0].strip().split(":")[0].strip("[]").lower()
        dom_hostname = (_validate_req_host(config.DOMAIN, "") or "").strip("[]").lower()
        src_hostname = (o_parsed.hostname or "").strip("[]").lower()
        allowed_hosts = {h for h in (req_hostname, dom_hostname, "127.0.0.1", "localhost") if h}
        return src_hostname in allowed_hosts

    def _send_with_etag(self, payload, content_type="application/json; charset=utf-8", is_json=True):
        """Send JSON or text response with ETag header, replying 304 Not Modified on If-None-Match hit."""
        raw_bytes = json.dumps(payload, ensure_ascii=False).encode("utf-8") if is_json else str(payload).encode("utf-8")
        etag = f'"{hashlib.md5(raw_bytes).hexdigest()}"'
        headers = {"ETag": etag, "Cache-Control": "no-cache"}
        inm = (self.headers.get("If-None-Match") or "").strip()
        if inm:
            candidates = []
            for part in inm.split(","):
                tag = part.strip()
                if tag.startswith("W/"):
                    tag = tag[2:].strip()
                candidates.append(tag)
            plain_etag = etag.strip('"')
            if "*" in candidates or etag in candidates or plain_etag in [c.strip('"') for c in candidates]:
                try:
                    self.send_response(304)
                    for k, v in headers.items():
                        self.send_header(k, v)
                    self.send_header("Content-Length", "0")
                    self._send_cors_headers()
                    self.end_headers()
                except (BrokenPipeError, ConnectionResetError):
                    pass
                return
        if is_json:
            self._send_json(payload, 200, extra_headers=headers)
        else:
            self._send_text(payload, 200, content_type=content_type, extra_headers=headers)

    def _send_json(self, data, status=200, extra_headers=None):
        try:
            body = json.dumps(data, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self._send_cors_headers()
            self.send_header("Access-Control-Allow-Methods", "GET, POST, DELETE, OPTIONS")
            self.send_header("Access-Control-Allow-Headers", "Content-Type, Authorization, X-Agent-Token, If-None-Match")
            if extra_headers:
                for k, v in extra_headers.items():
                    if isinstance(v, (list, tuple)):
                        for item in v:
                            self.send_header(k, str(item))
                    else:
                        self.send_header(k, str(v))
            self.end_headers()
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def _send_text(self, text, status=200, content_type="text/plain; charset=utf-8", extra_headers=None):
        try:
            body = text.encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self._send_cors_headers()
            if extra_headers:
                for k, v in extra_headers.items():
                    if isinstance(v, (list, tuple)):
                        for item in v:
                            self.send_header(k, str(item))
                    else:
                        self.send_header(k, str(v))
            self.end_headers()
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def do_OPTIONS(self):
        self.send_response(204)
        self._send_cors_headers()
        self.send_header("Access-Control-Allow-Methods", "GET, POST, DELETE, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type, Authorization, X-Agent-Token, If-None-Match")
        self.end_headers()

    def do_HEAD(self):
        self.do_GET()

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path
        query = parse_qs(parsed.query)

        # Public endpoints that bypass admin authentication (only subscription, portal, and token-verified agent APIs)
        is_public = (
            path.startswith("/sub/") or
            path in ["/install-node.sh", "/install-node-pro.sh", "/user", "/user/", "/portal", "/portal/", "/pro/user", "/pro/user/"] or
            path.startswith("/user/assets/") or
            path.startswith("/dl/") or
            path.startswith("/api/dl/") or
            path.startswith("/api/node-mgr/dl/") or
            path.startswith("/api/node-mgr/agent/") or
            path.startswith("/api/agent/") or
            path.startswith("/api/user/") or
            path.startswith("/api/node-mgr/user/") or
            path in ["/api/system/branding", "/api/node-mgr/system/branding"] or
            path == "/api/node-mgr/theme/preview"
        )

        if not is_public and (path.startswith("/api/") or path.startswith("/api/node-mgr/")):
            if not check_admin_auth(self):
                self._handle_admin_unauthorized(query)
                return

        if path in ["/api/ssh/ws", "/api/node-mgr/ssh/ws"]:
            if not self._is_same_origin_ws():
                self._send_json({"ok": False, "error": "跨站 WebSocket 请求被拒绝"}, 403)
                return
            ticket = (query.get("ticket", [""])[0] or "").strip()
            ticket_info = ssh_ops.consume_ws_ssh_ticket(ticket)
            if not ticket_info:
                self._send_json({"ok": False, "error": "SSH 控制台会话票据无效或已过期，请重新打开控制台"}, 403)
                return
            try:
                cols = int(query.get("cols", [ticket_info.get("cols", 80)])[0])
            except Exception:
                cols = ticket_info.get("cols", 80)
            try:
                rows = int(query.get("rows", [ticket_info.get("rows", 24)])[0])
            except Exception:
                rows = ticket_info.get("rows", 24)
            ssh_ops.handle_ssh_websocket(self, ticket_info["server_uuid"], cols=cols, rows=rows)
            return

        if path in ["/api/servers/ssh/deploy-status", "/api/node-mgr/servers/ssh/deploy-status"]:
            deploy_id = (query.get("id", [""])[0] or "").strip()
            status_res = ssh_ops.get_deploy_status(deploy_id)
            if not status_res:
                self._send_json({"ok": False, "error": "部署任务不存在或已过期"}, 404)
                return
            self._send_json(status_res)
            return

        # Subscription access logs endpoint (Admin only)
        if path in ["/api/subscriptions/access-logs", "/api/node-mgr/subscriptions/access-logs"]:
            conn = sqlite3.connect(NODES_DB)
            c = conn.cursor()
            c.execute("SELECT id, token, sub_name, client_ip, user_agent, format, created_at FROM subscription_access_logs ORDER BY id DESC LIMIT 100")
            logs = []
            for r in c.fetchall():
                logs.append({
                    "id": r[0],
                    "token": r[1][:6] + "***" if len(r[1]) > 6 else r[1],
                    "sub_name": r[2],
                    "client_ip": r[3],
                    "user_agent": r[4],
                    "format": r[5],
                    "created_at": str(r[6])
                })
            conn.close()
            self._send_json({"ok": True, "logs": logs})
            return

        # Notifications API endpoints
        if path in ["/api/notifications/config", "/api/node-mgr/notifications/config"]:
            conn = sqlite3.connect(NODES_DB)
            c = conn.cursor()
            c.execute("SELECT id, type, name, enabled, config, updated_at FROM notification_channels ORDER BY id ASC")
            channels = []
            for r in c.fetchall():
                try:
                    cfg = json.loads(r[4])
                except Exception:
                    cfg = {}
                channels.append({
                    "id": r[0],
                    "type": r[1],
                    "name": r[2],
                    "enabled": bool(r[3]),
                    "config": cfg,
                    "updated_at": str(r[5])
                })

            c.execute("SELECT rule_key, name, category, description, enabled, config, updated_at FROM notification_rules ORDER BY category ASC, rule_key ASC")
            rules = []
            for r in c.fetchall():
                try:
                    cfg = json.loads(r[5])
                except Exception:
                    cfg = {}
                rules.append({
                    "rule_key": r[0],
                    "name": r[1],
                    "category": r[2],
                    "description": r[3],
                    "enabled": bool(r[4]),
                    "config": cfg,
                    "updated_at": str(r[6])
                })
            conn.close()
            self._send_json({"ok": True, "channels": channels, "rules": rules})
            return

        if path in ["/api/notifications/logs", "/api/node-mgr/notifications/logs"]:
            conn = sqlite3.connect(NODES_DB)
            c = conn.cursor()
            c.execute("SELECT id, rule_key, title, message, channel, status, error, created_at FROM notification_logs ORDER BY id DESC LIMIT 50")
            logs = []
            for r in c.fetchall():
                logs.append({
                    "id": r[0],
                    "rule_key": r[1],
                    "title": r[2],
                    "message": r[3],
                    "channel": r[4],
                    "status": r[5],
                    "error": r[6],
                    "created_at": str(r[7])
                })
            conn.close()
            self._send_json({"ok": True, "logs": logs})
            return

        # System Version & Check Update Endpoints
        if path in ["/api/system/version", "/api/node-mgr/system/version"]:
            self._send_json({"ok": True, "version": APP_VERSION, "name": APP_NAME})
            return

        if path in ["/api/system/check-update", "/api/node-mgr/system/check-update"]:
            force = (query.get("force", ["0"])[0] in ["1", "true"])
            res = check_remote_version(force=force)
            self._send_json(res)
            return

        # User Portal SPA and Assets Route
        if path in ["/user", "/user/", "/portal", "/portal/", "/pro/user", "/pro/user/"]:
            portal_path = os.path.join(BASE_DIR, "user-portal", "index.html")
            if not os.path.exists(portal_path):
                portal_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "user-portal", "index.html")
            if os.path.exists(portal_path):
                with open(portal_path, "r", encoding="utf-8") as f:
                    self._send_text(f.read(), 200, "text/html; charset=utf-8")
                return

        if path.startswith("/user/assets/"):
            fname = os.path.basename(path)
            fpath = os.path.join(BASE_DIR, "user-portal", "assets", fname)
            if not os.path.exists(fpath):
                fpath = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "user-portal", "assets", fname)
            if not os.path.exists(fpath):
                fpath = os.path.join(BASE_DIR, "data", "plugin", "node-manager", "panel", "assets", fname)
            if os.path.exists(fpath):
                ctype = "application/javascript" if fname.endswith(".js") else "text/css"
                with open(fpath, "rb") as f:
                    content_bytes = f.read()
                self.send_response(200)
                self.send_header("Content-Type", ctype)
                self.send_header("Cache-Control", "public, max-age=2592000, immutable")
                self.end_headers()
                self.wfile.write(content_bytes)
                return

        if path.startswith("/dl/") or path.startswith("/api/node-mgr/dl/") or path.startswith("/api/dl/"):
            raw_fname = urllib.parse.unquote(path.split("/dl/")[-1]).strip("/")
            fpath = get_or_cache_release_artifact(raw_fname)
            if fpath:
                self.send_response(200)
                self.send_header("Content-Type", "application/octet-stream")
                self.send_header("Access-Control-Allow-Origin", "*")
                self.send_header("Content-Length", str(os.path.getsize(fpath)))
                self.end_headers()
                with open(fpath, "rb") as f:
                    while chunk := f.read(65536):
                        self.wfile.write(chunk)
                return
            self._send_text("Not Found", 404)
            return

        if path in ["/install-node.sh", "/install-node-pro.sh"]:
            req_host = _validate_req_host(self.headers.get("Host", ""), fallback=self.get_req_domain())
            script = INSTALL_SCRIPT_TEMPLATE.replace("{DOMAIN}", req_host)
            self._send_text(script, 200, "text/x-shellscript")
            return

        if path.startswith("/sub/"):
            sub_raw = path.split("/sub/")[1].strip("/")
            parts = sub_raw.split("/")
            token = parts[0]
            sub_format = parts[1].lower() if len(parts) > 1 else ""

            conn = sqlite3.connect(NODES_DB)
            c = conn.cursor()
            c.execute("SELECT id, enabled, name, user_uuid, traffic_limit_bytes, traffic_used_bytes, expire_time FROM subscriptions WHERE token = ?", (token,))
            sub = c.fetchone()
            if not sub:
                conn.close()
                self._send_text("Invalid Subscription Token", 404)
                return

            uid = sub[0]
            enabled = bool(sub[1])
            sub_name = sub[2] or "用户"
            sub_uuid = sub[3] if len(sub) > 3 and sub[3] else None
            traffic_limit = int(sub[4] or 0) if len(sub) > 4 and sub[4] is not None else 0
            traffic_used = int(sub[5] or 0) if len(sub) > 5 and sub[5] is not None else 0
            expire_time = str(sub[6] or "").strip() if len(sub) > 6 and sub[6] is not None else ""

            # Quota and Expiration Hard Enforcement
            today_str = datetime.now().strftime("%Y-%m-%d")
            is_exhausted = (traffic_limit > 0 and traffic_used >= traffic_limit)
            is_expired = bool(expire_time and today_str > expire_time.split("T")[0])
            is_disabled = (not enabled)

            # Expiration timestamp for client apps (Clash, Shadowrocket)
            exp_ts = 0
            if expire_time:
                try:
                    exp_ts = int(datetime.strptime(expire_time.split("T")[0], "%Y-%m-%d").timestamp())
                except Exception:
                    exp_ts = 0

            rules_cfg = get_subscription_rules()
            base_title = rules_cfg.get("sub_title") or "Komari Pro 优质节点"
            profile_title = f"{base_title} - {sub_name}" if (sub_name and sub_name != "default") else base_title
            quoted_title = urllib.parse.quote(profile_title)
            safe_ascii = re.sub(r'[^a-zA-Z0-9_\-]', '', profile_title) or "komari-sub"

            ua = self.headers.get("User-Agent", "").lower()
            fmt = query.get("format", [""])[0].lower() or sub_format
            clash_flag = query.get("clash", [""])[0]
            singbox_flag = query.get("singbox", [""])[0]
            sb_flag = query.get("sb", [""])[0]

            is_tsubasa_req = (fmt in ["tsubasa", "yamabiko"] or "yamabiko" in ua)
            is_singbox_req = (fmt in ["singbox", "sing-box", "json", "sb"] or singbox_flag == "1" or sb_flag == "1" or any(k in ua for k in ["sing-box", "singbox", "sfa", "sfi"]))
            is_clash_req = (fmt in ["clash", "meta"] or clash_flag == "1" or any(k in ua for k in ["clash", "mihomo", "meta", "stash", "verge"]))

            detected_format = "tsubasa" if is_tsubasa_req else ("singbox" if is_singbox_req else ("clash" if is_clash_req else (fmt or "raw")))
            record_subscription_access(token, self.get_client_ip(), ua, detected_format, sub_name)

            ext = "json" if is_singbox_req else ("txt" if (fmt == "raw" or is_tsubasa_req) else "yaml")
            extra_hdrs = {
                "Subscription-Userinfo": f"upload=0; download={traffic_used}; total={traffic_limit}; expire={exp_ts}",
                "Profile-Update-Interval": "60" if (is_exhausted or is_expired or is_disabled) else "7200",
                "Profile-Title": quoted_title,
                "Content-Disposition": f"attachment; filename=\"{safe_ascii}.{ext}\"; filename*=UTF-8''{quoted_title}.{ext}"
            }

            # Block if exhausted, expired, or disabled
            if is_exhausted or is_expired or is_disabled:
                conn.close()
                if is_disabled:
                    alert_tag = "🚫 订阅已暂停 - 请联系管理员启用"
                elif is_exhausted:
                    alert_tag = f"⛔ 流量已用尽 ({format_bytes(traffic_used)} / {format_bytes(traffic_limit)}) - 请联系管理员续费"
                else:
                    alert_tag = f"⏰ 订阅已到期 ({expire_time}) - 请联系管理员续期"

                if is_singbox_req:
                    blocked_profile = {
                        "outbounds": [
                            {"type": "block", "tag": alert_tag}
                        ]
                    }
                    self._send_text(json.dumps(blocked_profile, indent=2, ensure_ascii=False), 200, "application/json; charset=utf-8", extra_headers=extra_hdrs)
                elif is_clash_req:
                    yaml_mock = f"""port: 7890
socks-port: 7891
allow-lan: false
mode: rule
log-level: info
proxies:
  - name: "{alert_tag}"
    type: socks5
    server: 127.0.0.1
    port: 0
proxy-groups:
  - name: "PROXIES"
    type: select
    proxies:
      - "{alert_tag}"
rules:
  - MATCH,PROXIES
"""
                    self._send_text(yaml_mock, 200, "text/yaml; charset=utf-8", extra_headers=extra_hdrs)
                elif fmt == "raw":
                    dummy_link = f"vless://00000000-0000-0000-0000-000000000000@127.0.0.1:0?security=none#{urllib.parse.quote(alert_tag)}"
                    self._send_text(dummy_link, 200, "text/plain; charset=utf-8", extra_headers=extra_hdrs)
                else:
                    dummy_link = f"vless://00000000-0000-0000-0000-000000000000@127.0.0.1:0?security=none#{urllib.parse.quote(alert_tag)}"
                    b64 = base64.b64encode(dummy_link.encode()).decode()
                    self._send_text(b64, 200, "text/plain; charset=utf-8", extra_headers=extra_hdrs)
                return

            c.execute("SELECT * FROM nodes WHERE enabled = 1 AND is_landing = 0 ORDER BY is_external ASC, id DESC")
            cols = [d[0] for d in c.description]
            all_nodes = [dict(zip(cols, row)) for row in c.fetchall()]
            conn.close()

            # Strictly exclude pure landing base nodes from subscriber export
            all_nodes = [
                n for n in all_nodes
                if not n.get("is_landing") and not (n.get("name") and "[落地]" in n.get("name"))
            ]

            # Personalize nodes with this user's dedicated UUID
            if sub_uuid:
                personalized_all_nodes = []
                for n in all_nodes:
                    if n.get("is_external") or n.get("server_uuid") == "external":
                        personalized_all_nodes.append(n)
                    else:
                        n_copy = dict(n)
                        n_copy["uuid_or_passwd"] = sub_uuid
                        personalized_all_nodes.append(n_copy)
                all_nodes = personalized_all_nodes

            # Dynamic health filter: strictly omit self-hosted nodes whose server or Sing-box core is offline
            servers_data = get_cached_servers_with_stats()
            online_server_uuids = set(
                s["uuid"] for s in servers_data.get("servers", [])
                if s.get("server_online") and s.get("singbox_online")
            )
            online_host_uuids = set(
                s["uuid"] for s in servers_data.get("servers", [])
                if s.get("server_online")
            )
            nodes = [
                n for n in all_nodes
                if n.get("is_external") or n.get("server_uuid") == "external" or (
                    n.get("server_uuid") in online_server_uuids and (
                        not n.get("is_relay") or not n.get("relay_server_uuid") or n.get("relay_server_uuid") in online_host_uuids
                    )
                )
            ]

            rules_cfg = get_subscription_rules()

            if is_tsubasa_req:
                ts_body = build_tsubasa_subscription(nodes, sub_id=uid)
                self._send_text(ts_body or "# No active tsubasa nodes", 200, "text/plain; charset=utf-8", extra_headers=extra_hdrs)
            elif is_singbox_req:
                sb_profile = build_sing_box_client_profile(nodes, rules_cfg, sub_title=profile_title)
                self._send_text(json.dumps(sb_profile, indent=2, ensure_ascii=False), 200, "application/json; charset=utf-8", extra_headers=extra_hdrs)
            elif is_clash_req:
                yaml_data = build_clash_meta_yaml(nodes, rules_cfg, sub_title=profile_title)
                self._send_text(yaml_data, 200, "text/yaml; charset=utf-8", extra_headers=extra_hdrs)
            elif fmt == "raw":
                links = [build_node_share_link(n, sub_id=uid) for n in nodes if build_node_share_link(n, sub_id=uid)]
                self._send_text("\n".join(links), 200, "text/plain; charset=utf-8", extra_headers=extra_hdrs)
            else:
                links = [build_node_share_link(n, sub_id=uid) for n in nodes if build_node_share_link(n, sub_id=uid)]
                b64 = base64.b64encode("\n".join(links).encode()).decode()
                self._send_text(b64, 200, "text/plain; charset=utf-8", extra_headers=extra_hdrs)
            return

        # API routes:
        if path in ["/api/sub/rules", "/api/node-mgr/sub/rules"]:
            rules = get_subscription_rules()
            self._send_json({"ok": True, "rules": rules})
            return

        if path in ["/api/sub/rules/presets", "/api/node-mgr/sub/rules/presets"]:
            conn = sqlite3.connect(NODES_DB)
            c = conn.cursor()
            c.execute("SELECT id, name, protocol FROM nodes WHERE enabled = 1 AND is_landing = 0 ORDER BY is_external ASC, id DESC")
            nodes = [{"id": r[0], "name": r[1], "protocol": r[2]} for r in c.fetchall() if "[落地]" not in (r[1] or "")]
            conn.close()
            self._send_json({"ok": True, "nodes": nodes})
            return

        if path in ["/api/sub/rules/preview", "/api/node-mgr/sub/rules/preview"]:
            conn = sqlite3.connect(NODES_DB)
            c = conn.cursor()
            c.execute("SELECT * FROM nodes WHERE enabled = 1 AND is_landing = 0 ORDER BY is_external ASC, id DESC")
            cols = [d[0] for d in c.description]
            all_nodes = [dict(zip(cols, row)) for row in c.fetchall() if not (dict(zip(cols, row)).get("name") and "[落地]" in dict(zip(cols, row))["name"])]
            conn.close()

            servers_data = get_cached_servers_with_stats()
            online_server_uuids = set(
                s["uuid"] for s in servers_data.get("servers", [])
                if s.get("server_online") and s.get("singbox_online")
            )
            online_host_uuids = set(
                s["uuid"] for s in servers_data.get("servers", [])
                if s.get("server_online")
            )
            nodes = [
                n for n in all_nodes
                if n.get("is_external") or n.get("server_uuid") == "external" or (
                    n.get("server_uuid") in online_server_uuids and (
                        not n.get("is_relay") or not n.get("relay_server_uuid") or n.get("relay_server_uuid") in online_host_uuids
                    )
                )
            ]

            rules_cfg = get_subscription_rules()
            req_profile = query.get("profile", [""])[0]
            if req_profile in ("classic", "myclash_full", "myclash_lite"):
                rules_cfg["rule_profile"] = req_profile
            yaml_data = build_clash_meta_yaml(nodes, rules_cfg)
            self._send_json({
                "ok": True,
                "yaml": yaml_data,
                "rule_profile": rules_cfg.get("rule_profile", "classic"),
                "total_nodes": len(all_nodes),
                "active_nodes": len(nodes),
                "offline_nodes": len(all_nodes) - len(nodes)
            })
            return

        if path in ["/api/security/blocked-ips", "/api/node-mgr/security/blocked-ips"]:
            self._send_json({"ok": True, "blocked_ips": get_blocked_ips_list()})
            return

        if path in ["/api/admin/trusted-devices", "/api/node-mgr/admin/trusted-devices"]:
            user_uuid = get_komari_session_user_uuid(self)
            devices, cur_id = list_trusted_devices(user_uuid, self.headers) if user_uuid else ([], "")
            self._send_json({
                "ok": True,
                "current_trusted": bool(cur_id),
                "current_device_id": cur_id,
                "devices": devices,
            })
            return

        if path == "/api/servers" or path == "/api/node-mgr/servers":
            servers_data = get_cached_servers_with_stats()
            self._send_json(servers_data)
            return

        if path in ["/api/traffic/rankings", "/api/node-mgr/traffic/rankings"]:
            period = (query.get("period", ["day"])[0] or "day").strip().lower()
            date_key = (query.get("date", [""])[0] or "").strip()
            servers_data = get_cached_servers_with_stats()
            rankings = get_traffic_rankings(
                period_type=period,
                period_key=date_key,
                live_servers=servers_data.get("servers", []),
                users_list=servers_data.get("users_traffic", []),
            )
            self._send_json(rankings)
            return

        if path in ["/api/system/status", "/api/node-mgr/system/status"]:
            has_ssl = os.path.exists(f"/etc/letsencrypt/live/{DOMAIN}/fullchain.pem") or os.path.exists(f"{CERT_DIR}/cert.pem")
            self._send_json({
                "ok": True,
                "domain": DOMAIN,
                "port": PORT,
                "ssl": has_ssl,
                "master_url": f"https://{DOMAIN}" if has_ssl else f"http://{DOMAIN}"
            })
            return

        if path in ["/api/system/backup-now", "/api/node-mgr/system/backup-now"]:
            res = run_auto_backup_job(force=True)
            self._send_json(res)
            return

        if path in ["/api/system/backups", "/api/node-mgr/system/backups"]:
            self._send_json({
                "ok": True,
                "backups": backup_ops.list_backups(),
                "configs": backup_ops.get_public_backup_configs(),
                "backup_dir": backup_ops.get_backup_dir(),
            })
            return

        if path in ["/api/system/backups/download", "/api/node-mgr/system/backups/download"]:
            fname = (query.get("file", [""])[0] or "").strip()
            fp = backup_ops.resolve_backup_file(fname)
            if not fp or not os.path.isfile(fp):
                self._send_json({"ok": False, "error": "备份文件不存在"}, 404)
                return
            bname = os.path.basename(fp)
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Disposition", f'attachment; filename="{bname}"')
            self.send_header("Content-Length", str(os.path.getsize(fp)))
            self.end_headers()
            with open(fp, "rb") as f:
                while chunk := f.read(65536):
                    self.wfile.write(chunk)
            return

        if path in ["/api/system/maintenance", "/api/node-mgr/system/maintenance"]:
            run_chk = (query.get("check", ["0"])[0] == "1")
            self._send_json(maintenance_ops.get_maintenance_status(run_check=run_chk))
            return

        if path in ["/api/ping-tasks", "/api/node-mgr/ping-tasks"]:
            try:
                sync_ping_tasks_all_clients()
            except Exception as e:
                print(f"Error in sync_ping_tasks_all_clients: {e}")

            tasks = []
            valid_uuids = set()
            if os.path.exists(KOMARI_DB):
                conn_k = sqlite3.connect(KOMARI_DB)
                c_k = conn_k.cursor()
                c_k.execute("SELECT uuid, name, ipv4, ipv6 FROM clients")
                clients_dict = {r[0]: {"name": r[1] or "", "ipv4": r[2] or "", "ipv6": r[3] or ""} for r in c_k.fetchall() if r[0]}
                valid_uuids = set(clients_dict.keys())

                c_k.execute("SELECT id, weight, name, clients, all_clients, type, target, interval FROM ping_tasks ORDER BY weight DESC, id ASC")
                for r in c_k.fetchall():
                    try:
                        c_list = json.loads(r[3]) if r[3] else []
                    except:
                        c_list = []
                    live_clients = [u for u in c_list if u in valid_uuids]
                    live_server_names = [clients_dict[u]["name"] for u in live_clients if u in clients_dict]
                    tasks.append({
                        "id": r[0],
                        "weight": r[1],
                        "name": r[2],
                        "clients": live_clients,
                        "server_names": live_server_names,
                        "all_clients": bool(r[4]),
                        "type": r[5] or "tcp",
                        "target": r[6],
                        "interval": r[7] or 60
                    })
                conn_k.close()
            self._send_json({"ok": True, "tasks": tasks, "total_servers": len(valid_uuids)})
            return

        if path in ["/api/system/branding", "/api/node-mgr/system/branding"]:
            self._send_json({"ok": True, "panel_name": get_panel_name(), "panel_logo": get_panel_logo()})
            return

        if path in ["/api/system/configs", "/api/node-mgr/system/configs"]:
            configs = {}
            if os.path.exists(KOMARI_DB):
                conn_k = sqlite3.connect(KOMARI_DB)
                c_k = conn_k.cursor()
                c_k.execute("CREATE TABLE IF NOT EXISTS configs (key TEXT PRIMARY KEY, value TEXT)")
                c_k.execute("SELECT key, value FROM configs")
                for k, v in c_k.fetchall():
                    try:
                        configs[k] = json.loads(v)
                    except:
                        configs[k] = v
                conn_k.close()
            configs.setdefault("panel_name", get_panel_name())
            configs["panel_logo"] = sanitize_panel_logo(configs.get("panel_logo"))
            reg_cfg = email_ops.get_registration_configs()
            for rk, rv in reg_cfg.items():
                if rk == "smtp_pass":
                    configs["smtp_pass"] = ""
                    configs["smtp_pass_set"] = bool(rv)
                else:
                    configs[rk] = rv
            self._send_json({"ok": True, "configs": configs, "email_templates": email_ops.EMAIL_TEMPLATES})
            return

        if path in ["/api/system/email-templates", "/api/node-mgr/system/email-templates"]:
            pname = get_panel_name()
            previews = {
                t["id"]: email_ops.render_verification_email(
                    t["id"], "683921", panel_name=pname, to_email="user@example.com"
                )["html"]
                for t in email_ops.EMAIL_TEMPLATES
            }
            self._send_json({"ok": True, "templates": email_ops.EMAIL_TEMPLATES, "previews": previews})
            return

        # Theme Management & Market GET Endpoints
        if path in ["/api/theme/list", "/api/node-mgr/theme/list"]:
            active_theme = "default"
            if os.path.exists(KOMARI_DB):
                conn_k = sqlite3.connect(KOMARI_DB)
                c_k = conn_k.cursor()
                c_k.execute("SELECT value FROM configs WHERE key = 'theme'")
                row = c_k.fetchone()
                if row and row[0]:
                    try:
                        active_theme = json.loads(row[0])
                    except Exception:
                        active_theme = str(row[0]).strip('"')
                conn_k.close()
            themes = get_installed_themes_list(active_theme)
            self._send_json({"ok": True, "active_theme": active_theme, "themes": themes})
            return

        if path in ["/api/theme/market", "/api/node-mgr/theme/market"]:
            active_theme = "default"
            if os.path.exists(KOMARI_DB):
                conn_k = sqlite3.connect(KOMARI_DB)
                c_k = conn_k.cursor()
                c_k.execute("SELECT value FROM configs WHERE key = 'theme'")
                row = c_k.fetchone()
                if row and row[0]:
                    try:
                        active_theme = json.loads(row[0])
                    except Exception:
                        active_theme = str(row[0]).strip('"')
                conn_k.close()
            installed_list = get_installed_themes_list(active_theme)
            installed_map = {t["short"]: t.get("version", "1.0.0") for t in installed_list}
            market_themes = get_theme_market_catalog()
            
            # Enrich market themes with installed status
            res_themes = []
            for m in market_themes:
                m_copy = dict(m)
                m_short = m.get("short")
                m_copy["download_url"] = m.get("download") or m.get("download_url") or ""
                m_copy["preview_url"] = m.get("preview") or m.get("preview_url") or ""
                m_copy["homepage"] = m.get("url") or m.get("homepage") or ""
                if m_short in installed_map:
                    m_copy["is_installed"] = True
                    m_copy["installed_version"] = installed_map[m_short]
                    m_copy["has_update"] = (m.get("version", "") != installed_map[m_short])
                else:
                    m_copy["is_installed"] = False
                    m_copy["installed_version"] = ""
                    m_copy["has_update"] = False
                res_themes.append(m_copy)

            self._send_json({
                "ok": True,
                "active_theme": active_theme,
                "catalog": res_themes,
                "themes": res_themes,
                "installed_count": len(installed_list),
                "total_market_count": len(market_themes)
            })
            return

        if path in ["/api/theme/preview", "/api/node-mgr/theme/preview"]:
            theme_short = query.get("theme", [""])[0]
            if not theme_short:
                self.send_error(400, "Missing theme parameter")
                return
            theme_short = re.sub(r"[^a-zA-Z0-9_-]", "", theme_short)
            if theme_short.lower() in ["default", ""]:
                svg_data = DEFAULT_THEME_PREVIEW_SVG.encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "image/svg+xml; charset=utf-8")
                self.send_header("Content-Length", str(len(svg_data)))
                self.send_header("Cache-Control", "public, max-age=86400")
                self.end_headers()
                self.wfile.write(svg_data)
                return

            dp = os.path.join(THEME_DIR, theme_short)
            for fname, mime in [("preview.png", "image/png"), ("preview.webp", "image/webp"), ("preview.jpg", "image/jpeg"), ("preview.svg", "image/svg+xml")]:
                fpath = os.path.join(dp, fname)
                if os.path.exists(fpath):
                    try:
                        with open(fpath, "rb") as f:
                            data = f.read()
                        self.send_response(200)
                        self.send_header("Content-Type", mime)
                        self.send_header("Content-Length", str(len(data)))
                        self.send_header("Cache-Control", "public, max-age=86400")
                        self.end_headers()
                        self.wfile.write(data)
                        return
                    except Exception:
                        pass
            # Fallback SVG for any other theme that doesn't have an image file
            fallback_svg = f"""<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 800 450" width="800" height="450">
  <defs>
    <linearGradient id="bg" x1="0%" y1="0%" x2="100%" y2="100%">
      <stop offset="0%" stop-color="#475569"/><stop offset="100%" stop-color="#1E293B"/>
    </linearGradient>
  </defs>
  <rect width="800" height="450" fill="url(#bg)"/>
  <text x="400" y="210" text-anchor="middle" font-family="sans-serif" font-size="48">🎨</text>
  <text x="400" y="260" text-anchor="middle" font-family="sans-serif" font-size="22" font-weight="bold" fill="#F8FAFC">{html.escape(theme_short)}</text>
  <text x="400" y="295" text-anchor="middle" font-family="sans-serif" font-size="14" fill="#94A3B8">Komari Monitor Theme</text>
</svg>""".encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "image/svg+xml; charset=utf-8")
            self.send_header("Content-Length", str(len(fallback_svg)))
            self.send_header("Cache-Control", "public, max-age=86400")
            self.end_headers()
            self.wfile.write(fallback_svg)
            return

        # Theme Configuration GET Endpoint (Legacy / compatibility)
        if path in ["/api/theme/config", "/api/node-mgr/theme/config"]:
            active_theme = "default"
            installed_themes = [
                {
                    "short": "default",
                    "name": "Komari 默认主题 (Default)",
                    "description": "Komari 官方原生极简监控大屏",
                    "version": "1.0.0",
                    "author": "Komari",
                    "builtin": True
                }
            ]
            theme_config = {}

            if os.path.exists(KOMARI_DB):
                conn_k = sqlite3.connect(KOMARI_DB)
                c_k = conn_k.cursor()
                c_k.execute("SELECT value FROM configs WHERE key = 'theme'")
                row = c_k.fetchone()
                if row and row[0]:
                    try:
                        active_theme = json.loads(row[0])
                    except Exception:
                        active_theme = str(row[0]).strip('"')

                # Scan theme directory
                theme_dir = "/opt/komari/data/theme"
                if not os.path.exists(theme_dir) and os.path.exists("./data/theme"):
                    theme_dir = "./data/theme"

                if os.path.exists(theme_dir):
                    for d in os.listdir(theme_dir):
                        dp = os.path.join(theme_dir, d)
                        if os.path.isdir(dp):
                            cfg_path = os.path.join(dp, "komari-theme.json")
                            if os.path.exists(cfg_path):
                                try:
                                    with open(cfg_path, "r", encoding="utf-8") as f:
                                        tinfo = json.load(f)
                                        tinfo["short"] = tinfo.get("short") or d
                                        installed_themes.append(tinfo)
                                except Exception:
                                    installed_themes.append({"short": d, "name": d})
                            else:
                                installed_themes.append({"short": d, "name": d})

                # Fetch theme configuration for active theme (or LuminaPlus)
                target_short = active_theme if active_theme != "default" else "LuminaPlus"
                c_k.execute("SELECT data FROM theme_configurations WHERE short = ?", (target_short,))
                t_row = c_k.fetchone()
                if not t_row and target_short != "LuminaPlus":
                    c_k.execute("SELECT data FROM theme_configurations WHERE short = 'LuminaPlus'")
                    t_row = c_k.fetchone()
                if t_row and t_row[0]:
                    try:
                        theme_config = json.loads(t_row[0])
                    except Exception:
                        pass
                conn_k.close()

            self._send_json({
                "ok": True,
                "active_theme": active_theme,
                "installed_themes": installed_themes,
                "theme_config": theme_config
            })
            return

        if path == "/api/nodes" or path == "/api/node-mgr/nodes":
            try:
                auto_repair_node_ips()
            except Exception:
                pass
            servers_data = get_cached_servers_with_stats()
            servers_map = {s["uuid"]: s for s in servers_data.get("servers", [])}

            conn = sqlite3.connect(NODES_DB)
            c = conn.cursor()
            c.execute("SELECT * FROM nodes ORDER BY is_external ASC, id DESC")
            cols = [d[0] for d in c.description]
            nodes = [dict(zip(cols, row)) for row in c.fetchall()]
            conn.close()

            # Filter out orphan nodes whose server no longer exists & auto-populate missing server IP/name
            valid_nodes = []
            for n in nodes:
                if n.get("is_external") or n.get("server_uuid") == "external":
                    valid_nodes.append(n)
                elif n.get("server_uuid") in servers_map:
                    srv = servers_map[n.get("server_uuid")]
                    is_v6 = bool((n.get("server_ip") and ":" in n.get("server_ip")) or (n.get("name") and "[IPv6]" in n.get("name")))
                    if not n.get("server_ip"):
                        if is_v6:
                            n["server_ip"] = srv.get("ipv6") or ""
                        else:
                            n["server_ip"] = srv.get("ipv4") or srv.get("ipv6") or ""
                    if not n.get("server_name"):
                        n["server_name"] = srv.get("name") or ""
                    if n.get("is_relay") and n.get("relay_server_uuid"):
                        if n.get("relay_server_uuid") not in servers_map:
                            # Relay server was deleted, omit orphan relay node
                            continue
                        rsrv = servers_map[n["relay_server_uuid"]]
                        if not n.get("relay_server_ip"):
                            n["relay_server_ip"] = rsrv.get("ipv4") or rsrv.get("ipv6") or ""
                        if not n.get("relay_server_name"):
                            n["relay_server_name"] = rsrv.get("name") or ""
                    valid_nodes.append(n)
            nodes = valid_nodes

            for n in nodes:
                n["link"] = build_node_share_link(n)
                if n["id"] in _node_latency_cache:
                    cached_p = _node_latency_cache[n["id"]]
                    if cached_p.get("latency_ms"):
                        n["ping_ms"] = cached_p["latency_ms"]

                if n.get("is_external") or n.get("server_uuid") == "external":
                    n["is_external"] = 1
                    n["server_online"] = True
                    n["singbox_online"] = True
                    n["is_online"] = True
                    n["node_status"] = "online"
                    n["status_text"] = "外部节点"
                else:
                    srv = servers_map.get(n.get("server_uuid"))
                    rsrv = servers_map.get(n.get("relay_server_uuid")) if n.get("is_relay") else None
                    if not srv or not srv.get("server_online"):
                        n["server_online"] = False
                        n["singbox_online"] = False
                        n["is_online"] = False
                        n["node_status"] = "offline"
                        n["status_text"] = "服务器离线"
                    elif n.get("is_relay") and (not rsrv or not rsrv.get("server_online")):
                        n["server_online"] = bool(srv.get("server_online"))
                        n["singbox_online"] = bool(srv.get("singbox_online"))
                        n["relay_server_online"] = False
                        n["is_online"] = False
                        n["node_status"] = "relay_offline"
                        n["status_text"] = "⚠️ 中转机离线"
                    else:
                        is_sb = bool(srv.get("singbox_online"))
                        is_srv = bool(srv.get("server_online"))
                        n["server_online"] = is_srv
                        n["singbox_online"] = is_sb
                        n["probe_online"] = bool(srv.get("probe_online"))
                        if n.get("is_relay"):
                            n["relay_server_online"] = bool(rsrv.get("server_online")) if rsrv else False
                        if not is_sb:
                            n["is_online"] = False
                            n["node_status"] = "core_offline"
                            n["status_text"] = "⚠️ 核心离线 (Sing-box 未运行)"
                        else:
                            n["is_online"] = True
                            n["node_status"] = "online"
                            n["status_text"] = "正常在线"

                is_fail = is_node_in_failover(n["id"]) or bool(n.get("is_failover"))
                n["is_failover"] = is_fail
                if is_fail and n.get("node_status") == "online":
                    n["is_online"] = False
                    n["node_status"] = "failover"
                    n["status_text"] = "⚠️ 故障熔断中"
                n.pop("private_key", None)

            self._send_json({"ok": True, "nodes": nodes})
            return

        # Check if node has referencing subscription rules before deletion
        if "/rules-check" in path and (path.startswith("/api/nodes/") or path.startswith("/api/node-mgr/nodes/")):
            parts = path.rstrip("/").split("/")
            idx = parts.index("rules-check")
            node_id = parts[idx - 1]
            conn = sqlite3.connect(NODES_DB)
            c = conn.cursor()
            c.execute("SELECT name FROM nodes WHERE id = ?", (node_id,))
            row = c.fetchone()
            conn.close()
            if not row:
                self._send_json({"ok": False, "error": "节点不存在"}, 404)
                return
            node_name = row[0]
            refs = get_rules_referencing_node(node_name)
            self._send_json({
                "ok": True,
                "node_id": node_id,
                "node_name": node_name,
                "references": refs,
                "has_references": len(refs) > 0
            })
            return

        # Comprehensive manual health check: refresh Komari recent stats + concurrent node TCP ping
        if path in ["/api/nodes/check-all", "/api/node-mgr/nodes/check-all"]:
            with config._stats_cache_lock:
                config._stats_cache["data"] = None
                servers_data = get_servers_with_stats()
                config._stats_cache["ts"] = time.time()
                config._stats_cache["data"] = servers_data
            servers_map = {s["uuid"]: s for s in servers_data.get("servers", [])}

            conn = sqlite3.connect(NODES_DB)
            c = conn.cursor()
            c.execute("SELECT id, name, server_ip, port, protocol, sni, flow FROM nodes WHERE enabled = 1")
            rows = c.fetchall()
            conn.close()

            ping_results = {}
            def _check_one(r):
                nid, name, server_ip, port, proto, sni, flow = r
                res = ping_node_handshake(server_ip, port, protocol=proto, sni=sni, timeout=2.5, flow=flow)
                p_item = {
                    "ok": res["success"],
                    "node_id": nid,
                    "node_name": name,
                    "latency_ms": res.get("latency_ms"),
                    "handshake_type": res.get("handshake_type", "TCP"),
                    "error": res.get("error", None)
                }
                _node_latency_cache[nid] = p_item
                return nid, p_item

            with concurrent.futures.ThreadPoolExecutor(max_workers=min(12, max(1, len(rows)))) as executor:
                for nid, data in executor.map(_check_one, rows):
                    ping_results[nid] = data

            conn = sqlite3.connect(NODES_DB)
            c = conn.cursor()
            c.execute("SELECT * FROM nodes ORDER BY is_external ASC, id DESC")
            cols = [d[0] for d in c.description]
            nodes = [dict(zip(cols, row)) for row in c.fetchall()]
            conn.close()

            # Filter out orphan nodes whose server no longer exists
            nodes = [n for n in nodes if n.get("is_external") or n.get("server_uuid") == "external" or n.get("server_uuid") in servers_map]

            online_node_count = 0
            for n in nodes:
                n["link"] = build_node_share_link(n)
                p_res = ping_results.get(n["id"]) or _node_latency_cache.get(n["id"])
                if p_res and p_res.get("latency_ms"):
                    n["ping_ms"] = p_res["latency_ms"]

                if n.get("is_external") or n.get("server_uuid") == "external":
                    n["is_external"] = 1
                    n["server_online"] = True
                    n["singbox_online"] = True
                    n["is_online"] = True
                    n["node_status"] = "online"
                    n["status_text"] = "外部节点"
                    online_node_count += 1
                else:
                    srv = servers_map.get(n.get("server_uuid"))
                    rsrv = servers_map.get(n.get("relay_server_uuid")) if n.get("is_relay") else None
                    if not srv or not srv.get("server_online"):
                        n["server_online"] = False
                        n["singbox_online"] = False
                        n["is_online"] = False
                        n["node_status"] = "offline"
                        n["status_text"] = "服务器离线"
                    elif n.get("is_relay") and (not rsrv or not rsrv.get("server_online")):
                        n["server_online"] = bool(srv.get("server_online"))
                        n["singbox_online"] = bool(srv.get("singbox_online"))
                        n["relay_server_online"] = False
                        n["is_online"] = False
                        n["node_status"] = "relay_offline"
                        n["status_text"] = "⚠️ 中转机离线"
                    else:
                        is_sb = bool(srv.get("singbox_online"))
                        is_srv = bool(srv.get("server_online"))
                        n["server_online"] = is_srv
                        n["singbox_online"] = is_sb
                        n["probe_online"] = bool(srv.get("probe_online"))
                        if n.get("is_relay"):
                            n["relay_server_online"] = bool(rsrv.get("server_online")) if rsrv else False
                        if not is_sb:
                            n["is_online"] = False
                            n["node_status"] = "core_offline"
                            n["status_text"] = "⚠️ 核心离线 (Sing-box 未运行)"
                        else:
                            is_fail = is_node_in_failover(n["id"]) or bool(n.get("is_failover"))
                            n["is_failover"] = is_fail
                            if is_fail:
                                n["is_online"] = False
                                n["node_status"] = "failover"
                                n["status_text"] = "⚠️ 故障熔断中"
                            else:
                                n["is_online"] = True
                                n["node_status"] = "online"
                                n["status_text"] = "正常在线"
                                online_node_count += 1

            self._send_json({
                "ok": True,
                "servers": servers_data.get("servers", []),
                "nodes": nodes,
                "ping_results": ping_results,
                "total_servers": len(servers_data.get("servers", [])),
                "online_servers": servers_data.get("singbox_online_count", 0),
                "total_nodes": len(nodes),
                "online_nodes": online_node_count
            })
            return

        # Real TCP/TLS handshake ping endpoint for all enabled nodes (concurrent)
        if path in ["/api/nodes/ping-all", "/api/node-mgr/nodes/ping-all"]:
            conn = sqlite3.connect(NODES_DB)
            c = conn.cursor()
            c.execute("SELECT id, name, server_ip, port, protocol, sni, flow, is_relay, relay_server_ip, relay_port FROM nodes WHERE enabled = 1")
            rows = c.fetchall()
            conn.close()

            results = {}
            def _check(r):
                nid, name, server_ip, port, proto, sni, flow, is_relay, relay_server_ip, relay_port = r
                target_ip = relay_server_ip if (is_relay and relay_server_ip) else server_ip
                target_port = (relay_port or port) if is_relay else port
                res = ping_node_handshake(target_ip, target_port, protocol=proto, sni=sni, timeout=2.5, flow=flow)
                p_item = {
                    "ok": res["success"],
                    "node_id": nid,
                    "node_name": name,
                    "latency_ms": res.get("latency_ms"),
                    "handshake_type": res.get("handshake_type", "TCP"),
                    "error": res.get("error", None)
                }
                _node_latency_cache[nid] = p_item
                return nid, p_item

            with concurrent.futures.ThreadPoolExecutor(max_workers=min(12, max(1, len(rows)))) as executor:
                for nid, data in executor.map(_check, rows):
                    results[nid] = data

            self._send_json({"ok": True, "results": results})
            return

        # Real TCP/TLS handshake ping endpoint for single node: /api/nodes/<id>/ping
        m_ping = re.match(r"^/api/(?:node-mgr/)?nodes/(\d+)/ping/?$", path)
        if m_ping:
            node_id = m_ping.group(1)
            conn = sqlite3.connect(NODES_DB)
            c = conn.cursor()
            c.execute("SELECT id, name, server_ip, port, protocol, sni, flow, is_relay, relay_server_ip, relay_port FROM nodes WHERE id = ?", (node_id,))
            row = c.fetchone()
            conn.close()
            if not row:
                self._send_json({"ok": False, "error": "节点不存在"}, 404)
                return

            nid, name, server_ip, port, proto, sni, flow, is_relay, relay_server_ip, relay_port = row
            target_ip = relay_server_ip if (is_relay and relay_server_ip) else server_ip
            target_port = (relay_port or port) if is_relay else port
            result = ping_node_handshake(target_ip, target_port, protocol=proto, sni=sni, flow=flow)
            p_data = {
                "ok": result["success"],
                "node_id": nid,
                "node_name": name,
                "latency_ms": result["latency_ms"],
                "handshake_type": result.get("handshake_type", "TCP"),
                "error": result.get("error", None)
            }
            _node_latency_cache[nid] = p_data
            self._send_json(p_data)
            return

        # Real-time port reachability probe endpoint
        if path in ["/api/nodes/check-port", "/api/node-mgr/nodes/check-port"]:
            ip = query.get("ip", [""])[0].strip()
            port_str = query.get("port", [""])[0].strip()
            server_uuid = query.get("server_uuid", [""])[0].strip()

            if not ip and server_uuid:
                servers = get_servers()
                matched = next((s for s in servers if s.get("uuid") == server_uuid), None)
                if matched:
                    ip = matched.get("custom_ip") or matched.get("ipv4") or matched.get("ipv6") or ""

            if not ip:
                self._send_json({"ok": False, "reachable": False, "status": "no_ip", "message": "无法获取目标服务器 IP 地址"}, 400)
                return

            try:
                port = int(port_str)
            except Exception:
                self._send_json({"ok": False, "reachable": False, "status": "invalid_port", "message": "端口号无效 (必须为 1 - 65535)"}, 400)
                return

            res = check_ip_port_reachability(ip, port, timeout=2.0)
            self._send_json(res)
            return

        if path in ["/api/sub/title", "/api/node-mgr/sub/title"]:
            rules = get_subscription_rules()
            self._send_json({"ok": True, "sub_title": rules.get("sub_title", "Komari Pro 优质节点")})
            return

        if path == "/api/sub/token" or path == "/api/node-mgr/sub/token":
            conn = sqlite3.connect(NODES_DB)
            c = conn.cursor()
            c.execute("SELECT token FROM subscriptions ORDER BY id ASC LIMIT 1")
            row = c.fetchone()
            conn.close()
            token = row[0] if row else ""
            rules_cfg = get_subscription_rules()
            base_title = rules_cfg.get("sub_title") or "Komari Pro 优质节点"
            frag = f"#{urllib.parse.quote(base_title)}"
            req_dom = self.get_req_domain()
            req_proto = self.get_req_proto()
            self._send_json({"ok": True, "token": token, "sub_url": f"{req_proto}://{req_dom}/sub/{token}{frag}", "profile_title": base_title})
            return

        # Public Offline SVG Captcha Generator
        if path in ["/api/user/captcha", "/api/node-mgr/user/captcha"]:
            cap = security_ops.issue_svg_captcha(client_ip=self.get_client_ip() or "")
            self._send_json({"ok": True, **cap})
            return

        # Public User Portal Registration Config Endpoint
        if path in ["/api/user/register-config", "/api/node-mgr/user/register-config"]:
            reg_cfg = email_ops.get_registration_configs()
            self._send_json({
                "ok": True,
                "registration_enabled": bool(reg_cfg["registration_enabled"]),
                "require_email_verify": bool(reg_cfg["register_require_email_verify"]),
                "register_captcha_enabled": bool(reg_cfg["register_captcha_enabled"]),
                "login_captcha_mode": reg_cfg["login_captcha_mode"],
                "block_disposable_email": bool(reg_cfg["register_block_disposable_email"]),
                "smtp_ready": email_ops.is_smtp_configured(reg_cfg),
                "email_whitelist": reg_cfg["register_email_whitelist"],
            })
            return

        # Public User Portal Info Endpoint
        if path in ["/api/user/info", "/api/node-mgr/user/info"]:
            token = query.get("token", [""])[0].strip()
            if not token:
                self._send_json({"ok": False, "error": "缺少订阅 Token 参数"}, 400)
                return
            user_info, user_nodes = get_user_portal_payload(token, domain=self.get_req_domain(), proto=self.get_req_proto())
            if not user_info:
                self._send_json({"ok": False, "error": "无效的订阅凭证 (用户不存在)"}, 404)
                return
            if not check_admin_auth(self) and int(user_info.get("max_devices") or 0) > 0:
                device_key = extract_portal_device_key(self, query=query)
                dev_res = check_and_register_portal_device(
                    user_info["id"], device_key, client_ip=self.get_client_ip() or ""
                )
                if not dev_res.get("allowed"):
                    self._send_json({
                        "ok": False,
                        "error": dev_res.get("error") or "已超出同时登录设备上限",
                        "max_devices": dev_res.get("max_devices", 0),
                        "online_devices": dev_res.get("online_count", 0),
                    }, 403)
                    return
                user_info["online_portal_devices"] = dev_res.get("online_count", user_info.get("online_portal_devices", 0))
                user_info["online_devices"] = max(
                    int(user_info.get("online_proxy_devices") or 0),
                    int(user_info["online_portal_devices"] or 0),
                )
            self._send_json({"ok": True, "user": user_info, "nodes": user_nodes})
            return

        # User subscriptions list endpoint (Admin)
        if path in ["/api/sub/users", "/api/node-mgr/sub/users"]:
            conn = sqlite3.connect(NODES_DB)
            c = conn.cursor()
            c.execute("PRAGMA table_info(subscriptions)")
            sub_cols = [r[1] for r in c.fetchall()]
            has_creds = ('username' in sub_cols and 'password' in sub_cols)
            has_presence = ('last_seen' in sub_cols and 'last_seen_ip' in sub_cols and 'last_seen_server' in sub_cols)
            presence_sql = ", COALESCE(last_seen, 0), COALESCE(last_seen_ip, ''), COALESCE(last_seen_server, '')" if has_presence else ""
            if has_creds:
                c.execute(f"SELECT id, name, token, enabled, remark, created_at, user_uuid, traffic_limit_bytes, traffic_used_bytes, expire_time, username, password, COALESCE(max_devices, 0){presence_sql} FROM subscriptions ORDER BY id ASC")
            else:
                c.execute(f"SELECT id, name, token, enabled, remark, created_at, user_uuid, traffic_limit_bytes, traffic_used_bytes, expire_time, COALESCE(max_devices, 0){presence_sql} FROM subscriptions ORDER BY id ASC")
            now_ts = int(time.time())
            dev_stats_map = get_user_device_stats_map(now_ts=now_ts)
            srv_name_map = get_server_name_map()
            users = []
            today_str = datetime.now().strftime("%Y-%m-%d")
            rules_cfg = get_subscription_rules()
            base_title = rules_cfg.get("sub_title") or "Komari Pro 优质节点"
            for r in c.fetchall():
                uid = r[0]
                uname = r[1] or "默认用户"
                tok = r[2]
                en = bool(r[3])
                rmk = r[4] or ""
                cat = str(r[5])
                u_uuid = r[6] if len(r) > 6 and r[6] else ""
                limit_b = int(r[7] or 0) if len(r) > 7 and r[7] is not None else 0
                used_b = int(r[8] or 0) if len(r) > 8 and r[8] is not None else 0
                exp = str(r[9] or "").strip() if len(r) > 9 and r[9] is not None else ""
                if has_creds:
                    username = r[10] if len(r) > 10 and r[10] else uname
                    has_password = bool(len(r) > 11 and r[11])
                    max_devices = max(0, int(r[12] or 0)) if len(r) > 12 and r[12] is not None else 0
                    p_idx = 13
                else:
                    username = uname
                    has_password = False
                    max_devices = max(0, int(r[10] or 0)) if len(r) > 10 and r[10] is not None else 0
                    p_idx = 11
                db_last_seen = int(r[p_idx] or 0) if (has_presence and len(r) > p_idx) else 0
                db_last_ip = str(r[p_idx + 1] or "") if (has_presence and len(r) > p_idx + 1) else ""
                db_last_srv = str(r[p_idx + 2] or "") if (has_presence and len(r) > p_idx + 2) else ""
                u_dev = dev_stats_map.get(uid, {})
                proxy_dev_cnt = int(u_dev.get("proxy_count", 0))
                portal_dev_cnt = int(u_dev.get("portal_count", 0))
                last_seen_ts = max(db_last_seen, int(u_dev.get("proxy_last_seen", 0)))
                active_proxy_devs = [d for d in (u_dev.get("devices") or []) if d.get("type") == "proxy" and not d.get("blocked")]
                if active_proxy_devs:
                    last_ip = str(active_proxy_devs[0].get("ip") or db_last_ip)
                    last_srv = str(active_proxy_devs[0].get("server_uuid") or db_last_srv)
                else:
                    last_ip = db_last_ip
                    last_srv = db_last_srv
                last_srv_name = srv_name_map.get(last_srv, "") if last_srv else ""

                rem_b = max(0, limit_b - used_b) if limit_b > 0 else 0
                pct = round((used_b / limit_b) * 100, 1) if limit_b > 0 else 0
                is_exh = (limit_b > 0 and used_b >= limit_b)
                is_exp = bool(exp and today_str > exp.split("T")[0])

                days_left = None
                if exp:
                    try:
                        days_left = (datetime.strptime(exp.split("T")[0], "%Y-%m-%d").date() - datetime.now().date()).days
                    except Exception:
                        pass

                if not en:
                    st = "disabled"
                    st_text = "已封禁"
                elif is_exh:
                    st = "exhausted"
                    st_text = "流量已耗尽"
                elif is_exp:
                    st = "expired"
                    st_text = "已到期"
                else:
                    st = "normal"
                    st_text = "正常使用中"

                p_title = f"{base_title} - {uname}" if (uname and uname != "default") else base_title
                frag = f"#{urllib.parse.quote(p_title)}"
                req_dom = self.get_req_domain()
                req_proto = self.get_req_proto()

                users.append({
                    "id": uid,
                    "name": uname,
                    "username": username,
                    "password": "",
                    "password_set": has_password,
                    "token": tok,
                    "enabled": en,
                    "remark": rmk,
                    "created_at": cat,
                    "user_uuid": u_uuid,
                    "max_devices": max_devices,
                    "is_online": proxy_dev_cnt > 0,
                    "online_devices": int(u_dev.get("online_count", 0)),
                    "online_proxy_devices": proxy_dev_cnt,
                    "online_portal_devices": portal_dev_cnt,
                    "last_seen": last_seen_ts,
                    "last_seen_ago": max(0, now_ts - last_seen_ts) if last_seen_ts > 0 else None,
                    "last_seen_ip": last_ip,
                    "last_seen_server": last_srv,
                    "last_seen_server_name": last_srv_name,
                    "active_devices": u_dev.get("devices", []),
                    "traffic_limit_bytes": limit_b,
                    "traffic_limit_gb": round(limit_b / (1024**3), 2) if limit_b > 0 else 0,
                    "traffic_limit_formatted": format_bytes(limit_b) if limit_b > 0 else "无限制",
                    "traffic_used_bytes": used_b,
                    "traffic_used_gb": round(used_b / (1024**3), 2),
                    "traffic_used_formatted": format_bytes(used_b),
                    "traffic_remaining_bytes": rem_b,
                    "traffic_remaining_formatted": format_bytes(rem_b) if limit_b > 0 else "无限制",
                    "traffic_percent": min(100.0, pct),
                    "expire_time": exp,
                    "expire_remaining_days": days_left,
                    "is_exhausted": is_exh,
                    "is_expired": is_exp,
                    "status": st,
                    "status_text": st_text,
                    "profile_title": p_title,
                    "sub_url": f"{req_proto}://{req_dom}/sub/{tok}{frag}",
                    "portal_url": f"{req_proto}://{req_dom}/user?token={tok}"
                })
            conn.close()
            self._send_json({"ok": True, "users": users})
            return

        # Full Data Export endpoint (Servers, Ping tasks, Nodes, Subscriptions, Rules)
        if path in ["/api/data/export", "/api/node-mgr/data/export"]:
            def _clean_val(v):
                if isinstance(v, bytes):
                    try:
                        return v.decode("utf-8")
                    except UnicodeDecodeError:
                        import base64
                        return "__b64__:" + base64.b64encode(v).decode("ascii")
                if hasattr(v, "isoformat"):
                    return v.isoformat()
                return v

            def _clean_row(d):
                return {k: _clean_val(v) for k, v in d.items()}

            export_data = {
                "version": "1.0",
                "export_time": datetime.now().isoformat(),
                "domain": DOMAIN,
                "servers": [],
                "ping_tasks": [],
                "nodes": [],
                "subscriptions": [],
                "subscription_rules": {},
                "notification_channels": [],
                "notification_rules": []
            }
            if os.path.exists(KOMARI_DB):
                try:
                    k_conn = sqlite3.connect(KOMARI_DB)
                    k_conn.row_factory = sqlite3.Row
                    k_c = k_conn.cursor()
                    k_c.execute("SELECT * FROM clients")
                    export_data["servers"] = [_clean_row(dict(r)) for r in k_c.fetchall()]
                    try:
                        k_c.execute("SELECT * FROM ping_tasks")
                        export_data["ping_tasks"] = [_clean_row(dict(r)) for r in k_c.fetchall()]
                    except Exception:
                        pass
                    k_conn.close()
                except Exception as e:
                    print(f"Export komari.db error: {e}")

            if os.path.exists(NODES_DB):
                try:
                    n_conn = sqlite3.connect(NODES_DB)
                    n_conn.row_factory = sqlite3.Row
                    n_c = n_conn.cursor()
                    n_c.execute("SELECT * FROM nodes")
                    export_data["nodes"] = [_clean_row(dict(r)) for r in n_c.fetchall()]

                    n_c.execute("SELECT * FROM subscriptions")
                    export_data["subscriptions"] = [_clean_row(dict(r)) for r in n_c.fetchall()]

                    n_c.execute("SELECT * FROM subscription_rules WHERE id = 1")
                    rule_row = n_c.fetchone()
                    if rule_row:
                        export_data["subscription_rules"] = _clean_row(dict(rule_row))

                    n_c.execute("SELECT * FROM notification_channels")
                    export_data["notification_channels"] = [_clean_row(dict(r)) for r in n_c.fetchall()]

                    n_c.execute("SELECT * FROM notification_rules")
                    export_data["notification_rules"] = [_clean_row(dict(r)) for r in n_c.fetchall()]

                    n_conn.close()
                except Exception as e:
                    print(f"Export nodes.db error: {e}")

            json_bytes = json.dumps(export_data, indent=2, ensure_ascii=False).encode("utf-8")
            filename = f"komari_full_export_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Content-Length", str(len(json_bytes)))
            self.end_headers()
            self.wfile.write(json_bytes)
            return

        # Realm config sync endpoint for relay servers
        if path == "/api/agent/realm-config" or path == "/api/node-mgr/agent/realm-config":
            token, matched, err_state = self._verify_agent_token(query)
            if err_state == "missing":
                self._send_text("# error: missing token\n", 400)
                return
            if not matched:
                self._send_text("# error: unauthorized token\n", 401)
                return

            # Record Realm heartbeat only after verifying token
            try:
                with _db_conn(NODES_DB) as conn_hb:
                    c_hb = conn_hb.cursor()
                    c_hb.execute("CREATE TABLE IF NOT EXISTS realm_heartbeats (token TEXT PRIMARY KEY, last_seen INTEGER)")
                    c_hb.execute("INSERT OR REPLACE INTO realm_heartbeats (token, last_seen) VALUES (?, ?)", (token, int(time.time())))
                    conn_hb.commit()
            except Exception:
                pass

            suuid = matched["uuid"]

            with _db_conn(NODES_DB) as conn:
                c = conn.cursor()
                c.execute("SELECT id, name, port, server_ip, relay_port FROM nodes WHERE relay_server_uuid = ? AND is_relay = 1 AND enabled = 1", (suuid,))
                rows = c.fetchall()

            toml_lines = [
                "[log]",
                'level = "warn"',
                "",
                "[network]",
                "no_tcp = false",
                "use_udp = true",
                ""
            ]
            if not rows:
                toml_lines.append("endpoints = []")
                toml_lines.append("")
            for r in rows:
                nid, nname, port, target_ip, rport = r
                lport = rport or port
                if target_ip and lport and port:
                    toml_lines.append(f"# {nname}")
                    toml_lines.append("[[endpoints]]")
                    toml_lines.append(f'listen = "0.0.0.0:{lport}"')
                    toml_lines.append(f'remote = "{target_ip}:{port}"')
                    toml_lines.append("")

            self._send_with_etag("\n".join(toml_lines), content_type="text/plain; charset=utf-8", is_json=False)
            return

        # Agent config sync endpoint
        if path == "/api/agent/config" or path == "/api/node-mgr/agent/config":
            token, matched, err_state = self._verify_agent_token(query)
            if err_state == "missing":
                self._send_json({"error": "missing token"}, 400)
                return
            if not matched:
                self._send_json({"error": "unauthorized token"}, 401)
                return

            # Record heartbeat only after verifying token
            try:
                with _db_conn(NODES_DB) as conn_hb:
                    conn_hb.execute("INSERT OR REPLACE INTO agent_heartbeats (token, last_seen) VALUES (?, ?)", (token, int(time.time())))
                    conn_hb.commit()
            except Exception:
                pass

            target_uuid = matched["uuid"]
            with _db_conn(NODES_DB) as conn:
                c = conn.cursor()
                c.execute("SELECT * FROM nodes WHERE server_uuid = ? AND enabled = 1", (target_uuid,))
                cols = [d[0] for d in c.description]
                nodes = [dict(zip(cols, row)) for row in c.fetchall()]

            config = build_sing_box_config(nodes)
            self._send_with_etag(config, is_json=True)
            return

        # Tsubasa daemon config sync endpoint
        if path == "/api/agent/tsubasa-config" or path == "/api/node-mgr/agent/tsubasa-config":
            token, matched, err_state = self._verify_agent_token(query)
            if err_state == "missing":
                self._send_json({"ok": False, "error": "missing token"}, 400)
                return
            if not matched:
                self._send_json({"ok": False, "error": "unauthorized token"}, 401)
                return
            try:
                with _db_conn(NODES_DB) as conn_hb:
                    conn_hb.execute("INSERT OR REPLACE INTO agent_heartbeats (token, last_seen) VALUES (?, ?)", (token, int(time.time())))
                    conn_hb.commit()
            except Exception:
                pass
            target_uuid = matched["uuid"]
            with _db_conn(NODES_DB) as conn:
                c = conn.cursor()
                c.execute("SELECT * FROM nodes WHERE server_uuid = ? AND enabled = 1", (target_uuid,))
                cols = [d[0] for d in c.description]
                nodes = [dict(zip(cols, row)) for row in c.fetchall()]
            bundle = tsubasa_ops.build_tsubasa_server_bundle(nodes)
            self._send_with_etag(bundle, is_json=True)
            return

        # Agent Register/Lock Server IP Endpoint (永恒防错机制)
        if path in ["/api/agent/set-server-ip", "/api/node-mgr/agent/set-server-ip", "/api/servers/set-ip", "/api/node-mgr/servers/set-ip"]:
            token, matched, err_state = self._verify_agent_token(query)
            if err_state == "missing":
                self._send_json({"ok": False, "error": "missing token"}, 400)
                return
            if not matched:
                self._send_json({"ok": False, "error": "unauthorized token"}, 401)
                return
            custom_ip = query.get("ip", [""])[0]
            custom_ipv6 = query.get("ipv6", [""])[0]
            ok, err, suuid = set_authoritative_server_ip(token, custom_ip, custom_ipv6)
            if ok:
                if custom_ip:
                    unblock_ip(custom_ip)
                if custom_ipv6:
                    unblock_ip(custom_ipv6)
                self._send_json({"ok": True, "uuid": suuid, "custom_ip": custom_ip, "custom_ipv6": custom_ipv6})
            else:
                self._send_json({"ok": False, "error": err or "server not found"}, 400 if err != "server not found" else 404)
            return

        # Agent sync script endpoint (for live auto-update of komari-pro-node-sync.sh)
        if path in ["/api/agent/sync-script", "/api/node-mgr/agent/sync-script"]:
            token, matched, err_state = self._verify_agent_token(query)
            if err_state == "missing":
                self._send_text("# error: missing token", 400)
                return
            if not matched:
                self._send_text("# error: unauthorized token", 401)
                return

            req_host = self.get_req_domain()
            script_text = build_node_sync_script(f"https://{req_host}", token)
            self._send_text(script_text, 200, "text/x-shellscript; charset=utf-8")
            return

        self._send_json({"error": "not found"}, 404)

    def do_POST(self):
        parsed = urlparse(self.path)
        path = parsed.path
        query = parse_qs(parsed.query)

        # Public endpoints that bypass admin check
        is_public = (
            path in ["/api/admin/login", "/api/node-mgr/admin/login"] or
            path.startswith("/api/node-mgr/agent/") or
            path.startswith("/api/agent/") or
            path.startswith("/api/user/") or
            path.startswith("/api/node-mgr/user/")
        )

        if not is_public and (path.startswith("/api/") or path.startswith("/api/node-mgr/")):
            if not check_admin_auth(self):
                self._handle_admin_unauthorized(query)
                return

        if path in [
            "/api/user/login", "/api/node-mgr/user/login",
            "/api/user/register", "/api/node-mgr/user/register",
            "/api/user/register/send-code", "/api/node-mgr/user/register/send-code",
            "/api/admin/login", "/api/node-mgr/admin/login",
        ]:
            max_body_bytes = 64 * 1024
        elif path.startswith("/api/agent/") or path.startswith("/api/node-mgr/agent/"):
            max_body_bytes = 2 * 1024 * 1024
        else:
            max_body_bytes = 32 * 1024 * 1024

        body, parse_status = self._read_json_body(max_bytes=max_body_bytes)
        if parse_status == 413:
            self._send_json({"ok": False, "error": "请求体积超过限制"}, 413)
            return
        if body is None:
            self._send_json({"ok": False, "error": "无效的 JSON 请求体"}, 400)
            return

        # Admin Login with Trusted-Device 2FA Bypass & Rate Limiting
        if path in ["/api/admin/login", "/api/node-mgr/admin/login"]:
            client_ip = self.get_client_ip() or "unknown"
            now_ts = time.time()
            username = str(body.get("username") or "").strip()
            password = str(body.get("password") or "")
            code_2fa = str(body.get("2fa_code") or "").strip()
            trust_device = bool(body.get("trust_device", False))
            device_label = str(body.get("device_label") or "").strip()
            ua = (self.headers.get("User-Agent") or "")[:300]
            is_https = (self.get_req_proto() == "https")
            reg_sec_cfg = email_ops.get_registration_configs()
            lockout_sec = max(60, int(reg_sec_cfg.get("auth_lockout_minutes") or 15) * 60)

            with _ADMIN_LOGIN_LOCK:
                recent_fails = [t for t in _ADMIN_LOGIN_FAILS.get(client_ip, []) if now_ts - t < 60]
                _ADMIN_LOGIN_FAILS[client_ip] = recent_fails
                if len(recent_fails) >= 10:
                    self._send_json({"ok": False, "error": "登录尝试过于频繁，请 1 分钟后再试"}, 429)
                    return

            adm_blk, adm_retry, _, _ = security_ops.check_login_rate_state(
                "admin", client_ip, username=username, window_seconds=900, max_attempts=10
            )
            if adm_blk:
                wait_m = max(1, (adm_retry + 59) // 60)
                self._send_json({"ok": False, "error": f"管理员登录失败次数过多，请 {wait_m} 分钟后再试", "retry_after": adm_retry}, 429)
                return

            def _record_admin_login_fail():
                if client_ip and client_ip not in ("127.0.0.1", "::1", "unknown"):
                    with _ADMIN_LOGIN_LOCK:
                        fls = [t for t in _ADMIN_LOGIN_FAILS.get(client_ip, []) if now_ts - t < 60]
                        fls.append(now_ts)
                        _ADMIN_LOGIN_FAILS[client_ip] = fls
                fails_hi, _ = security_ops.record_login_failure(
                    "admin", client_ip, username=username, window_seconds=900, max_attempts=10, lockout_seconds=lockout_sec
                )
                if fails_hi >= 25 and client_ip not in ("127.0.0.1", "::1", "unknown"):
                    block_ip_permanently(client_ip)

            if not username or not password:
                self._send_json({"ok": False, "error": "请输入用户名和密码"}, 400)
                return

            # Delegate password & 2FA verification to Komari Go Core (supports all native Komari password hashes)
            komari_payload = {"username": username, "password": password}
            if code_2fa:
                komari_payload["2fa_code"] = code_2fa
            req_k = urllib.request.Request(
                "http://127.0.0.1:25774/api/login",
                data=json.dumps(komari_payload).encode("utf-8"),
                headers={
                    "Content-Type": "application/json",
                    "User-Agent": ua or "Komari-Pro-NodeMgr",
                    "X-Real-IP": client_ip,
                    "X-Forwarded-For": client_ip,
                    "X-Forwarded-Proto": self.get_req_proto(),
                },
                method="POST",
            )
            set_cookies = []
            k_status = 200
            k_data = {}
            k_unreachable = False
            try:
                with urllib.request.urlopen(req_k, timeout=5) as resp_k:
                    k_status = int(getattr(resp_k, "status", 200) or 200)
                    raw_k = resp_k.read().decode("utf-8", errors="ignore")
                    k_data = json.loads(raw_k) if raw_k else {}
                    if hasattr(resp_k.headers, "get_all"):
                        set_cookies = list(resp_k.headers.get_all("Set-Cookie") or [])
            except urllib.error.HTTPError as he:
                k_status = int(he.code or 401)
                raw_err = he.read().decode("utf-8", errors="ignore")
                try:
                    k_data = json.loads(raw_err)
                except Exception:
                    k_data = {}
            except urllib.error.URLError:
                k_unreachable = True
            except Exception as e:
                self._send_json({"ok": False, "error": f"主控核心认证服务异常: {e}"}, 502)
                return

            if k_unreachable:
                user = verify_komari_admin_password(username, password)
                if not user:
                    _record_admin_login_fail()
                    self._send_json({"ok": False, "error": "用户名或密码错误"}, 401)
                    return
                if user["has_2fa"] and not code_2fa:
                    trusted = verify_trusted_device_cookie(self.headers, user["uuid"], ip_addr=client_ip)
                    if trusted:
                        sess_tok, max_age = issue_komari_session(
                            user["uuid"], user_agent=ua, ip_addr=client_ip, login_method="trusted_device", ttl_days=30,
                        )
                        with _ADMIN_LOGIN_LOCK:
                            _ADMIN_LOGIN_FAILS.pop(client_ip, None)
                        security_ops.clear_login_failures("admin", client_ip, username=username)
                        self._send_json(
                            {"ok": True, "trusted_bypass_2fa": True, "device_id": trusted["device_id"], "device_label": trusted["label"]},
                            200,
                            extra_headers={"Set-Cookie": [build_cookie_header("session_token", sess_tok, max_age=max_age, is_https=is_https)]},
                        )
                        return
                    self._send_json({"ok": False, "requires_2fa": True, "error": "2FA code is required"}, 401)
                    return
                self._send_json({"ok": False, "error": "主控核心认证服务未启动"}, 502)
                return

            err_msg = str(k_data.get("message") or k_data.get("error") or "")
            err_low = err_msg.lower()
            user_meta = get_komari_user_meta(username)

            # Password accepted by Komari Go Core, 2FA missing -> check Trusted Device cookie!
            if (k_status >= 400 or k_data.get("status") == "error") and (not code_2fa) and ("2fa" in err_low or "two_factor" in err_low):
                if user_meta:
                    trusted = verify_trusted_device_cookie(self.headers, user_meta["uuid"], ip_addr=client_ip)
                    if trusted:
                        sess_tok, max_age = issue_komari_session(
                            user_meta["uuid"], user_agent=ua, ip_addr=client_ip, login_method="trusted_device", ttl_days=30,
                        )
                        if not sess_tok:
                            self._send_json({"ok": False, "error": "无法签发登录会话"}, 500)
                            return
                        with _ADMIN_LOGIN_LOCK:
                            _ADMIN_LOGIN_FAILS.pop(client_ip, None)
                        security_ops.clear_login_failures("admin", client_ip, username=username)
                        set_cookies = [build_cookie_header("session_token", sess_tok, max_age=max_age, is_https=is_https)]
                        self._send_json(
                            {
                                "ok": True,
                                "trusted_bypass_2fa": True,
                                "device_id": trusted["device_id"],
                                "device_label": trusted["label"],
                            },
                            200,
                            extra_headers={"Set-Cookie": set_cookies},
                        )
                        return
                self._send_json({"ok": False, "requires_2fa": True, "error": err_msg or "2FA code is required"}, 401)
                return

            if k_status >= 400 or k_data.get("status") == "error":
                _record_admin_login_fail()
                is_2fa_err = bool(code_2fa and ("2fa" in err_low or "code" in err_low or "otp" in err_low or "invalid" in err_low))
                self._send_json(
                    {"ok": False, "requires_2fa": is_2fa_err, "error": err_msg or "用户名或密码错误"},
                    401 if k_status in (400, 401, 403) else k_status,
                )
                return

            with _ADMIN_LOGIN_LOCK:
                _ADMIN_LOGIN_FAILS.pop(client_ip, None)
            security_ops.clear_login_failures("admin", client_ip, username=username)

            trusted_meta = None
            if trust_device and user_meta:
                existing_td = verify_trusted_device_cookie(self.headers, user_meta["uuid"], ip_addr=client_ip)
                if existing_td:
                    trusted_meta = existing_td
                else:
                    raw_td, trusted_meta, td_age = create_trusted_device(
                        user_meta["uuid"], user_agent=ua, ip_addr=client_ip, label=device_label,
                    )
                    set_cookies.append(build_cookie_header(TRUSTED_DEVICE_COOKIE, raw_td, max_age=td_age, is_https=is_https))

            hdrs = {"Set-Cookie": set_cookies} if set_cookies else None
            self._send_json(
                {
                    "ok": True,
                    "trusted_bypass_2fa": False,
                    "trusted_device_saved": bool(trusted_meta),
                    "device": trusted_meta,
                },
                200,
                extra_headers=hdrs,
            )
            return

        if path in ["/api/admin/trusted-devices/trust-current", "/api/node-mgr/admin/trusted-devices/trust-current"]:
            user_uuid = get_komari_session_user_uuid(self)
            if not user_uuid:
                self._send_json({"ok": False, "error": "无法识别当前管理员账号"}, 400)
                return
            ua = (self.headers.get("User-Agent") or "")[:300]
            ip = self.get_client_ip() or ""
            is_https = (self.get_req_proto() == "https")
            label = str(body.get("label") or "").strip()
            existing_td = verify_trusted_device_cookie(self.headers, user_uuid, ip_addr=ip)
            if existing_td:
                self._send_json({"ok": True, "already_trusted": True, "device": existing_td})
                return
            raw_td, meta, td_age = create_trusted_device(user_uuid, user_agent=ua, ip_addr=ip, label=label)
            ck = build_cookie_header(TRUSTED_DEVICE_COOKIE, raw_td, max_age=td_age, is_https=is_https)
            self._send_json(
                {"ok": True, "already_trusted": False, "device": meta, "message": "已将当前设备设为安全环境（30 天内免 2FA）"},
                200,
                extra_headers={"Set-Cookie": [ck]},
            )
            return

        if path in ["/api/admin/trusted-devices/revoke", "/api/node-mgr/admin/trusted-devices/revoke"]:
            user_uuid = get_komari_session_user_uuid(self)
            if not user_uuid:
                self._send_json({"ok": False, "error": "无法识别当前管理员账号"}, 400)
                return
            dev_id = str(body.get("device_id") or "").strip()
            rev_all = bool(body.get("all", False))
            if not dev_id and not rev_all:
                self._send_json({"ok": False, "error": "缺少设备 ID"}, 400)
                return
            deleted, cur_revoked = revoke_trusted_device(user_uuid, device_id=dev_id, revoke_all=rev_all, headers=self.headers)
            hdrs = None
            if cur_revoked:
                is_https = (self.get_req_proto() == "https")
                hdrs = {"Set-Cookie": [build_cookie_header(TRUSTED_DEVICE_COOKIE, "", max_age=0, is_https=is_https)]}
            self._send_json({"ok": True, "deleted": deleted, "current_revoked": cur_revoked}, 200, extra_headers=hdrs)
            return

        # Agent Register/Lock Server IP Endpoint (永恒防错机制 POST)
        if path in ["/api/agent/set-server-ip", "/api/node-mgr/agent/set-server-ip", "/api/servers/set-ip", "/api/node-mgr/servers/set-ip"]:
            token, matched, err_state = self._verify_agent_token(query, body)
            if err_state == "missing":
                self._send_json({"ok": False, "error": "missing token"}, 400)
                return
            if not matched:
                self._send_json({"ok": False, "error": "unauthorized token"}, 401)
                return
            custom_ip = str(query.get("ip", [""])[0] or body.get("ip") or body.get("ipv4") or "").strip()
            custom_ipv6 = str(query.get("ipv6", [""])[0] or body.get("ipv6") or "").strip()
            ok, err, suuid = set_authoritative_server_ip(token, custom_ip, custom_ipv6)
            if ok:
                if custom_ip:
                    unblock_ip(custom_ip)
                if custom_ipv6:
                    unblock_ip(custom_ipv6)
                self._send_json({"ok": True, "uuid": suuid, "custom_ip": custom_ip, "custom_ipv6": custom_ipv6})
            else:
                self._send_json({"ok": False, "error": err or "server not found"}, 400 if err != "server not found" else 404)
            return

        # Node Agent Traffic Reporting Endpoint
        if path in ["/api/agent/report-traffic", "/api/node-mgr/agent/report-traffic"]:
            token, server_obj, err_state = self._verify_agent_token(query, body)
            if err_state == "missing":
                self._send_json({"error": "missing token"}, 400)
                return
            if not server_obj:
                self._send_json({"error": "unauthorized token"}, 401)
                return

            # Update heartbeat timestamp
            try:
                with _db_conn(NODES_DB) as conn_hb:
                    conn_hb.execute("INSERT OR REPLACE INTO agent_heartbeats (token, last_seen) VALUES (?, ?)", (token, int(time.time())))
                    conn_hb.commit()
            except Exception:
                pass

            traffic_data = body.get("traffic") or {}
            node_traffic_data = body.get("node_traffic") or {}
            server_traffic_delta = int(body.get("server_traffic") or 0)
            if not server_traffic_delta and traffic_data and isinstance(traffic_data, dict):
                server_traffic_delta = sum(int(v or 0) for v in traffic_data.values())

            if traffic_data and isinstance(traffic_data, dict):
                record_user_traffic(traffic_data)

            server_uuid = server_obj.get("uuid") if server_obj else None
            if server_uuid:
                record_server_node_traffic(server_uuid, server_traffic_delta, node_traffic_data)
            if (traffic_data and isinstance(traffic_data, dict)) or (server_traffic_delta and server_traffic_delta > 0):
                invalidate_stats_cache()

            active_clients = body.get("active_clients") or {}
            kick_devices, exceeded_events = sync_and_enforce_proxy_devices(server_uuid, active_clients)
            if exceeded_events:
                def _notify_device_exceeded(events):
                    now_t = time.time()
                    for ev in events:
                        sid_key = f"dev_limit_{ev.get('sub_id')}"
                        last_t = getattr(notifications, "_last_dev_alert_ts", {}).get(sid_key, 0)
                        if now_t - last_t < 300:
                            continue
                        if not hasattr(notifications, "_last_dev_alert_ts"):
                            notifications._last_dev_alert_ts = {}
                        notifications._last_dev_alert_ts[sid_key] = now_t
                        try:
                            dispatch_notification(
                                "订阅并发设备超限拦截",
                                f"用户【{ev.get('sub_name')}】同时连接设备已超上限（限 {ev.get('max_devices')} 台），已自动踢断异常连接来源 IP: {ev.get('excess_ip')}",
                                level="warning",
                                rule_key="device_limit",
                            )
                        except Exception:
                            pass
                threading.Thread(target=_notify_device_exceeded, args=(exceeded_events,), daemon=True).start()

            self._send_json({"ok": True, "kick_devices": kick_devices})
            return

        # Public User Portal Login Endpoint
        if path in ["/api/user/login", "/api/node-mgr/user/login"]:
            client_ip = self.get_client_ip() or "unknown"
            now_ts = time.time()
            username = str(body.get("username") or "").strip()
            password = str(body.get("password") or "").strip()
            captcha_id = str(body.get("captcha_id") or "").strip()
            captcha_code = str(body.get("captcha_code") or "").strip()
            reg_cfg = email_ops.get_registration_configs()
            lockout_sec = max(60, int(reg_cfg.get("auth_lockout_minutes") or 15) * 60)

            with _user_login_lock:
                recent_fails = [t for t in _user_login_fails.get(client_ip, []) if now_ts - t < 60]
                _user_login_fails[client_ip] = recent_fails
                if len(recent_fails) >= 10:
                    self._send_json({"ok": False, "error": "登录尝试过于频繁，请 1 分钟后再试", "require_captcha": True}, 429)
                    return

            blk, retry_after, req_cap_state, _ = security_ops.check_login_rate_state(
                "user", client_ip, username=username, window_seconds=900, max_attempts=10
            )
            if blk:
                wait_m = max(1, (retry_after + 59) // 60)
                self._send_json({"ok": False, "error": f"登录失败次数过多，已锁定（请 {wait_m} 分钟后再试）", "retry_after": retry_after, "require_captcha": True}, 429)
                return

            if not username or not password:
                self._send_json({"ok": False, "error": "请输入用户名和密码"}, 400)
                return

            def _record_user_fail():
                with _user_login_lock:
                    fails = [t for t in _user_login_fails.get(client_ip, []) if now_ts - t < 60]
                    fails.append(now_ts)
                    _user_login_fails[client_ip] = fails
                fails_hi, _ = security_ops.record_login_failure(
                    "user", client_ip, username=username, window_seconds=900, max_attempts=10, lockout_seconds=lockout_sec
                )
                if fails_hi >= 25 and client_ip not in ("127.0.0.1", "::1", "unknown"):
                    block_ip_permanently(client_ip)
                return fails_hi

            cap_mode = reg_cfg.get("login_captcha_mode", "adaptive")
            need_captcha = (cap_mode == "always") or (cap_mode == "adaptive" and req_cap_state)
            if need_captcha:
                ok_cap, cap_err = security_ops.verify_and_consume_captcha(captcha_id, captcha_code)
                if not ok_cap:
                    _record_user_fail()
                    self._send_json({"ok": False, "error": cap_err or "请先完成图形验证码校验", "require_captcha": True}, 401)
                    return

            matched_sub_id = None
            row = None
            with _db_conn(NODES_DB) as conn:
                c = conn.cursor()
                c.execute("PRAGMA table_info(subscriptions)")
                cols = [r[1] for r in c.fetchall()]
                if "username" in cols and "password" in cols:
                    c.execute(
                        "SELECT id, token, password FROM subscriptions WHERE LOWER(username) = LOWER(?) OR LOWER(name) = LOWER(?) LIMIT 1",
                        (username, username),
                    )
                    cand = c.fetchone()
                    if cand:
                        matched_pwd, needs_rehash = verify_user_password(password, cand[2])
                        if matched_pwd:
                            matched_sub_id = cand[0]
                            row = (cand[1],)
                            if needs_rehash:
                                c.execute("UPDATE subscriptions SET password = ? WHERE id = ?", (hash_user_password(password), cand[0]))
                                conn.commit()

            if not row:
                fails_hi = _record_user_fail()
                next_need_cap = (cap_mode == "always") or (cap_mode == "adaptive" and fails_hi >= 2)
                self._send_json({"ok": False, "error": "用户名或密码错误", "require_captcha": bool(next_need_cap)}, 401)
                return

            with _user_login_lock:
                _user_login_fails.pop(client_ip, None)
            security_ops.clear_login_failures("user", client_ip, username=username)

            device_key = extract_portal_device_key(self, body=body, query=query)
            dev_res = check_and_register_portal_device(matched_sub_id, device_key, client_ip=client_ip)
            if not dev_res.get("allowed"):
                self._send_json({
                    "ok": False,
                    "error": dev_res.get("error") or "已达最大同时登录设备上限",
                    "max_devices": dev_res.get("max_devices", 0),
                    "online_devices": dev_res.get("online_count", 0),
                }, 403)
                return

            token = row[0]
            user_info, user_nodes = get_user_portal_payload(token, domain=self.get_req_domain(), proto=self.get_req_proto())
            if not user_info:
                self._send_json({"ok": False, "error": "用户账号异常或已被删除"}, 404)
                return

            self._send_json({
                "ok": True,
                "token": token,
                "user": user_info,
                "nodes": user_nodes
            })
            return

        # Public User Portal Send Email Verification Code Endpoint
        if path in ["/api/user/register/send-code", "/api/node-mgr/user/register/send-code"]:
            reg_cfg = email_ops.get_registration_configs()
            if not reg_cfg["registration_enabled"]:
                self._send_json({"ok": False, "error": "管理员暂未开放自主注册"}, 403)
                return
            if not reg_cfg["register_require_email_verify"]:
                self._send_json({"ok": False, "error": "当前无需邮箱验证码，可直接提交注册"}, 400)
                return

            if reg_cfg["register_captcha_enabled"]:
                captcha_id = str(body.get("captcha_id") or "").strip()
                captcha_code = str(body.get("captcha_code") or "").strip()
                ok_cap, cap_err = security_ops.verify_and_consume_captcha(captcha_id, captcha_code)
                if not ok_cap:
                    self._send_json({"ok": False, "error": cap_err, "require_captcha": True}, 400)
                    return

            email = str(body.get("email") or "").strip().lower()
            if not email_ops.is_valid_email(email):
                self._send_json({"ok": False, "error": "请输入有效的电子邮箱地址"}, 400)
                return
            if reg_cfg["register_block_disposable_email"] and security_ops.is_disposable_email(email):
                self._send_json({"ok": False, "error": "不支持一次性或临时邮箱，请使用常用正规邮箱注册"}, 400)
                return
            if not email_ops.is_email_domain_allowed(email, reg_cfg["register_email_whitelist"]):
                self._send_json({"ok": False, "error": f"当前仅允许以下邮箱后缀注册：{reg_cfg['register_email_whitelist']}"}, 400)
                return
            if not email_ops.is_smtp_configured(reg_cfg):
                self._send_json({"ok": False, "error": "发信邮箱尚未配置完成，请联系管理员"}, 503)
                return

            quota_exceeded, _ = security_ops.is_smtp_hourly_quota_exceeded(reg_cfg["register_smtp_hourly_limit"])
            if quota_exceeded:
                self._send_json({"ok": False, "error": "当前站点发信频率已达每小时上限，请稍后再试"}, 429)
                return

            with _db_conn(NODES_DB) as conn:
                c = conn.cursor()
                c.execute("PRAGMA table_info(subscriptions)")
                cols = [r[1] for r in c.fetchall()]
                if "email" in cols:
                    c.execute("SELECT id FROM subscriptions WHERE LOWER(email) = LOWER(?) LIMIT 1", (email,))
                    if c.fetchone():
                        self._send_json({"ok": False, "error": "该邮箱已被注册，请直接登录或更换其他邮箱"}, 400)
                        return

            client_ip = self.get_client_ip() or "unknown"
            ok_code, code_or_err, wait_sec = email_ops.issue_verification_code(email, client_ip=client_ip)
            if not ok_code:
                status_c = 429 if wait_sec > 0 else 400
                self._send_json({"ok": False, "error": code_or_err, "retry_after": wait_sec}, status_c)
                return

            pname = get_panel_name()
            smtp_cfg = dict(reg_cfg)
            if not smtp_cfg.get("smtp_from_name"):
                smtp_cfg["smtp_from_name"] = pname
            rendered = email_ops.render_verification_email(
                reg_cfg["register_email_template"], code_or_err, panel_name=pname, to_email=email
            )
            try:
                email_ops.send_smtp_email(smtp_cfg, email, rendered["subject"], rendered["html"], rendered["text"])
                security_ops.record_smtp_send_event(email, client_ip=client_ip)
            except Exception as ex:
                try:
                    with _db_conn(NODES_DB) as conn:
                        email_ops.ensure_email_verify_table(conn)
                        conn.execute("UPDATE email_verify_codes SET used = 1 WHERE email = ? AND used = 0", (email,))
                        conn.commit()
                except Exception:
                    pass
                self._send_json({"ok": False, "error": f"验证码发送失败: {ex}"}, 500)
                return

            self._send_json({"ok": True, "message": "验证码已发送至您的邮箱，请注意查收（10 分钟内有效）"})
            return

        # Public User Portal Self-Registration Endpoint
        if path in ["/api/user/register", "/api/node-mgr/user/register"]:
            reg_cfg = email_ops.get_registration_configs()
            if not reg_cfg["registration_enabled"]:
                self._send_json({"ok": False, "error": "管理员暂未开放自主注册"}, 403)
                return

            client_ip = self.get_client_ip() or "unknown"
            now_ts = time.time()
            reg_blk, reg_retry, _, _ = security_ops.check_login_rate_state(
                "reg", client_ip, window_seconds=300, max_attempts=10
            )
            if reg_blk:
                self._send_json({"ok": False, "error": "注册操作过于频繁，请 5 分钟后再试", "retry_after": reg_retry}, 429)
                return
            with _USER_REG_LOCK:
                recent_regs = [t for t in _USER_REG_FAILS.get(client_ip, []) if now_ts - t < 300]
                _USER_REG_FAILS[client_ip] = recent_regs
                if len(recent_regs) >= 10:
                    self._send_json({"ok": False, "error": "注册操作过于频繁，请 5 分钟后再试"}, 429)
                    return
                recent_regs.append(now_ts)
            security_ops.record_login_failure("reg", client_ip, window_seconds=300, max_attempts=10, lockout_seconds=300)

            username = str(body.get("username") or "").strip()
            password = str(body.get("password") or "").strip()
            email = str(body.get("email") or "").strip().lower()
            email_code = str(body.get("email_code") or "").strip()

            if not username or not re.match(r"^[a-zA-Z0-9_]{3,32}$", username):
                self._send_json({"ok": False, "error": "用户名需为 3~32 位英文字母、数字或下划线"}, 400)
                return
            if len(password) < 6 or len(password) > 128:
                self._send_json({"ok": False, "error": "密码长度需在 6~128 位之间"}, 400)
                return
            if not email_ops.is_valid_email(email):
                self._send_json({"ok": False, "error": "请输入有效的电子邮箱地址"}, 400)
                return
            if reg_cfg["register_block_disposable_email"] and security_ops.is_disposable_email(email):
                self._send_json({"ok": False, "error": "不支持一次性或临时邮箱，请使用常用正规邮箱注册"}, 400)
                return
            if not email_ops.is_email_domain_allowed(email, reg_cfg["register_email_whitelist"]):
                self._send_json({"ok": False, "error": f"当前仅允许以下邮箱后缀注册：{reg_cfg['register_email_whitelist']}"}, 400)
                return

            # Pre-check username/email uniqueness before consuming verification code
            with _db_conn(NODES_DB) as conn:
                c = conn.cursor()
                c.execute("PRAGMA table_info(subscriptions)")
                cols = [r[1] for r in c.fetchall()]
                if "username" in cols:
                    c.execute("SELECT id FROM subscriptions WHERE LOWER(username) = LOWER(?) OR LOWER(name) = LOWER(?) LIMIT 1", (username, username))
                    if c.fetchone():
                        self._send_json({"ok": False, "error": f"用户名 '{username}' 已被注册，请更换"}, 400)
                        return
                if "email" in cols:
                    c.execute("SELECT id FROM subscriptions WHERE LOWER(email) = LOWER(?) LIMIT 1", (email,))
                    if c.fetchone():
                        self._send_json({"ok": False, "error": "该邮箱已被注册，请直接登录"}, 400)
                        return

            if reg_cfg["register_require_email_verify"]:
                ok_v, err_v = email_ops.verify_and_consume_code(email, email_code)
                if not ok_v:
                    self._send_json({"ok": False, "error": err_v}, 400)
                    return

            limit_gb = float(reg_cfg["register_default_traffic_gb"] or 0)
            limit_bytes = int(limit_gb * (1024 ** 3)) if limit_gb > 0 else 0
            exp_days = int(reg_cfg["register_default_expire_days"] or 0)
            expire_time = (datetime.now() + timedelta(days=exp_days)).strftime("%Y-%m-%d") if exp_days > 0 else ""
            max_devices = max(0, min(9999, int(reg_cfg["register_default_max_devices"] or 0)))

            new_tok = secrets.token_hex(16)
            new_uuid = str(uuid.uuid4())
            with _db_conn(NODES_DB) as conn:
                c = conn.cursor()
                c.execute("PRAGMA table_info(subscriptions)")
                cols = [r[1] for r in c.fetchall()]
                if "username" in cols:
                    c.execute("SELECT id FROM subscriptions WHERE LOWER(username) = LOWER(?) LIMIT 1", (username,))
                    if c.fetchone():
                        self._send_json({"ok": False, "error": f"用户名 '{username}' 已被注册，请更换"}, 400)
                        return
                if "email" in cols:
                    c.execute("SELECT id FROM subscriptions WHERE LOWER(email) = LOWER(?) LIMIT 1", (email,))
                    if c.fetchone():
                        self._send_json({"ok": False, "error": "该邮箱已被注册，请直接登录"}, 400)
                        return
                if "email" not in cols:
                    try:
                        c.execute("ALTER TABLE subscriptions ADD COLUMN email TEXT DEFAULT ''")
                    except Exception:
                        pass
                c.execute(
                    """
                    INSERT INTO subscriptions
                        (token, name, username, password, email, enabled, remark, user_uuid, traffic_limit_bytes, traffic_used_bytes, expire_time, max_devices)
                    VALUES (?, ?, ?, ?, ?, 1, ?, ?, ?, 0, ?, ?)
                    """,
                    (new_tok, username, username, hash_user_password(password), email, "自助注册", new_uuid, limit_bytes, expire_time, max_devices),
                )
                new_sub_id = c.lastrowid
                conn.commit()

            get_active_user_uuids(force_refresh=True)
            device_key = extract_portal_device_key(self, body=body, query=query)
            check_and_register_portal_device(new_sub_id, device_key, client_ip=client_ip)
            user_info, user_nodes = get_user_portal_payload(new_tok, domain=self.get_req_domain(), proto=self.get_req_proto())
            self._send_json({"ok": True, "token": new_tok, "user": user_info, "nodes": user_nodes})
            return

        # Public User Self-Service Reset Subscription Endpoint (invalidates old token & UUID)
        if path in ["/api/user/reset-sub", "/api/node-mgr/user/reset-sub"]:
            token = str(body.get("token") or query.get("token", [""])[0] or "").strip()
            if not token:
                self._send_json({"ok": False, "error": "缺少订阅 Token"}, 400)
                return
            device_key = extract_portal_device_key(self, body=body, query=query)
            client_ip = self.get_client_ip() or ""
            is_adm = check_admin_auth(self)

            conn = sqlite3.connect(NODES_DB)
            c = conn.cursor()
            c.execute("SELECT id, name, enabled, COALESCE(max_devices, 0) FROM subscriptions WHERE token = ?", (token,))
            row = c.fetchone()
            if not row:
                conn.close()
                self._send_json({"ok": False, "error": "无效的订阅凭证，请重新登录后重试"}, 404)
                return
            uid, uname, en, max_dev = int(row[0]), (row[1] or "default"), bool(row[2]), max(0, int(row[3] or 0))
            if not en:
                conn.close()
                self._send_json({"ok": False, "error": "当前订阅已被禁用，无法自行重置"}, 403)
                return

            if not is_adm and max_dev > 0:
                dev_res = check_and_register_portal_device(uid, device_key, client_ip=client_ip)
                if not dev_res.get("allowed"):
                    conn.close()
                    self._send_json({
                        "ok": False,
                        "error": dev_res.get("error") or "已达最大同时登录设备上限",
                    }, 403)
                    return

            new_tok = secrets.token_hex(16)
            new_uuid = str(uuid.uuid4())
            c.execute("UPDATE subscriptions SET token = ?, user_uuid = ? WHERE id = ?", (new_tok, new_uuid, uid))
            if uname == "default":
                c.execute("UPDATE nodes SET uuid_or_passwd = ? WHERE is_external = 0", (new_uuid,))
            conn.commit()
            conn.close()

            get_active_user_uuids(force_refresh=True)
            clear_user_devices(uid)
            if not is_adm and max_dev > 0:
                check_and_register_portal_device(uid, device_key, client_ip=client_ip)

            user_info, user_nodes = get_user_portal_payload(new_tok, domain=self.get_req_domain(), proto=self.get_req_proto())
            self._send_json({
                "ok": True,
                "token": new_tok,
                "user_uuid": new_uuid,
                "user": user_info,
                "nodes": user_nodes,
            })
            return

        # Public User Portal Logout Endpoint (frees device slot immediately)
        if path in ["/api/user/logout", "/api/node-mgr/user/logout"]:
            token = str(body.get("token") or query.get("token", [""])[0] or "").strip()
            device_key = extract_portal_device_key(self, body=body, query=query)
            released = release_portal_device(token, device_key)
            self._send_json({"ok": True, "released": released})
            return

        # Save subscription rules
        
        # Notifications API endpoints
        if path in ["/api/notifications/channels/save", "/api/node-mgr/notifications/channels/save"]:
            ch_id = body.get("id")
            ch_type = body.get("type", "telegram")
            name = body.get("name", "Telegram 机器人")
            enabled = 1 if body.get("enabled", True) else 0
            config = json.dumps(body.get("config", {}))

            try:
                conn = sqlite3.connect(NODES_DB)
                c = conn.cursor()
                if not ch_id:
                    c.execute("SELECT id FROM notification_channels WHERE type = ? LIMIT 1", (ch_type,))
                    row = c.fetchone()
                    if row:
                        ch_id = row[0]

                if ch_id:
                    c.execute("UPDATE notification_channels SET type=?, name=?, enabled=?, config=?, updated_at=CURRENT_TIMESTAMP WHERE id=?",
                              (ch_type, name, enabled, config, ch_id))
                else:
                    c.execute("INSERT INTO notification_channels (type, name, enabled, config) VALUES (?, ?, ?, ?)",
                              (ch_type, name, enabled, config))
                conn.commit()
                conn.close()
                self._send_json({"ok": True})
            except Exception as e:
                self._send_json({"ok": False, "error": str(e)}, 500)
            return

        if path in ["/api/notifications/channels/toggle", "/api/node-mgr/notifications/channels/toggle"]:
            ch_id = body.get("id")
            conn = sqlite3.connect(NODES_DB)
            c = conn.cursor()
            c.execute("UPDATE notification_channels SET enabled = (1 - enabled), updated_at=CURRENT_TIMESTAMP WHERE id = ?", (ch_id,))
            conn.commit()
            conn.close()
            self._send_json({"ok": True})
            return

        if path in [
            "/api/notifications/rules",
            "/api/node-mgr/notifications/rules",
            "/api/notifications/rules/toggle",
            "/api/node-mgr/notifications/rules/toggle",
            "/api/notifications/rules/config",
            "/api/node-mgr/notifications/rules/config"
        ]:
            rule_key = body.get("rule_key")
            conn = sqlite3.connect(NODES_DB)
            c = conn.cursor()
            if "enabled" in body:
                enabled = 1 if body.get("enabled", True) else 0
                c.execute("UPDATE notification_rules SET enabled=?, updated_at=CURRENT_TIMESTAMP WHERE rule_key=?", (enabled, rule_key))
            if "config" in body:
                cfg = json.dumps(body.get("config", {}))
                c.execute("UPDATE notification_rules SET config=?, updated_at=CURRENT_TIMESTAMP WHERE rule_key=?", (cfg, rule_key))
            conn.commit()
            conn.close()
            self._send_json({"ok": True})
            return

        if path in ["/api/notifications/test", "/api/node-mgr/notifications/test"]:
            title = body.get("title", "⚡ 通知通道即时测试")
            message = body.get("message", "这是一条由 Komari 节点管理后台发送的即时测试通知！\n\n各项智能告警规则正在全天候守护您的节点与服务器。")
            level = body.get("level", "info")
            rule_key = body.get("rule_key", "manual_test")
            res = dispatch_notification(title, message, level=level, rule_key=rule_key)
            self._send_json(res)
            return

        if path in ["/api/notifications/logs/clear", "/api/node-mgr/notifications/logs/clear"]:
            conn = sqlite3.connect(NODES_DB)
            c = conn.cursor()
            c.execute("DELETE FROM notification_logs")
            conn.commit()
            conn.close()
            self._send_json({"ok": True})
            return

        if path in ["/api/sub/title", "/api/node-mgr/sub/title"]:
            title = str(body.get("sub_title") or "").strip()
            if not title:
                self._send_json({"ok": False, "error": "订阅标题不能为空"}, 400)
                return
            conn = sqlite3.connect(NODES_DB)
            c = conn.cursor()
            c.execute("UPDATE subscription_rules SET sub_title = ? WHERE id = 1", (title,))
            conn.commit()
            conn.close()
            self._send_json({"ok": True, "sub_title": title, "msg": f"客户端订阅名称已成功保存为：{title}"})
            return

        if path in ["/api/sub/rules", "/api/node-mgr/sub/rules"]:
            direct_bt = 1 if body.get("direct_bt", True) else 0
            direct_cn = 1 if body.get("direct_cn", True) else 0
            direct_lan = 1 if body.get("direct_lan", True) else 0
            block_ads = 1 if body.get("block_ads", False) else 0
            enable_auto_group = 1 if body.get("enable_auto_group", True) else 0
            split_dns = 1 if body.get("split_dns", True) else 0
            final_match = body.get("final_match") or "PROXY"
            custom_rules = body.get("custom_rules", "")
            proxy_ai = 1 if body.get("proxy_ai", True) else 0
            proxy_tg = 1 if body.get("proxy_tg", False) else 0
            proxy_media = 1 if body.get("proxy_media", False) else 0
            proxy_dev = 1 if body.get("proxy_dev", False) else 0
            direct_games = 1 if body.get("direct_games", False) else 0
            target_ai = body.get("target_ai") or "🤖 AI服务 (排除香港)"
            target_tg = body.get("target_tg") or "PROXY"
            target_media = body.get("target_media") or "PROXY"
            target_dev = body.get("target_dev") or "PROXY"
            target_games = body.get("target_games") or "DIRECT"
            rule_profile = body.get("rule_profile") or "classic"
            if rule_profile not in ("classic", "myclash_full", "myclash_lite"):
                rule_profile = "classic"
            myclash_options_json = json.dumps(parse_myclash_options(body.get("myclash_options")), ensure_ascii=False)
            intranet_mode = 1 if body.get("intranet_mode", False) else 0
            raw_idns = re.sub(r"[\r\n\"'<>\\`]", "", str(body.get("intranet_dns") or "").strip())[:128]

            conn = sqlite3.connect(NODES_DB)
            c = conn.cursor()
            for col, ctype in [
                ("split_dns", "INTEGER DEFAULT 1"),
                ("rule_profile", "TEXT DEFAULT 'classic'"),
                ("myclash_options", "TEXT DEFAULT '{}'"),
                ("intranet_mode", "INTEGER DEFAULT 0"),
                ("intranet_dns", "TEXT DEFAULT ''"),
            ]:
                try:
                    c.execute(f"ALTER TABLE subscription_rules ADD COLUMN {col} {ctype}")
                except Exception:
                    pass
            if "sub_title" in body:
                st = str(body.get("sub_title") or "").strip()
                if st:
                    c.execute("UPDATE subscription_rules SET sub_title = ? WHERE id = 1", (st,))
            c.execute("""
                UPDATE subscription_rules
                SET direct_bt=?, direct_cn=?, direct_lan=?, block_ads=?, enable_auto_group=?,
                    final_match=?, custom_rules=?, proxy_ai=?, proxy_tg=?, proxy_media=?,
                    proxy_dev=?, direct_games=?, target_ai=?, target_tg=?, target_media=?,
                    target_dev=?, target_games=?, split_dns=?, rule_profile=?, myclash_options=?,
                    intranet_mode=?, intranet_dns=?, updated_at=CURRENT_TIMESTAMP
                WHERE id = 1
            """, (direct_bt, direct_cn, direct_lan, block_ads, enable_auto_group,
                  final_match, custom_rules, proxy_ai, proxy_tg, proxy_media,
                  proxy_dev, direct_games, target_ai, target_tg, target_media,
                  target_dev, target_games, split_dns, rule_profile, myclash_options_json,
                  intranet_mode, raw_idns))
            conn.commit()
            conn.close()
            self._send_json({"ok": True, "rule_profile": rule_profile, "msg": "分流与DNS规则已保存生效"})
            return

        if path in ["/api/sub/rules/fix-dangling", "/api/node-mgr/sub/rules/fix-dangling"]:
            fallback = body.get("fallback", "PROXY")
            res = fix_all_dangling_rules(fallback)
            self._send_json({"ok": True, "fixed_count": res["fixed"], "msg": f"已将 {res['fixed']} 条失效规则安全修复为 {fallback}"})
            return

        # Reset traffic baselines (calibrate to current)
        if path == "/api/traffic/reset" or path == "/api/node-mgr/traffic/reset":
            target_uuid = body.get("uuid", "")
            metrics_by_uuid = {}
            if os.path.exists(METRICS_DB):
                try:
                    conn_m = sqlite3.connect(METRICS_DB)
                    c_m = conn_m.cursor()
                    c_m.execute("""
                        SELECT s.entity_id, s.metric_name, r.last_val
                        FROM metric_series s
                        JOIN metric_rollups r ON s.id = r.series_id
                        WHERE s.metric_name IN ('net.total.up', 'net.total.down')
                        ORDER BY r.bucket_milli DESC
                    """)
                    for eid, mname, val in c_m.fetchall():
                        if eid not in metrics_by_uuid:
                            metrics_by_uuid[eid] = {}
                        if mname not in metrics_by_uuid[eid]:
                            metrics_by_uuid[eid][mname] = val
                    conn_m.close()
                except Exception:
                    pass

            conn_b = sqlite3.connect(NODES_DB)
            if target_uuid == "all" or not target_uuid:
                for eid, vals in metrics_by_uuid.items():
                    conn_b.execute("INSERT OR REPLACE INTO server_traffic_baselines (uuid, baseline_up, baseline_down) VALUES (?, ?, ?)",
                                   (eid, int(vals.get('net.total.up', 0)), int(vals.get('net.total.down', 0))))
            else:
                vals = metrics_by_uuid.get(target_uuid, {})
                conn_b.execute("INSERT OR REPLACE INTO server_traffic_baselines (uuid, baseline_up, baseline_down) VALUES (?, ?, ?)",
                               (target_uuid, int(vals.get('net.total.up', 0)), int(vals.get('net.total.down', 0))))
            conn_b.commit()
            conn_b.close()
            reset_period_nic_month(target_uuid or "all")
            invalidate_stats_cache()
            self._send_json({"ok": True, "msg": "流量统计已重置归零"})
            return

        # Calibrate recorded node proxy traffic for a specific server
        if path in ["/api/traffic/calibrate", "/api/node-mgr/traffic/calibrate"]:
            target_uuid = str(body.get("uuid") or "").strip()
            if not target_uuid:
                self._send_json({"ok": False, "error": "缺少服务器 UUID"}, 400)
                return
            try:
                if body.get("traffic_bytes") is not None:
                    target_bytes = int(body.get("traffic_bytes"))
                elif body.get("traffic_gb") is not None:
                    target_bytes = int(round(float(body.get("traffic_gb")) * (1024 ** 3)))
                else:
                    self._send_json({"ok": False, "error": "请提供 traffic_gb 或 traffic_bytes 参数"}, 400)
                    return
            except (TypeError, ValueError):
                self._send_json({"ok": False, "error": "流量数值格式无效"}, 400)
                return

            if target_bytes < 0:
                self._send_json({"ok": False, "error": "流量不能为负数"}, 400)
                return

            try:
                calibrated = calibrate_server_node_traffic(target_uuid, target_bytes)
                gb_display = round(calibrated / (1024 ** 3), 2)
                self._send_json({
                    "ok": True,
                    "uuid": target_uuid,
                    "traffic_used_bytes": calibrated,
                    "msg": f"节点流量已校准为 {gb_display} GB"
                })
            except Exception as e:
                self._send_json({"ok": False, "error": f"校准失败: {e}"}, 500)
            return

        # Import external nodes
        if path == "/api/nodes/import" or path == "/api/node-mgr/nodes/import":
            raw_text = body.get("content", "")
            lines = [l.strip() for l in raw_text.splitlines() if l.strip()]
            imported_count = 0
            conn = sqlite3.connect(NODES_DB)
            c = conn.cursor()
            for line in lines:
                parsed_node = parse_proxy_link(line)
                if parsed_node:
                    # Check duplicate name, auto-suffix (2), (3)... if duplicate
                    candidate_name = parsed_node["name"]
                    idx = 2
                    while True:
                        c.execute("SELECT id FROM nodes WHERE LOWER(TRIM(name)) = LOWER(?)", (candidate_name,))
                        if not c.fetchone():
                            break
                        candidate_name = f"{parsed_node['name']} ({idx})"
                        idx += 1
                    parsed_node["name"] = candidate_name

                    c.execute('''
                        INSERT INTO nodes (server_uuid, server_name, server_ip, name, protocol, port,
                                          uuid_or_passwd, sni, public_key, private_key, short_id, flow, ws_path, raw_link, is_external, enabled)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1)
                    ''', (
                        parsed_node["server_uuid"], parsed_node["server_name"], parsed_node["server_ip"], parsed_node["name"],
                        parsed_node["protocol"], parsed_node["port"], parsed_node["uuid_or_passwd"], parsed_node["sni"],
                        parsed_node["public_key"], parsed_node["private_key"], parsed_node["short_id"], parsed_node["flow"],
                        parsed_node["ws_path"], parsed_node["raw_link"], parsed_node["is_external"]
                    ))
                    imported_count += 1
            conn.commit()
            conn.close()
            self._send_json({"ok": True, "count": imported_count})
            return

        if path == "/api/sub/reset" or path == "/api/node-mgr/sub/reset":
            new_token = secrets.token_hex(16)
            new_uuid = str(uuid.uuid4())
            conn = sqlite3.connect(NODES_DB)
            c = conn.cursor()
            c.execute("SELECT id FROM subscriptions WHERE name = 'default' ORDER BY id ASC LIMIT 1")
            r_def = c.fetchone()
            if not r_def:
                c.execute("SELECT id FROM subscriptions ORDER BY id ASC LIMIT 1")
                r_def = c.fetchone()
            target_uid = r_def[0] if r_def else None
            if target_uid is not None:
                c.execute("UPDATE subscriptions SET token = ?, user_uuid = ? WHERE id = ?", (new_token, new_uuid, target_uid))
            else:
                c.execute("INSERT INTO subscriptions (token, name, user_uuid) VALUES (?, 'default', ?)", (new_token, new_uuid))
                target_uid = c.lastrowid
            # Also rotate the default uuid_or_passwd on all self-hosted nodes
            c.execute("UPDATE nodes SET uuid_or_passwd = ? WHERE is_external = 0", (new_uuid,))
            conn.commit()
            conn.close()
            if target_uid:
                clear_user_devices(target_uid)
            get_active_user_uuids(force_refresh=True)
            rules_cfg = get_subscription_rules()
            base_title = rules_cfg.get("sub_title") or "Komari Pro 优质节点"
            frag = f"#{urllib.parse.quote(base_title)}"
            req_dom = self.get_req_domain()
            req_proto = self.get_req_proto()
            new_sub_url = f"{req_proto}://{req_dom}/sub/{new_token}{frag}"
            self._send_json({"ok": True, "token": new_token, "user_uuid": new_uuid, "sub_url": new_sub_url, "profile_title": base_title})
            return

        # User subscriptions management endpoints
        if path in ["/api/sub/users/create", "/api/node-mgr/sub/users/create"]:
            name = str(body.get("name") or "").strip()
            username = str(body.get("username") or "").strip() or name
            password = str(body.get("password") or "").strip() or secrets.token_hex(4)
            remark = str(body.get("remark") or "").strip()
            if not username:
                self._send_json({"ok": False, "error": "用户名或账号不能为空"}, 400)
                return
            if not re.match(r'^[a-zA-Z0-9_]+$', username):
                self._send_json({"ok": False, "error": "用户名只能由英文字母和数字组成（不支持中文及特殊符号）"}, 400)
                return
            if not name:
                name = username

            traffic_limit_gb = float(body.get("traffic_limit_gb") or 0)
            limit_bytes = int(traffic_limit_gb * (1024**3)) if traffic_limit_gb > 0 else 0
            expire_time = str(body.get("expire_time") or "").strip()
            try:
                max_devices = max(0, min(9999, int(body.get("max_devices") or 0)))
            except (TypeError, ValueError):
                max_devices = 0
            new_tok = secrets.token_hex(16)
            new_uuid = str(uuid.uuid4())
            conn = sqlite3.connect(NODES_DB)
            c = conn.cursor()
            c.execute("PRAGMA table_info(subscriptions)")
            cols = [r[1] for r in c.fetchall()]

            # Check duplicate username
            if 'username' in cols:
                c.execute("SELECT id FROM subscriptions WHERE LOWER(username) = LOWER(?) LIMIT 1", (username,))
                if c.fetchone():
                    conn.close()
                    self._send_json({"ok": False, "error": f"用户名 '{username}' 已存在，请更换"}, 400)
                    return

            if 'username' in cols and 'password' in cols:
                c.execute("INSERT INTO subscriptions (token, name, username, password, enabled, remark, user_uuid, traffic_limit_bytes, traffic_used_bytes, expire_time, max_devices) VALUES (?, ?, ?, ?, 1, ?, ?, ?, 0, ?, ?)",
                          (new_tok, name, username, hash_user_password(password), remark, new_uuid, limit_bytes, expire_time, max_devices))
            else:
                c.execute("INSERT INTO subscriptions (token, name, enabled, remark, user_uuid, traffic_limit_bytes, traffic_used_bytes, expire_time, max_devices) VALUES (?, ?, 1, ?, ?, ?, 0, ?, ?)",
                          (new_tok, name, remark, new_uuid, limit_bytes, expire_time, max_devices))
            new_id = c.lastrowid
            conn.commit()
            conn.close()
            get_active_user_uuids(force_refresh=True)
            rules_cfg = get_subscription_rules()
            base_title = rules_cfg.get("sub_title") or "Komari Pro 优质节点"
            p_title = f"{base_title} - {name}" if (name and name != "default") else base_title
            frag = f"#{urllib.parse.quote(p_title)}"
            req_dom = self.get_req_domain()
            req_proto = self.get_req_proto()
            self._send_json({
                "user": {
                    "id": new_id,
                    "name": name,
                    "username": username,
                    "password": password,
                    "password_set": True,
                    "token": new_tok,
                    "enabled": True,
                    "remark": remark,
                    "user_uuid": new_uuid,
                    "max_devices": max_devices,
                    "is_online": False,
                    "online_devices": 0,
                    "online_proxy_devices": 0,
                    "online_portal_devices": 0,
                    "last_seen": 0,
                    "last_seen_ago": None,
                    "last_seen_ip": "",
                    "last_seen_server": "",
                    "last_seen_server_name": "",
                    "active_devices": [],
                    "traffic_limit_bytes": limit_bytes,
                    "traffic_limit_gb": traffic_limit_gb,
                    "traffic_used_bytes": 0,
                    "expire_time": expire_time,
                    "profile_title": p_title,
                    "sub_url": f"{req_proto}://{req_dom}/sub/{new_tok}{frag}",
                    "portal_url": f"{req_proto}://{req_dom}/user?token={new_tok}"
                },
                "ok": True
            })
            return

        if path in ["/api/sub/users/edit", "/api/node-mgr/sub/users/edit"]:
            uid = body.get("id")
            if not uid:
                self._send_json({"ok": False, "error": "缺少用户 ID"}, 400)
                return
            name = str(body.get("name") or "").strip()
            username = str(body.get("username") or "").strip() or name
            if not username:
                self._send_json({"ok": False, "error": "用户名或账号不能为空"}, 400)
                return
            if not re.match(r'^[a-zA-Z0-9_]+$', username):
                self._send_json({"ok": False, "error": "用户名只能由英文字母和数字组成（不支持中文及特殊符号）"}, 400)
                return
            if not name:
                name = username

            password = str(body.get("password") or "").strip()
            remark = str(body.get("remark") or "").strip()
            traffic_limit_gb = float(body.get("traffic_limit_gb") or 0)
            limit_bytes = int(traffic_limit_gb * (1024**3)) if traffic_limit_gb > 0 else 0
            expire_time = str(body.get("expire_time") or "").strip()
            traffic_used_gb = body.get("traffic_used_gb")
            has_max_devices = ("max_devices" in body and body.get("max_devices") is not None)
            try:
                max_devices = max(0, min(9999, int(body.get("max_devices") or 0))) if has_max_devices else None
            except (TypeError, ValueError):
                max_devices = 0

            conn = sqlite3.connect(NODES_DB)
            c = conn.cursor()
            c.execute("PRAGMA table_info(subscriptions)")
            cols = [r[1] for r in c.fetchall()]
            has_creds = ('username' in cols and 'password' in cols)

            # Check duplicate username for other users
            if has_creds:
                c.execute("SELECT id FROM subscriptions WHERE LOWER(username) = LOWER(?) AND id != ? LIMIT 1", (username, uid))
                if c.fetchone():
                    conn.close()
                    self._send_json({"ok": False, "error": f"用户名 '{username}' 已被其他用户占用"}, 400)
                    return

            if has_creds:
                if password:
                    hashed_user_pwd = hash_user_password(password)
                    if traffic_used_gb is not None:
                        used_bytes = int(float(traffic_used_gb) * (1024**3))
                        c.execute("UPDATE subscriptions SET name=?, username=?, password=?, remark=?, traffic_limit_bytes=?, traffic_used_bytes=?, expire_time=? WHERE id=?",
                                  (name, username, hashed_user_pwd, remark, limit_bytes, used_bytes, expire_time, uid))
                    else:
                        c.execute("UPDATE subscriptions SET name=?, username=?, password=?, remark=?, traffic_limit_bytes=?, expire_time=? WHERE id=?",
                                  (name, username, hashed_user_pwd, remark, limit_bytes, expire_time, uid))
                else:
                    if traffic_used_gb is not None:
                        used_bytes = int(float(traffic_used_gb) * (1024**3))
                        c.execute("UPDATE subscriptions SET name=?, username=?, remark=?, traffic_limit_bytes=?, traffic_used_bytes=?, expire_time=? WHERE id=?",
                                  (name, username, remark, limit_bytes, used_bytes, expire_time, uid))
                    else:
                        c.execute("UPDATE subscriptions SET name=?, username=?, remark=?, traffic_limit_bytes=?, expire_time=? WHERE id=?",
                                  (name, username, remark, limit_bytes, expire_time, uid))
            else:
                if traffic_used_gb is not None:
                    used_bytes = int(float(traffic_used_gb) * (1024**3))
                    c.execute("UPDATE subscriptions SET name=?, remark=?, traffic_limit_bytes=?, traffic_used_bytes=?, expire_time=? WHERE id=?",
                              (name, remark, limit_bytes, used_bytes, expire_time, uid))
                else:
                    c.execute("UPDATE subscriptions SET name=?, remark=?, traffic_limit_bytes=?, expire_time=? WHERE id=?",
                              (name, remark, limit_bytes, expire_time, uid))
            if max_devices is not None:
                c.execute("UPDATE subscriptions SET max_devices = ? WHERE id = ?", (max_devices, uid))
                if max_devices > 0:
                    c.execute(
                        """
                        SELECT id FROM user_device_sessions
                        WHERE sub_id = ? AND device_type = 'portal'
                        ORDER BY created_at ASC, id ASC
                        """,
                        (uid,),
                    )
                    p_ids = [r[0] for r in c.fetchall()]
                    if len(p_ids) > max_devices:
                        trim_ids = p_ids[max_devices:]
                        c.executemany("DELETE FROM user_device_sessions WHERE id = ?", [(x,) for x in trim_ids])
            conn.commit()
            conn.close()
            get_active_user_uuids(force_refresh=True)
            self._send_json({"ok": True})
            return

        if path in ["/api/sub/users/reset-traffic", "/api/node-mgr/sub/users/reset-traffic"]:
            uid = body.get("id")
            token = body.get("token")
            conn = sqlite3.connect(NODES_DB)
            c = conn.cursor()
            if uid:
                c.execute("UPDATE subscriptions SET traffic_used_bytes = 0 WHERE id = ?", (uid,))
            elif token:
                c.execute("UPDATE subscriptions SET traffic_used_bytes = 0 WHERE token = ?", (token,))
            conn.commit()
            conn.close()
            get_active_user_uuids(force_refresh=True)
            self._send_json({"ok": True})
            return

        if path in ["/api/sub/users/add-traffic", "/api/node-mgr/sub/users/add-traffic"]:
            uid = body.get("id")
            token = body.get("token")
            gb = float(body.get("gb") or 0)
            bytes_to_add = int(gb * (1024**3)) if gb else int(body.get("bytes") or 0)
            conn = sqlite3.connect(NODES_DB)
            c = conn.cursor()
            if uid:
                c.execute("UPDATE subscriptions SET traffic_used_bytes = traffic_used_bytes + ? WHERE id = ?", (bytes_to_add, uid))
            elif token:
                c.execute("UPDATE subscriptions SET traffic_used_bytes = traffic_used_bytes + ? WHERE token = ?", (bytes_to_add, token))
            conn.commit()
            conn.close()
            get_active_user_uuids(force_refresh=True)
            self._send_json({"ok": True})
            return

        if path in ["/api/sub/users/reset", "/api/node-mgr/sub/users/reset"]:
            uid = body.get("id")
            token = body.get("token")
            new_tok = secrets.token_hex(16)
            new_uuid = str(uuid.uuid4())
            conn = sqlite3.connect(NODES_DB)
            c = conn.cursor()
            if uid is not None:
                c.execute("SELECT id, name FROM subscriptions WHERE id = ?", (uid,))
            elif token:
                c.execute("SELECT id, name FROM subscriptions WHERE token = ?", (token,))
            else:
                c.execute("SELECT id, name FROM subscriptions ORDER BY id ASC LIMIT 1")
            row = c.fetchone()
            if not row:
                conn.close()
                self._send_json({"ok": False, "error": "用户订阅不存在"}, 404)
                return
            target_uid, uname = int(row[0]), (row[1] or "default")
            c.execute("UPDATE subscriptions SET token = ?, user_uuid = ? WHERE id = ?", (new_tok, new_uuid, target_uid))
            if uname == "default":
                c.execute("UPDATE nodes SET uuid_or_passwd = ? WHERE is_external = 0", (new_uuid,))
            conn.commit()
            conn.close()
            clear_user_devices(target_uid)
            get_active_user_uuids(force_refresh=True)
            rules_cfg = get_subscription_rules()
            base_title = rules_cfg.get("sub_title") or "Komari Pro 优质节点"
            p_title = f"{base_title} - {uname}" if (uname and uname != "default") else base_title
            frag = f"#{urllib.parse.quote(p_title)}"
            req_dom = self.get_req_domain()
            req_proto = self.get_req_proto()
            self._send_json({"ok": True, "token": new_tok, "user_uuid": new_uuid, "sub_url": f"{req_proto}://{req_dom}/sub/{new_tok}{frag}", "profile_title": p_title})
            return

        if path in ["/api/sub/users/toggle", "/api/node-mgr/sub/users/toggle"]:
            uid = body.get("id")
            enabled = 1 if body.get("enabled", True) else 0
            conn = sqlite3.connect(NODES_DB)
            c = conn.cursor()
            c.execute("UPDATE subscriptions SET enabled = ? WHERE id = ?", (enabled, uid))
            conn.commit()
            conn.close()
            get_active_user_uuids(force_refresh=True)
            self._send_json({"ok": True})
            return

        if path in ["/api/sub/users/kick-devices", "/api/node-mgr/sub/users/kick-devices"]:
            uid = body.get("id")
            if not uid:
                self._send_json({"ok": False, "error": "缺少用户 ID"}, 400)
                return
            removed = clear_user_devices(uid)
            self._send_json({"ok": True, "cleared": removed, "msg": "已清空该用户在线设备记录，并将在 2 秒内踢断现存代理连接"})
            return

        if path in ["/api/sub/users/delete", "/api/node-mgr/sub/users/delete"]:
            uid = body.get("id")
            if uid:
                clear_user_devices(uid)
            conn = sqlite3.connect(NODES_DB)
            c = conn.cursor()
            c.execute("DELETE FROM subscriptions WHERE id = ?", (uid,))
            conn.commit()
            conn.close()
            get_active_user_uuids(force_refresh=True)
            self._send_json({"ok": True})
            return

        if path in ["/api/security/unblock-ip", "/api/node-mgr/security/unblock-ip"]:
            target_ip = str(body.get("ip") or query.get("ip", [""])[0] or "").strip()
            if not target_ip:
                self._send_json({"ok": False, "error": "missing ip"}, 400)
                return
            unblock_ip(target_ip)
            self._send_json({"ok": True, "message": f"IP {target_ip} 已成功从防火墙解封并允许连接", "blocked_ips": get_blocked_ips_list()})
            return

        if path in ["/api/servers/add", "/api/node-mgr/servers/add"]:
            name = str(body.get("name") or "New Server").strip()
            custom_ip = str(body.get("custom_ip") or body.get("ip") or "").strip()
            custom_ipv6 = str(body.get("custom_ipv6") or body.get("ipv6") or "").strip()
            # If this IP was previously blocked, unblock it immediately so the re-added server connects smoothly
            if custom_ip:
                unblock_ip(custom_ip)
            if custom_ipv6:
                unblock_ip(custom_ipv6)
            new_uuid = str(uuid.uuid4())
            new_token = secrets.token_hex(16)
            now_iso = datetime.now(timezone.utc).isoformat()
            if os.path.exists(KOMARI_DB):
                conn_k = sqlite3.connect(KOMARI_DB)
                c_k = conn_k.cursor()
                c_k.execute("INSERT INTO clients (uuid, token, name, created_at, updated_at, ipv4, ipv6) VALUES (?, ?, ?, ?, ?, ?, ?)",
                            (new_uuid, new_token, name, now_iso, now_iso, custom_ip, custom_ipv6))
                conn_k.commit()
                conn_k.close()
                try:
                    sync_ping_tasks_all_clients()
                except Exception:
                    pass
            if (custom_ip or custom_ipv6) and os.path.exists(NODES_DB):
                conn_r = sqlite3.connect(NODES_DB)
                c_r = conn_r.cursor()
                c_r.execute("CREATE TABLE IF NOT EXISTS server_realm_configs (uuid TEXT PRIMARY KEY, has_realm INTEGER DEFAULT 0, custom_ip TEXT DEFAULT '', is_landing INTEGER DEFAULT 0, custom_ipv6 TEXT DEFAULT '', updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP)")
                try:
                    c_r.execute("ALTER TABLE server_realm_configs ADD COLUMN custom_ipv6 TEXT DEFAULT ''")
                except Exception:
                    pass
                c_r.execute("INSERT OR REPLACE INTO server_realm_configs (uuid, has_realm, custom_ip, is_landing, custom_ipv6, updated_at) VALUES (?, 0, ?, 0, ?, CURRENT_TIMESTAMP)", (new_uuid, custom_ip, custom_ipv6))
                conn_r.commit()
                conn_r.close()
            ip_flag = f" --ip {custom_ip}" if custom_ip else ""
            ipv6_flag = f" --ipv6 {custom_ipv6}" if custom_ipv6 else ""
            invalidate_stats_cache()
            install_cmd = f"wget -qO- https://{DOMAIN}/install-node.sh | sudo bash -s -- -e https://{DOMAIN} -t {new_token}{ip_flag}{ipv6_flag}"
            self._send_json({"ok": True, "uuid": new_uuid, "token": new_token, "name": name, "custom_ip": custom_ip, "custom_ipv6": custom_ipv6, "install_cmd": install_cmd})
            return

        if path in ["/api/servers/edit", "/api/node-mgr/servers/edit"]:
            suuid = body.get("uuid")
            if not suuid or not os.path.exists(KOMARI_DB):
                self._send_json({"ok": False, "error": "invalid params"}, 400)
                return

            if body.get("billing_cycle") == -1 or body.get("billing_cycle") == "-1":
                try:
                    p_val = float(body.get("price", 0))
                    if p_val == 0.0:
                        body["price"] = -1.0
                except:
                    body["price"] = -1.0

            fields = []
            vals = []
            allowed = [
                ("name", str), ("price", float), ("billing_cycle", int),
                ("currency", str), ("auto_renewal", int), ("expired_at", str),
                ("traffic_limit", int), ("traffic_limit_type", str),
                ("group", str), ("tags", str), ("hidden", int),
                ("weight", int), ("remark", str), ("public_remark", str)
            ]
            for f_name, f_type in allowed:
                if f_name in body:
                    val = body[f_name]
                    if val is not None and f_name in ["auto_renewal", "hidden"]:
                        val = 1 if val else 0
                    elif val is not None and f_type == float:
                        try: val = float(val)
                        except: val = 0.0
                    elif val is not None and f_type == int:
                        try: val = int(val)
                        except: val = 0
                    fields.append(f"`{f_name}` = ?")
                    vals.append(val)

            fields.append("`updated_at` = ?")
            vals.append(datetime.now().isoformat())
            vals.append(suuid)

            conn_k = sqlite3.connect(KOMARI_DB)
            c_k = conn_k.cursor()
            c_k.execute(f"UPDATE clients SET {', '.join(fields)} WHERE uuid = ?", vals)
            conn_k.commit()
            conn_k.close()

            if "name" in body and body["name"]:
                conn_n = sqlite3.connect(NODES_DB)
                c_n = conn_n.cursor()
                c_n.execute("UPDATE nodes SET server_name = ? WHERE server_uuid = ?", (body["name"], suuid))
                conn_n.commit()
                conn_n.close()

            if "has_realm" in body or "custom_ip" in body or "is_landing" in body:
                conn_r = sqlite3.connect(NODES_DB)
                c_r = conn_r.cursor()
                c_r.execute("CREATE TABLE IF NOT EXISTS server_realm_configs (uuid TEXT PRIMARY KEY, has_realm INTEGER DEFAULT 0, custom_ip TEXT DEFAULT '', is_landing INTEGER DEFAULT 0, updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP)")
                try:
                    c_r.execute("ALTER TABLE server_realm_configs ADD COLUMN custom_ip TEXT DEFAULT ''")
                except Exception:
                    pass
                try:
                    c_r.execute("ALTER TABLE server_realm_configs ADD COLUMN is_landing INTEGER DEFAULT 0")
                except Exception:
                    pass
                c_r.execute("SELECT has_realm, custom_ip, is_landing FROM server_realm_configs WHERE uuid = ?", (suuid,))
                row_r = c_r.fetchone()
                cur_hr = row_r[0] if row_r else 0
                cur_cip = row_r[1] if row_r and len(row_r) > 1 else ''
                cur_land = row_r[2] if row_r and len(row_r) > 2 else 0
                new_hr = (1 if body["has_realm"] else 0) if "has_realm" in body else cur_hr
                new_cip = str(body["custom_ip"]).strip() if "custom_ip" in body else cur_cip
                new_land = (1 if body["is_landing"] else 0) if "is_landing" in body else cur_land
                c_r.execute("INSERT OR REPLACE INTO server_realm_configs (uuid, has_realm, custom_ip, is_landing, updated_at) VALUES (?, ?, ?, ?, CURRENT_TIMESTAMP)", (suuid, new_hr, new_cip, new_land))
                conn_r.commit()
                conn_r.close()
                if "custom_ip" in body and new_cip:
                    unblock_ip(new_cip)
                    if os.path.exists(KOMARI_DB):
                        conn_k = sqlite3.connect(KOMARI_DB)
                        c_k = conn_k.cursor()
                        c_k.execute("UPDATE clients SET ipv4 = ? WHERE uuid = ?", (new_cip, suuid))
                        conn_k.commit()
                        conn_k.close()
                    conn_n = sqlite3.connect(NODES_DB)
                    c_n = conn_n.cursor()
                    c_n.execute("UPDATE nodes SET server_ip = ? WHERE server_uuid = ?", (new_cip, suuid))
                    conn_n.commit()
                    conn_n.close()
                _stats_cache["ts"] = 0

            self._send_json({"ok": True})
            return

        if path in ["/api/servers/delete", "/api/node-mgr/servers/delete"]:
            suuid = body.get("uuid") or body.get("id")
            if not suuid:
                self._send_json({"ok": False, "error": "缺少服务器 UUID"}, 400)
                return
            deleted_nodes_count = delete_server_fully(suuid)
            invalidate_stats_cache()
            self._send_json({"ok": True, "deleted_nodes": deleted_nodes_count, "message": "服务器已彻底删除"})
            return

        if path in ["/api/servers/ssh/save", "/api/node-mgr/servers/ssh/save"]:
            suuid = str(body.get("server_uuid") or body.get("uuid") or "").strip()
            if not suuid:
                self._send_json({"ok": False, "error": "缺少服务器 UUID"}, 400)
                return
            if os.path.exists(KOMARI_DB):
                servers = get_servers()
                if not any(s.get("uuid") == suuid for s in servers):
                    self._send_json({"ok": False, "error": "目标服务器不存在"}, 404)
                    return
            host = str(body.get("host") or "").strip()
            if host and body.get("unblock_host", True):
                try:
                    unblock_ip(host)
                except Exception:
                    pass
            ok, meta, err = ssh_ops.save_ssh_credentials(
                server_uuid=suuid,
                host=host,
                port=body.get("port", 22),
                username=body.get("username", "root"),
                auth_type=body.get("auth_type", "password"),
                secret=body.get("secret", ""),
                auto_repair=body.get("auto_repair") if "auto_repair" in body else None,
                passphrase=body.get("passphrase") if "passphrase" in body else None,
            )
            if not ok:
                self._send_json({"ok": False, "error": err or "保存 SSH 凭据失败"}, 400)
                return
            self._send_json({"ok": True, "ssh": meta, "message": "SSH 凭据已加密保存"})
            return

        if path in ["/api/servers/ssh/auto-repair", "/api/node-mgr/servers/ssh/auto-repair"]:
            suuid = str(body.get("server_uuid") or body.get("uuid") or "").strip()
            if not suuid:
                self._send_json({"ok": False, "error": "缺少服务器 UUID"}, 400)
                return
            enabled = bool(body.get("enabled", False))
            ok, meta, err = ssh_ops.set_ssh_auto_repair(suuid, enabled)
            if not ok:
                self._send_json({"ok": False, "error": err or "更新自动修复开关失败"}, 400)
                return
            try:
                with _db_conn(NODES_DB) as conn_s:
                    conn_s.execute(
                        "INSERT OR REPLACE INTO notification_states (state_key, state_val, updated_at) VALUES (?, '0', CURRENT_TIMESTAMP)",
                        (f"repair_err_streak:{suuid}",),
                    )
                    conn_s.commit()
            except Exception:
                pass
            self._send_json({"ok": True, "ssh": meta, "message": "已开启异常自动 SSH 修复" if enabled else "已关闭异常自动 SSH 修复"})
            return

        if path in ["/api/servers/ssh/clear", "/api/node-mgr/servers/ssh/clear"]:
            suuid = str(body.get("server_uuid") or body.get("uuid") or "").strip()
            if not suuid:
                self._send_json({"ok": False, "error": "缺少服务器 UUID"}, 400)
                return
            ssh_ops.clear_ssh_credentials(suuid)
            self._send_json({"ok": True, "message": "SSH 凭据已安全清除"})
            return

        if path in ["/api/servers/ssh/test", "/api/node-mgr/servers/ssh/test"]:
            suuid = str(body.get("server_uuid") or body.get("uuid") or "").strip() or None
            host = body.get("host")
            if host and body.get("unblock_host", True):
                try:
                    unblock_ip(str(host).strip())
                except Exception:
                    pass
            res = ssh_ops.test_ssh_connection(
                server_uuid=suuid,
                host=host,
                port=body.get("port") if body.get("port") not in (None, "") else None,
                username=body.get("username") if body.get("username") not in (None, "") else None,
                auth_type=body.get("auth_type") if body.get("auth_type") not in (None, "") else None,
                secret=body.get("secret"),
                passphrase=body.get("passphrase"),
            )
            self._send_json(res, 200 if res.get("ok") else 400)
            return

        if path in ["/api/servers/ssh/deploy", "/api/node-mgr/servers/ssh/deploy"]:
            suuid = str(body.get("server_uuid") or body.get("uuid") or "").strip()
            if not suuid:
                self._send_json({"ok": False, "error": "缺少服务器 UUID"}, 400)
                return
            matched = next((s for s in get_servers() if s.get("uuid") == suuid), None)
            if not matched or not matched.get("token"):
                self._send_json({"ok": False, "error": "找不到该服务器的有效对接 Token"}, 404)
                return
            custom_ip = str(body.get("custom_ip") or "").strip()
            custom_ipv6 = str(body.get("custom_ipv6") or "").strip()
            if not custom_ip and os.path.exists(NODES_DB):
                try:
                    with _db_conn(NODES_DB) as conn_r:
                        cr = conn_r.cursor()
                        cr.execute("SELECT custom_ip, custom_ipv6 FROM server_realm_configs WHERE uuid = ?", (suuid,))
                        rrow = cr.fetchone()
                        if rrow:
                            custom_ip = custom_ip or str(rrow[0] or "").strip()
                            custom_ipv6 = custom_ipv6 or str(rrow[1] or "").strip()
                except Exception:
                    pass
            endpoint = f"{self.get_req_proto()}://{self.get_req_domain()}"
            try:
                ok, deploy_id, err = ssh_ops.start_remote_deploy(
                    server_uuid=suuid,
                    endpoint=endpoint,
                    token=matched["token"],
                    custom_ip=custom_ip,
                    custom_ipv6=custom_ipv6,
                    skip_probe=bool(body.get("skip_probe", False)),
                    skip_singbox=bool(body.get("skip_singbox", False)),
                    with_realm=bool(body.get("with_realm", False)),
                    use_sudo=bool(body.get("use_sudo", True)),
                )
            except ValueError as ve:
                self._send_json({"ok": False, "error": str(ve)}, 400)
                return
            if not ok:
                self._send_json({"ok": False, "error": err or "启动远程部署失败"}, 400)
                return
            try:
                with _db_conn(NODES_DB) as conn_s:
                    conn_s.execute(
                        "INSERT OR REPLACE INTO notification_states (state_key, state_val, updated_at) VALUES (?, '0', CURRENT_TIMESTAMP)",
                        (f"repair_err_streak:{suuid}",),
                    )
                    conn_s.commit()
            except Exception:
                pass
            self._send_json({"ok": True, "deploy_id": deploy_id, "message": "已开始远程一键对接部署"})
            return

        if path in ["/api/ssh/open", "/api/node-mgr/ssh/open"]:
            suuid = str(body.get("server_uuid") or body.get("uuid") or "").strip()
            if not suuid:
                self._send_json({"ok": False, "error": "缺少服务器 UUID"}, 400)
                return
            ticket, err = ssh_ops.open_ws_ssh_ticket(
                server_uuid=suuid,
                cols=body.get("cols", 80),
                rows=body.get("rows", 24),
            )
            if not ticket:
                self._send_json({"ok": False, "error": err or "无法开启 Web SSH 控制台"}, 400)
                return
            self._send_json({"ok": True, "ticket": ticket, "ws_path": "/api/node-mgr/ssh/ws"})
            return

        if path in ["/api/ping-tasks/save", "/api/node-mgr/ping-tasks/save"]:
            tid = body.get("id")
            name = str(body.get("name", "")).strip()
            target = str(body.get("target", "")).strip()
            ttype = body.get("type", "tcp")
            interval = int(body.get("interval", 60))
            all_clients = 1 if body.get("all_clients", True) else 0
            clients_json = json.dumps(body.get("clients", []))
            weight = int(body.get("weight", 0))

            if not name or not target:
                self._send_json({"ok": False, "error": "任务名称和目标地址不能为空"}, 400)
                return

            conn_k = sqlite3.connect(KOMARI_DB)
            c_k = conn_k.cursor()
            if tid:
                c_k.execute("""
                    UPDATE ping_tasks SET name=?, target=?, type=?, interval=?, all_clients=?, clients=?, weight=? WHERE id=?
                """, (name, target, ttype, interval, all_clients, clients_json, weight, tid))
            else:
                c_k.execute("""
                    INSERT INTO ping_tasks (name, target, type, interval, all_clients, clients, weight)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                """, (name, target, ttype, interval, all_clients, clients_json, weight))
                tid = c_k.lastrowid
            conn_k.commit()
            conn_k.close()

            # Reload Komari PingTaskManager cleanly via RPC first; fall back to service restart only if RPC unavailable
            reloaded = reload_komari_ping_tasks_rpc([tid], request_cookie=self.headers.get("Cookie"))
            if not reloaded and os.path.exists("/etc/systemd/system/komari.service"):
                notifications._last_komari_restart_ts = time.time()
                def _restart_komari():
                    try:
                        notifications._last_komari_restart_ts = time.time()
                        subprocess.run(["systemctl", "restart", "komari"], timeout=5)
                    except Exception:
                        pass
                threading.Thread(target=_restart_komari, daemon=True).start()

            self._send_json({"ok": True, "id": tid, "reloaded": reloaded})
            return

        if path in ["/api/ping-tasks/delete", "/api/node-mgr/ping-tasks/delete"]:
            tid = body.get("id")
            if tid and os.path.exists(KOMARI_DB):
                conn_k = sqlite3.connect(KOMARI_DB)
                c_k = conn_k.cursor()
                c_k.execute("DELETE FROM ping_tasks WHERE id = ?", (tid,))
                conn_k.commit()
                conn_k.close()
                reload_komari_ping_tasks_rpc(request_cookie=self.headers.get("Cookie"))
                self._send_json({"ok": True})
                return
            self._send_json({"ok": False, "error": "缺少任务ID"}, 400)
            return

        if path in ["/api/ping-tasks/test", "/api/node-mgr/ping-tasks/test"]:
            target = body.get("target", "")
            if not target:
                self._send_json({"ok": False, "error": "缺少目标地址"}, 400)
                return
            host = target
            port = 80
            if ":" in target:
                parts = target.split(":")
                host = parts[0]
                try: port = int(parts[1])
                except: port = 80

            t0 = time.time()
            success = False
            latency_ms = None
            err = None
            try:
                family = socket.AF_INET6 if (":" in host or "[" in host) else socket.AF_INET
                s = socket.socket(family, socket.SOCK_STREAM)
                s.settimeout(2.5)
                s.connect((host.strip("[]"), port))
                latency_ms = round((time.time() - t0) * 1000, 1)
                success = True
                s.close()
            except Exception as e:
                err = str(e)

            self._send_json({"ok": success, "latency_ms": latency_ms, "error": err, "target": target})
            return

        if path in ["/api/system/configs", "/api/node-mgr/system/configs"]:
            if os.path.exists(KOMARI_DB):
                conn_k = sqlite3.connect(KOMARI_DB)
                c_k = conn_k.cursor()
                c_k.execute("CREATE TABLE IF NOT EXISTS configs (key TEXT PRIMARY KEY, value TEXT)")
                clear_smtp_pass = bool(body.get("smtp_pass_clear"))
                for k, v in body.items():
                    if k in ("smtp_pass_clear", "smtp_pass_set", "email_templates"):
                        continue
                    if k == "smtp_pass":
                        if not str(v or "") and not clear_smtp_pass:
                            continue
                        v = "" if clear_smtp_pass else str(v or "")
                    elif k == "panel_name":
                        v = str(v or "").strip()[:64] or "Komari Pro"
                    elif k == "panel_logo":
                        v = sanitize_panel_logo(v)
                    elif k == "register_email_template":
                        v = email_ops.sanitize_email_template_id(v)
                    elif k in ("registration_enabled", "register_require_email_verify", "register_captcha_enabled", "register_block_disposable_email"):
                        v = email_ops._as_bool(v, k != "registration_enabled")
                    elif k == "login_captcha_mode":
                        lm = str(v or "adaptive").strip().lower()
                        v = lm if lm in ("adaptive", "always", "off") else "adaptive"
                    elif k == "register_smtp_hourly_limit":
                        try:
                            v = max(0, min(10000, int(v or 0)))
                        except (TypeError, ValueError):
                            v = 50
                    elif k == "auth_lockout_minutes":
                        try:
                            v = max(1, min(1440, int(v or 15)))
                        except (TypeError, ValueError):
                            v = 15
                    elif k == "register_default_traffic_gb":
                        try:
                            v = max(0.0, float(v or 0))
                        except (TypeError, ValueError):
                            v = 5.0
                    elif k in ("register_default_expire_days", "register_default_max_devices"):
                        try:
                            v = max(0, int(v or 0))
                        except (TypeError, ValueError):
                            v = 0
                    elif k == "smtp_port":
                        try:
                            v = max(1, min(65535, int(v or 465)))
                        except (TypeError, ValueError):
                            v = 465
                    elif k == "smtp_security":
                        sec = str(v or "ssl").strip().lower()
                        v = sec if sec in ("ssl", "starttls", "none") else "ssl"
                    val_str = json.dumps(v)
                    c_k.execute("INSERT OR REPLACE INTO configs (key, value) VALUES (?, ?)", (k, val_str))
                conn_k.commit()
                conn_k.close()
            backup_ops.snapshot_on_config_change("system_configs")
            self._send_json({"ok": True})
            return

        if path in ["/api/system/test-email", "/api/node-mgr/system/test-email"]:
            to_email = str(body.get("to_email") or "").strip().lower()
            if not email_ops.is_valid_email(to_email):
                self._send_json({"ok": False, "error": "请输入有效的测试收件邮箱地址"}, 400)
                return
            saved_cfg = email_ops.get_registration_configs()
            smtp_cfg = {
                "smtp_host": str(body.get("smtp_host") if body.get("smtp_host") is not None else saved_cfg["smtp_host"]).strip(),
                "smtp_port": int(body.get("smtp_port") or saved_cfg["smtp_port"] or 465),
                "smtp_security": str(body.get("smtp_security") or saved_cfg["smtp_security"] or "ssl").strip().lower(),
                "smtp_user": str(body.get("smtp_user") if body.get("smtp_user") is not None else saved_cfg["smtp_user"]).strip(),
                "smtp_pass": str(body.get("smtp_pass") or "") or saved_cfg["smtp_pass"],
                "smtp_from_name": str(body.get("smtp_from_name") if body.get("smtp_from_name") is not None else saved_cfg["smtp_from_name"]).strip(),
            }
            if not smtp_cfg["smtp_from_name"]:
                smtp_cfg["smtp_from_name"] = get_panel_name()
            tid = email_ops.sanitize_email_template_id(body.get("template_id") or saved_cfg["register_email_template"])
            rendered = email_ops.render_verification_email(
                tid, "888888", panel_name=get_panel_name(), to_email=to_email, is_test=True
            )
            try:
                email_ops.send_smtp_email(smtp_cfg, to_email, rendered["subject"], rendered["html"], rendered["text"])
            except Exception as ex:
                self._send_json({"ok": False, "error": f"测试邮件发送失败: {ex}"}, 400)
                return
            self._send_json({"ok": True, "message": f"测试验证码邮件已发送至 {to_email}，请查收"})
            return

        # Theme Management & Market POST Endpoints
        if path in ["/api/theme/set", "/api/node-mgr/theme/set", "/api/theme/switch", "/api/node-mgr/theme/switch"]:
            target_theme = str(body.get("short") or body.get("theme") or "").strip()
            if not target_theme:
                self._send_json({"ok": False, "error": "主题标识不能为空"}, 400)
                return
            if os.path.exists(KOMARI_DB):
                conn_k = sqlite3.connect(KOMARI_DB)
                c_k = conn_k.cursor()
                c_k.execute("INSERT OR REPLACE INTO configs (key, value) VALUES ('theme', ?)", (json.dumps(target_theme),))
                conn_k.commit()
                conn_k.close()
            self._send_json({"ok": True, "active_theme": target_theme})
            return

        if path in ["/api/theme/delete", "/api/node-mgr/theme/delete"]:
            short = str(body.get("short") or "").strip()
            if not short or short in ["default", ""]:
                self._send_json({"ok": False, "error": "官方原生默认主题不可删除"}, 400)
                return
            short = re.sub(r"[^a-zA-Z0-9_-]", "", short)
            target_dir = os.path.join(THEME_DIR, short)
            if os.path.exists(target_dir):
                try:
                    shutil.rmtree(target_dir)
                except Exception as e:
                    self._send_json({"ok": False, "error": f"删除主题文件失败: {e}"}, 500)
                    return

            # If current active theme was deleted, reset to default
            if os.path.exists(KOMARI_DB):
                conn_k = sqlite3.connect(KOMARI_DB)
                c_k = conn_k.cursor()
                c_k.execute("SELECT value FROM configs WHERE key = 'theme'")
                row = c_k.fetchone()
                if row and row[0]:
                    try:
                        cur = json.loads(row[0])
                        if cur == short:
                            c_k.execute("INSERT OR REPLACE INTO configs (key, value) VALUES ('theme', ?)", (json.dumps("default"),))
                            conn_k.commit()
                    except Exception:
                        pass
                conn_k.close()
            self._send_json({"ok": True})
            return

        if path in ["/api/theme/import", "/api/node-mgr/theme/import"]:
            url = str(body.get("url") or "").strip()
            if not url:
                self._send_json({"ok": False, "error": "主题下载链接或 GitHub 仓库地址不能为空"}, 400)
                return
            try:
                real_url = resolve_theme_download_url(url)
                zip_bytes = safe_urlopen_public(
                    real_url,
                    headers={"User-Agent": "Komari-Theme-Manager/1.0 (+https://github.com/komari-monitor)"},
                    timeout=30,
                )
                theme_info = install_theme_from_zip_bytes(zip_bytes)
                self._send_json({"ok": True, "theme": theme_info})
            except ValueError as e:
                self._send_json({"ok": False, "error": str(e)}, 400)
            except Exception as e:
                self._send_json({"ok": False, "error": f"导入主题失败: {e}"}, 500)
            return

        if path in ["/api/theme/market/install", "/api/node-mgr/theme/market/install"]:
            download_url = str(body.get("download_url") or "").strip()
            short = str(body.get("short") or "").strip()
            if not download_url:
                self._send_json({"ok": False, "error": "缺少主题下载地址"}, 400)
                return
            try:
                zip_bytes = safe_urlopen_public(
                    download_url,
                    headers={"User-Agent": "Komari-Theme-Manager/1.0"},
                    timeout=35,
                )
                theme_info = install_theme_from_zip_bytes(zip_bytes, custom_short=short)
                self._send_json({"ok": True, "theme": theme_info})
            except ValueError as e:
                self._send_json({"ok": False, "error": str(e)}, 400)
            except Exception as e:
                self._send_json({"ok": False, "error": f"安装主题失败: {e}"}, 500)
            return

        if path in ["/api/theme/upload", "/api/node-mgr/theme/upload"]:
            data_b64 = str(body.get("data_base64") or body.get("data") or "").strip()
            if not data_b64:
                self._send_json({"ok": False, "error": "上传的主题文件数据为空"}, 400)
                return
            try:
                zip_bytes = base64.b64decode(data_b64)
                theme_info = install_theme_from_zip_bytes(zip_bytes)
                self._send_json({"ok": True, "theme": theme_info})
            except Exception as e:
                self._send_json({"ok": False, "error": f"解析并安装主题失败: {e}"}, 500)
            return

        if path in ["/api/theme/config", "/api/node-mgr/theme/config"]:
            target_theme = str(body.get("theme") or "LuminaPlus").strip()
            cfg_data = body.get("config")
            if cfg_data is None:
                self._send_json({"ok": False, "error": "配置内容不能为空"}, 400)
                return
            data_str = json.dumps(cfg_data, ensure_ascii=False)
            if os.path.exists(KOMARI_DB):
                conn_k = sqlite3.connect(KOMARI_DB)
                c_k = conn_k.cursor()
                c_k.execute("INSERT OR REPLACE INTO theme_configurations (short, data) VALUES (?, ?)", (target_theme, data_str))
                conn_k.commit()
                conn_k.close()
            backup_ops.snapshot_on_config_change("system_configs")
            self._send_json({"ok": True})
            return

        if path in ["/api/admin/password/change", "/api/node-mgr/admin/password/change"]:
            new_pwd = str(body.get("password") or "").strip()
            if not new_pwd:
                self._send_json({"ok": False, "error": "密码不能为空"}, 400)
                return
            if len(new_pwd) < 8:
                self._send_json({"ok": False, "error": "管理员密码长度不能少于 8 位"}, 400)
                return
            import hashlib, base64
            # SHA256 base64 hash
            hashed = base64.b64encode(hashlib.sha256(new_pwd.encode('utf-8')).digest()).decode('utf-8')
            if os.path.exists(KOMARI_DB):
                conn_k = sqlite3.connect(KOMARI_DB)
                c_k = conn_k.cursor()
                c_k.execute("UPDATE users SET passwd = ?, updated_at = ? WHERE username = 'admin' OR rowid = 1",
                            (hashed, datetime.now().isoformat()))
                try:
                    c_k.execute("DELETE FROM sessions")
                except Exception:
                    pass
                conn_k.commit()
                conn_k.close()
                try:
                    uid_row = get_komari_session_user_uuid(self)
                    if uid_row:
                        revoke_trusted_device(uid_row, revoke_all=True)
                except Exception:
                    pass
                self._send_json({"ok": True})
                return
            self._send_json({"ok": False, "error": "database not found"}, 500)
            return

        # Full Data Import endpoint
        if path in ["/api/data/import", "/api/node-mgr/data/import"]:
            def _import_val(v):
                if isinstance(v, str) and v.startswith("__b64__:"):
                    try:
                        return base64.b64decode(v[8:])
                    except Exception:
                        return v
                return v

            def _insert_whitelisted_rows(cursor, table, rows, skip_cols=()):
                if not isinstance(rows, list) or not rows:
                    return 0
                cursor.execute(f"PRAGMA table_info({table})")
                allowed_cols = {r[1] for r in cursor.fetchall() if re.match(r"^[a-zA-Z0-9_]+$", str(r[1]))} - set(skip_cols)
                count = 0
                for item in rows:
                    if not isinstance(item, dict):
                        continue
                    cols = [k for k in item.keys() if k in allowed_cols]
                    if not cols:
                        continue
                    placeholders = ",".join(["?"] * len(cols))
                    col_names = ",".join([f'"{c}"' for c in cols])
                    vals = [_import_val(item[k]) for k in cols]
                    cursor.execute(f'INSERT OR REPLACE INTO "{table}" ({col_names}) VALUES ({placeholders})', vals)
                    count += 1
                return count

            data = body
            imported_counts = {"servers": 0, "ping_tasks": 0, "nodes": 0, "subscriptions": 0}

            if "servers" in data and os.path.exists(KOMARI_DB):
                try:
                    k_conn = sqlite3.connect(KOMARI_DB)
                    k_c = k_conn.cursor()
                    imported_counts["servers"] = _insert_whitelisted_rows(k_c, "clients", data.get("servers", []))
                    imported_counts["ping_tasks"] = _insert_whitelisted_rows(k_c, "ping_tasks", data.get("ping_tasks", []))
                    k_conn.commit()
                    k_conn.close()
                except Exception as e:
                    print(f"Import komari.db error: {e}")

            if os.path.exists(NODES_DB):
                try:
                    n_conn = sqlite3.connect(NODES_DB)
                    n_c = n_conn.cursor()
                    imported_counts["nodes"] = _insert_whitelisted_rows(n_c, "nodes", data.get("nodes", []), skip_cols=("id",))
                    imported_counts["subscriptions"] = _insert_whitelisted_rows(n_c, "subscriptions", data.get("subscriptions", []), skip_cols=("id",))

                    rules = data.get("subscription_rules")
                    if isinstance(rules, dict):
                        n_c.execute("PRAGMA table_info(subscription_rules)")
                        allowed_rule_cols = {r[1] for r in n_c.fetchall() if re.match(r"^[a-zA-Z0-9_]+$", str(r[1]))} - {"id"}
                        cols = [k for k in rules.keys() if k in allowed_rule_cols]
                        if cols:
                            set_clause = ",".join([f'"{c}"=?' for c in cols])
                            vals = [_import_val(rules[k]) for k in cols]
                            n_c.execute(f"UPDATE subscription_rules SET {set_clause} WHERE id = 1", vals)

                    n_conn.commit()
                    n_conn.close()
                except Exception as e:
                    print(f"Import nodes.db error: {e}")

            invalidate_stats_cache()
            self._send_json({"ok": True, "imported": imported_counts, "msg": "数据已成功导入并恢复！"})
            return

        # System Hot Update endpoint
        if path in ["/api/system/hot-update", "/api/node-mgr/system/hot-update"]:
            def _async_hot_update():
                try:
                    time.sleep(0.5)
                    web_patch_dir = "/opt/komari/web-patch"
                    node_mgr_dir = "/opt/komari/node-mgr"
                    cmd = f"""
                    set -e
                    mkdir -p {web_patch_dir}/assets /opt/komari/data/plugin/node-manager/panel
                    
                    # 1. Update version.json & web assets
                    curl -fsSL https://raw.githubusercontent.com/{GITHUB_REPO}/main/version.json -o /opt/komari/version.json 2>/dev/null || true
                    curl -fsSL https://raw.githubusercontent.com/{GITHUB_REPO}/main/web-patch/assets/chunk-index-BfURcdSr.js -o {web_patch_dir}/assets/chunk-index-BfURcdSr.js
                    curl -fsSL https://raw.githubusercontent.com/{GITHUB_REPO}/main/web-patch/assets/chunk-_layout-KM9Ke-Y5.js -o {web_patch_dir}/assets/chunk-_layout-KM9Ke-Y5.js
                    curl -fsSL https://raw.githubusercontent.com/{GITHUB_REPO}/main/web-patch/assets/chunk-plugin_page-Xen4h3Tc.js -o {web_patch_dir}/assets/chunk-plugin_page-Xen4h3Tc.js
                    curl -fsSL https://raw.githubusercontent.com/{GITHUB_REPO}/main/web-patch/assets/komari-singbox-helper.js -o {web_patch_dir}/assets/komari-singbox-helper.js
                    mkdir -p /opt/komari/admin-spa /opt/komari/user-portal/assets
                    curl -fsSL https://raw.githubusercontent.com/{GITHUB_REPO}/main/admin-spa/index.html -o /opt/komari/admin-spa/index.html
                    curl -fsSL https://raw.githubusercontent.com/{GITHUB_REPO}/main/plugin/node-manager/panel/index.html -o /opt/komari/data/plugin/node-manager/panel/index.html
                    for xasset in admin-tailwind.min.css user-tailwind.min.css xterm.min.js xterm.min.css xterm-addon-fit.min.js; do
                        curl -fsSL "https://raw.githubusercontent.com/{GITHUB_REPO}/main/user-portal/assets/${{xasset}}" -o "/opt/komari/user-portal/assets/${{xasset}}" 2>/dev/null || true
                    done
                    curl -fsSL https://raw.githubusercontent.com/{GITHUB_REPO}/main/bin/hhub -o /usr/local/bin/hhub && chmod +x /usr/local/bin/hhub
                    mkdir -p /opt/komari/conf
                    curl -fsSL https://raw.githubusercontent.com/{GITHUB_REPO}/main/conf/cloudflare-realip.conf -o /opt/komari/conf/cloudflare-realip.conf 2>/dev/null || true
                    curl -fsSL https://raw.githubusercontent.com/{GITHUB_REPO}/main/conf/nginx-komari.conf -o /opt/komari/conf/nginx-komari.conf 2>/dev/null || true
                    if [ -d /etc/nginx/conf.d ] && [ -f /opt/komari/conf/cloudflare-realip.conf ]; then
                        cp -f /opt/komari/conf/cloudflare-realip.conf /etc/nginx/conf.d/cloudflare-realip.conf
                    fi
                    chmod 644 {web_patch_dir}/assets/*

                    # 1.5 Ensure SSH client & sshpass are available
                    if ! command -v ssh >/dev/null 2>&1 || ! command -v sshpass >/dev/null 2>&1; then
                        if command -v apt-get >/dev/null 2>&1; then
                            DEBIAN_FRONTEND=noninteractive apt-get update -y >/dev/null 2>&1 || true
                            DEBIAN_FRONTEND=noninteractive apt-get install -y openssh-client sshpass >/dev/null 2>&1 || true
                        elif command -v dnf >/dev/null 2>&1; then
                            dnf install -y openssh-clients sshpass >/dev/null 2>&1 || true
                        elif command -v yum >/dev/null 2>&1; then
                            yum install -y openssh-clients sshpass >/dev/null 2>&1 || true
                        elif command -v apk >/dev/null 2>&1; then
                            apk add openssh-client sshpass >/dev/null 2>&1 || true
                        fi
                    fi

                    # 2. Update backend modules safely with syntax validation
                    mkdir -p /tmp/node_mgr_upd
                    for mod_f in config.py themes.py sub_builder.py db_ops.py agent_script.py traffic.py server_ops.py notifications.py email_ops.py security_ops.py backup_ops.py maintenance_ops.py tsubasa_ops.py ssh_ops.py server.py; do
                        curl -fsSL "https://raw.githubusercontent.com/{GITHUB_REPO}/main/node-mgr/${{mod_f}}" -o "/tmp/node_mgr_upd/${{mod_f}}"
                    done
                    if python3 -m py_compile /tmp/node_mgr_upd/*.py >/dev/null 2>&1; then
                        cp /tmp/node_mgr_upd/*.py {node_mgr_dir}/
                        chmod +x {node_mgr_dir}/server.py
                        rm -rf /tmp/node_mgr_upd
                    fi

                    # 3. Ensure Nginx proxies WebSocket SSH cleanly and reload
                    python3 - <<'PY_NGINX'
import glob, os
ws_block = '''    # Node Manager Interactive WebSocket SSH
    location = /api/node-mgr/ssh/ws {{
        proxy_http_version 1.1;
        proxy_pass http://127.0.0.1:25775/api/ssh/ws;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_read_timeout 86400s;
        proxy_send_timeout 86400s;
        proxy_buffering off;
    }}

    location /api/node-mgr/'''
for path in glob.glob('/etc/nginx/sites-available/*.conf') + glob.glob('/etc/nginx/conf.d/*.conf'):
    if os.path.isfile(path):
        txt = open(path, 'r', encoding='utf-8', errors='ignore').read()
        new_txt = txt
        if 'proxy_pass http://127.0.0.1:25775' in new_txt and '/api/node-mgr/ssh/ws' not in new_txt and '    location /api/node-mgr/' in new_txt:
            new_txt = new_txt.replace('    location /api/node-mgr/', ws_block, 1)
        if 'listen 443 ssl;' in new_txt:
            new_txt = new_txt.replace('listen 443 ssl;', 'listen 443 ssl http2;')
        if 'listen [::]:443 ssl;' in new_txt:
            new_txt = new_txt.replace('listen [::]:443 ssl;', 'listen [::]:443 ssl http2;')
        if new_txt != txt:
            open(path, 'w', encoding='utf-8').write(new_txt)
PY_NGINX
                    nginx -s reload || systemctl reload nginx || true

                    # 4. Detached restart of komari-node-mgr
                    (sleep 1 && systemctl restart komari-node-mgr) &
                    """
                    subprocess.run(cmd, shell=True, check=True)
                    config.VERSION_CACHE["ts"] = 0
                except Exception as e:
                    print(f"Hot update failed: {e}")
            threading.Thread(target=_async_hot_update, daemon=True).start()
            self._send_json({"ok": True, "msg": "在线升级任务已在后台执行，服务与面板补丁将在 3 秒内平滑重载！", "current_version": APP_VERSION})
            return

        if path in ["/api/system/backup-now", "/api/node-mgr/system/backup-now"]:
            inc_metrics = body.get("include_metrics") if "include_metrics" in body else None
            enc_flag = body.get("encrypt") if "encrypt" in body else None
            res = backup_ops.run_full_backup_job(force=True, include_metrics=inc_metrics, encrypt=enc_flag)
            self._send_json(res)
            return

        if path in ["/api/system/backups/config", "/api/node-mgr/system/backups/config"]:
            backup_ops.save_backup_configs(body)
            self._send_json({"ok": True, "configs": backup_ops.get_public_backup_configs()})
            return

        if path in ["/api/system/backups/restore", "/api/node-mgr/system/backups/restore"]:
            res = backup_ops.restore_backup_archive(
                filename=body.get("file"),
                file_b64=body.get("file_b64"),
                uploaded_name=body.get("filename", ""),
                passphrase=body.get("passphrase", ""),
                restore_metrics=bool(body.get("restore_metrics", False)),
            )
            self._send_json(res, 200 if res.get("ok") else 400)
            return

        if path in ["/api/system/backups/delete", "/api/node-mgr/system/backups/delete"]:
            res = backup_ops.delete_backup_file(body.get("file"))
            self._send_json(res, 200 if res.get("ok") else 404)
            return

        if path in ["/api/system/maintenance/config", "/api/node-mgr/system/maintenance/config"]:
            cfg = maintenance_ops.save_maintenance_configs(body)
            self._send_json({"ok": True, "configs": cfg})
            return

        if path in ["/api/system/maintenance/run", "/api/node-mgr/system/maintenance/run"]:
            act = str(body.get("action") or "all").strip().lower()
            details = {}
            if act in ("integrity_check", "all"):
                details["integrity"] = maintenance_ops.run_sqlite_integrity_check(full=True)
            if act in ("vacuum_logs", "all"):
                details["vacuum"] = maintenance_ops.vacuum_system_logs(body.get("journal_max_mb"))
            if act in ("prune_db", "all"):
                details["prune"] = maintenance_ops.prune_stale_db_records(body.get("audit_retain_days"))
            status_now = maintenance_ops.get_maintenance_status(run_check=False)
            self._send_json({"ok": True, "action": act, "details": details, "status": status_now})
            return

        if path == "/api/nodes" or path == "/api/node-mgr/nodes":
            server_uuid = body.get("server_uuid", "")
            server_name = body.get("server_name", "")
            server_ip = body.get("server_ip", "")
            name = str(body.get("name") or "Node").strip()

            # Auto-resolve server name and IP from komari clients table if missing
            if server_uuid and (not server_ip or not server_name) and os.path.exists(KOMARI_DB):
                try:
                    conn_k = sqlite3.connect(KOMARI_DB)
                    c_k = conn_k.cursor()
                    c_k.execute("SELECT name, ipv4, ipv6 FROM clients WHERE uuid = ?", (server_uuid,))
                    crow = c_k.fetchone()
                    conn_k.close()
                    if crow:
                        if not server_name:
                            server_name = crow[0] or ""
                        if not server_ip:
                            if "[ipv6]" in name.lower():
                                server_ip = crow[2] if crow[2] and ":" in crow[2] else ""
                            else:
                                server_ip = crow[1] or crow[2] or ""
                except Exception as e:
                    print(f"Error resolving client info for new node: {e}")

            # Strict guard against creating an [IPv6] node without IPv6 address
            if "[ipv6]" in name.lower() and (not server_ip or ":" not in server_ip):
                self._send_json({"error": f"【{server_name or '该服务器'}】尚未检测到有效 IPv6 地址，已拒绝创建以防止回退到 IPv4！请先在服务器填入或指定 IPv6 地址。"}, 400)
                return

            # Duplicate name check
            conn_chk = sqlite3.connect(NODES_DB)
            c_chk = conn_chk.cursor()
            c_chk.execute("SELECT id FROM nodes WHERE LOWER(TRIM(name)) = LOWER(?)", (name,))
            dup = c_chk.fetchone()
            conn_chk.close()
            if dup:
                self._send_json({"error": f"已存在名为【{name}】的节点，请更换节点名称"}, 400)
                return

            protocol = body.get("protocol", "vless_reality")
            raw_port = body.get("port")
            if not raw_port or int(raw_port or 0) <= 0:
                port = get_random_free_port(server_uuid, 10000, 60000)
            else:
                port = int(raw_port)

            u = body.get("uuid_or_passwd") or str(uuid.uuid4())
            sni = body.get("sni") or "addons.mozilla.org"
            if protocol == "tsubasa":
                flow = tsubasa_ops._normalize_transport(body.get("flow") or body.get("tsubasa_transport"))
                ws_path = tsubasa_ops._normalize_camouflage(body.get("ws_path") or body.get("tsubasa_camo"))
            else:
                flow = body.get("flow", "xtls-rprx-vision") if protocol == "vless_reality" else ""
                ws_path = body.get("ws_path", "/vmess")
            
            pub_key = body.get("public_key", "")
            priv_key = body.get("private_key", "")
            short_id = body.get("short_id", "")

            # Realm Relay configuration
            is_relay = 1 if body.get("is_relay") else 0
            relay_server_uuid = str(body.get("relay_server_uuid") or "").strip()
            relay_server_name = str(body.get("relay_server_name") or "").strip()
            relay_server_ip = str(body.get("relay_server_ip") or "").strip()
            raw_relay_port = body.get("relay_port")
            if is_relay:
                if not raw_relay_port or int(raw_relay_port or 0) <= 0:
                    relay_port = get_random_free_port(relay_server_uuid, 10000, 60000)
                else:
                    relay_port = int(raw_relay_port)
            else:
                relay_port = port
            source_node_id = body.get("source_node_id")

            # Inherit existing credentials if source_node_id is provided or landing server already has a node on this port
            if is_relay:
                if source_node_id:
                    try:
                        conn_src = sqlite3.connect(NODES_DB)
                        c_src = conn_src.cursor()
                        c_src.execute("SELECT server_uuid, server_name, server_ip, port, protocol, uuid_or_passwd, public_key, private_key, short_id, sni, flow, ws_path FROM nodes WHERE id = ?", (source_node_id,))
                        src_row = c_src.fetchone()
                        conn_src.close()
                        if src_row:
                            if not server_uuid: server_uuid = src_row[0] or ""
                            if not server_name: server_name = src_row[1] or ""
                            if not server_ip: server_ip = src_row[2] or ""
                            if not port: port = src_row[3]
                            if src_row[4]: protocol = src_row[4]
                            if src_row[5]: u = src_row[5]
                            if src_row[6]: pub_key = src_row[6]
                            if src_row[7]: priv_key = src_row[7]
                            if src_row[8]: short_id = src_row[8]
                            if src_row[9]: sni = src_row[9]
                            if src_row[10]: flow = src_row[10]
                            if src_row[11]: ws_path = src_row[11]
                    except Exception as e:
                        print(f"Error inheriting from source_node_id: {e}")
                elif server_uuid and port:
                    try:
                        conn_land = sqlite3.connect(NODES_DB)
                        c_land = conn_land.cursor()
                        c_land.execute("SELECT uuid_or_passwd, public_key, private_key, short_id, sni, flow FROM nodes WHERE server_uuid = ? AND port = ? LIMIT 1", (server_uuid, port))
                        land_row = c_land.fetchone()
                        conn_land.close()
                        if land_row and land_row[0] and land_row[1] and land_row[2]:
                            u = land_row[0]
                            pub_key = land_row[1]
                            priv_key = land_row[2]
                            if land_row[3]:
                                short_id = land_row[3]
                            if land_row[4]:
                                sni = land_row[4]
                            if land_row[5]:
                                flow = land_row[5]
                    except Exception as e:
                        print(f"Error inheriting landing credentials: {e}")

            if protocol == "vless_reality" and (not pub_key or not priv_key):
                priv, pub = get_reality_keypair()
                priv_key, pub_key = priv, pub
                short_id = get_short_id()

            if is_relay and relay_server_uuid and (not relay_server_ip or not relay_server_name) and os.path.exists(KOMARI_DB):
                try:
                    conn_k = sqlite3.connect(KOMARI_DB)
                    c_k = conn_k.cursor()
                    c_k.execute("SELECT name, ipv4, ipv6 FROM clients WHERE uuid = ?", (relay_server_uuid,))
                    crow = c_k.fetchone()
                    conn_k.close()
                    if crow:
                        if not relay_server_name:
                            relay_server_name = crow[0] or ""
                        if not relay_server_ip:
                            relay_server_ip = crow[1] or crow[2] or ""
                except Exception as e:
                    print(f"Error resolving relay client info: {e}")
                
            # Strict Host Port Collision Guard (prevent direct and relay nodes from stealing each other's ports)
            conn_port = sqlite3.connect(NODES_DB)
            c_port = conn_port.cursor()
            if is_relay:
                chk_srv = relay_server_uuid
                chk_port = relay_port or port
                c_port.execute("""
                    SELECT name, is_relay FROM nodes 
                    WHERE enabled = 1 AND (
                        (server_uuid = ? AND is_relay = 0 AND port = ?) OR
                        (relay_server_uuid = ? AND is_relay = 1 AND (relay_port = ? OR port = ?))
                    ) LIMIT 1
                """, (chk_srv, chk_port, chk_srv, chk_port, chk_port))
                conflict = c_port.fetchone()
                if conflict:
                    conn_port.close()
                    node_type = "中转节点" if conflict[1] else "直连节点"
                    self._send_json({"error": f"端口冲突！主机【{relay_server_name or '目标主机'}】上的 {node_type}【{conflict[0]}】已占用端口 {chk_port}。同一台主机上端口严禁重复占用！"}, 400)
                    return
            else:
                chk_srv = server_uuid
                chk_port = port
                c_port.execute("""
                    SELECT name, is_relay FROM nodes 
                    WHERE enabled = 1 AND (
                        (server_uuid = ? AND is_relay = 0 AND port = ?) OR
                        (relay_server_uuid = ? AND is_relay = 1 AND (relay_port = ? OR port = ?))
                    ) LIMIT 1
                """, (chk_srv, chk_port, chk_srv, chk_port, chk_port))
                conflict = c_port.fetchone()
                if conflict:
                    conn_port.close()
                    node_type = "中转节点" if conflict[1] else "直连节点"
                    self._send_json({"error": f"端口冲突！主机【{server_name or '目标主机'}】上的 {node_type}【{conflict[0]}】已占用端口 {chk_port}。同一台主机上端口严禁重复占用！"}, 400)
                    return
            conn_port.close()

            is_landing = 1 if body.get("is_landing") else 0
            conn = sqlite3.connect(NODES_DB)
            c = conn.cursor()
            c.execute('''
                INSERT INTO nodes (server_uuid, server_name, server_ip, name, protocol, port,
                                  uuid_or_passwd, sni, public_key, private_key, short_id, flow, ws_path, raw_link, is_external, enabled,
                                  is_relay, relay_server_uuid, relay_server_name, relay_server_ip, relay_port, is_landing)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '', 0, 1, ?, ?, ?, ?, ?, ?)
            ''', (server_uuid, server_name, server_ip, name, protocol, port, u, sni, pub_key, priv_key, short_id, flow, ws_path,
                  is_relay, relay_server_uuid, relay_server_name, relay_server_ip, relay_port, is_landing))
            node_id = c.lastrowid
            conn.commit()
            conn.close()

            self._send_json({"ok": True, "id": node_id})
            return

        # Real-time port reachability probe endpoint (POST)
        if path in ["/api/nodes/check-port", "/api/node-mgr/nodes/check-port"]:
            ip = str(body.get("ip") or (query.get("ip", [""])[0] if isinstance(query.get("ip"), list) else "")).strip()
            port_str = body.get("port") or (query.get("port", [""])[0] if isinstance(query.get("port"), list) else "")
            server_uuid = str(body.get("server_uuid") or (query.get("server_uuid", [""])[0] if isinstance(query.get("server_uuid"), list) else "")).strip()

            if not ip and server_uuid:
                servers = get_servers()
                matched = next((s for s in servers if s.get("uuid") == server_uuid), None)
                if matched:
                    ip = matched.get("custom_ip") or matched.get("ipv4") or matched.get("ipv6") or ""

            if not ip:
                self._send_json({"ok": False, "reachable": False, "status": "no_ip", "message": "无法获取目标服务器 IP 地址"}, 400)
                return

            try:
                port = int(port_str)
            except Exception:
                self._send_json({"ok": False, "reachable": False, "status": "invalid_port", "message": "端口号无效 (必须为 1 - 65535)"}, 400)
                return

            res = check_ip_port_reachability(ip, port, timeout=2.0)
            self._send_json(res)
            return

        if path in ["/api/nodes/toggle", "/api/node-mgr/nodes/toggle"] or ((path.startswith("/api/nodes/") or path.startswith("/api/node-mgr/nodes/")) and path.endswith("/toggle")):
            if path.endswith("/toggle") and "/" in path.strip("/")[10:]:
                parts = path.strip("/").split("/")
                node_id = parts[-2]
                val = None
            else:
                node_id = body.get("id")
                val = body.get("enabled")
            conn = sqlite3.connect(NODES_DB)
            c = conn.cursor()
            if val is not None:
                c.execute("UPDATE nodes SET enabled = ? WHERE id = ?", (1 if val else 0, node_id))
            else:
                c.execute("UPDATE nodes SET enabled = (1 - enabled) WHERE id = ?", (node_id,))
            conn.commit()
            conn.close()
            self._send_json({"ok": True})
            return

        if path in ["/api/nodes/ipv6", "/api/node-mgr/nodes/ipv6"] or ((path.startswith("/api/nodes/") or path.startswith("/api/node-mgr/nodes/")) and path.endswith("/clone-ipv6")):
            if "clone-ipv6" in path:
                parts = path.strip("/").split("/")
                node_id = parts[-2]
            else:
                node_id = body.get("id")
            conn = sqlite3.connect(NODES_DB)
            c = conn.cursor()
            c.execute("SELECT * FROM nodes WHERE id = ?", (node_id,))
            cols = [d[0] for d in c.description]
            row = c.fetchone()
            if not row:
                conn.close()
                self._send_json({"error": "节点不存在"}, 404)
                return
            node = dict(zip(cols, row))
            conn.close()

            servers_data = get_servers_with_stats()
            servers = servers_data.get("servers", [])
            server = next((s for s in servers if s.get("uuid") == node.get("server_uuid")), None)
            
            provided_ipv6 = str(body.get("ipv6") or query.get("ipv6", [""])[0] if isinstance(query.get("ipv6"), list) else "").strip()
            server_ipv6 = str(server.get("ipv6") if server else "").strip()
            custom_ipv6 = str(server.get("custom_ipv6") if server else "").strip()
            ipv6 = provided_ipv6 or custom_ipv6 or server_ipv6

            if not ipv6 or ":" not in ipv6:
                self._send_json({"ok": False, "error": f"【{node.get('server_name') or '该服务器'}】尚未检测到有效 IPv6 地址，无法克隆 IPv6 节点！请在服务器设置中填入或通过部署指令指定 IPv6。"}, 400)
                return

            if provided_ipv6 and server:
                set_authoritative_server_ip(server.get("token") or server.get("uuid"), "", provided_ipv6)

            clone_name = node["name"] if "[IPv6]" in node["name"] else f"{node['name']} [IPv6]"

            # Check duplicate clone name
            conn_dup = sqlite3.connect(NODES_DB)
            c_dup = conn_dup.cursor()
            c_dup.execute("SELECT id FROM nodes WHERE LOWER(TRIM(name)) = LOWER(?)", (clone_name,))
            if c_dup.fetchone():
                conn_dup.close()
                self._send_json({"error": f"已存在名为【{clone_name}】的 IPv6 节点，无需重复创建"}, 400)
                return
            conn_dup.close()

            conn = sqlite3.connect(NODES_DB)
            c = conn.cursor()
            c.execute('''
                INSERT INTO nodes (server_uuid, server_name, server_ip, name, protocol, port,
                                  uuid_or_passwd, sni, public_key, private_key, short_id, flow, ws_path, raw_link, is_external, enabled)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '', 0, 1)
            ''', (node["server_uuid"], node["server_name"], ipv6, clone_name, node["protocol"], node["port"],
                  node["uuid_or_passwd"], node["sni"], node["public_key"], node["private_key"],
                  node["short_id"], node["flow"], node["ws_path"]))
            new_id = c.lastrowid
            conn.commit()
            conn.close()

            self._send_json({"ok": True, "id": new_id, "name": clone_name, "ipv6": ipv6})
            return

        if path in ["/api/nodes/edit", "/api/node-mgr/nodes/edit"]:
            node_id = body.get("id")
            if not node_id:
                self._send_json({"ok": False, "error": "缺少节点 ID"}, 400)
                return
            conn = sqlite3.connect(NODES_DB)
            c = conn.cursor()
            c.execute("SELECT id, name, server_ip, port, uuid_or_passwd, sni, public_key, short_id FROM nodes WHERE id = ?", (node_id,))
            row = c.fetchone()
            if not row:
                conn.close()
                self._send_json({"ok": False, "error": "节点不存在"}, 404)
                return

            name = str(body.get("name") or "").strip()
            if name:
                c.execute("SELECT id FROM nodes WHERE LOWER(TRIM(name)) = LOWER(?) AND id != ?", (name, node_id))
                if c.fetchone():
                    conn.close()
                    self._send_json({"ok": False, "error": f"已存在名为【{name}】的其他节点，请更换节点名称"}, 400)
                    return

            server_ip = str(body.get("server_ip") or "").strip()
            port = int(body.get("port") or 0)
            uuid_or_passwd = str(body.get("uuid_or_passwd") or "").strip()
            sni = str(body.get("sni") or "").strip()
            public_key = str(body.get("public_key") or "").strip()
            short_id = str(body.get("short_id") or "").strip()

            is_relay = body.get("is_relay")
            relay_server_uuid = str(body.get("relay_server_uuid") or "").strip()
            relay_server_name = str(body.get("relay_server_name") or "").strip()
            relay_server_ip = str(body.get("relay_server_ip") or "").strip()
            relay_port = int(body.get("relay_port") or 0)

            # Auto-resolve relay server if uuid provided
            if is_relay and relay_server_uuid and (not relay_server_ip or not relay_server_name) and os.path.exists(KOMARI_DB):
                try:
                    conn_k = sqlite3.connect(KOMARI_DB)
                    c_k = conn_k.cursor()
                    c_k.execute("SELECT name, ipv4, ipv6 FROM clients WHERE uuid = ?", (relay_server_uuid,))
                    crow = c_k.fetchone()
                    conn_k.close()
                    if crow:
                        if not relay_server_name:
                            relay_server_name = crow[0] or ""
                        if not relay_server_ip:
                            relay_server_ip = crow[1] or crow[2] or ""
                except Exception as e:
                    pass

            if is_relay is not None:
                is_relay_val = 1 if is_relay else 0
                c.execute("""
                    UPDATE nodes SET
                        name = coalesce(nullif(?, ''), name),
                        server_ip = coalesce(nullif(?, ''), server_ip),
                        port = case when ? > 0 then ? else port end,
                        uuid_or_passwd = coalesce(nullif(?, ''), uuid_or_passwd),
                        sni = ?,
                        public_key = ?,
                        short_id = ?,
                        is_relay = ?,
                        relay_server_uuid = coalesce(nullif(?, ''), relay_server_uuid),
                        relay_server_name = coalesce(nullif(?, ''), relay_server_name),
                        relay_server_ip = coalesce(nullif(?, ''), relay_server_ip),
                        relay_port = case when ? > 0 then ? else relay_port end
                    WHERE id = ?
                """, (name, server_ip, port, port, uuid_or_passwd, sni, public_key, short_id,
                      is_relay_val, relay_server_uuid, relay_server_name, relay_server_ip, relay_port, relay_port, node_id))
            else:
                c.execute("""
                    UPDATE nodes SET
                        name = coalesce(nullif(?, ''), name),
                        server_ip = coalesce(nullif(?, ''), server_ip),
                        port = case when ? > 0 then ? else port end,
                        uuid_or_passwd = coalesce(nullif(?, ''), uuid_or_passwd),
                        sni = ?,
                        public_key = ?,
                        short_id = ?,
                        relay_port = case when ? > 0 then ? else relay_port end
                    WHERE id = ?
                """, (name, server_ip, port, port, uuid_or_passwd, sni, public_key, short_id, relay_port, relay_port, node_id))
            conn.commit()
            conn.close()
            self._send_json({"ok": True, "message": "节点配置已更新"})
            return

        self._send_json({"error": "not found"}, 404)

    def do_DELETE(self):
        parsed = urlparse(self.path)
        path = parsed.path
        query = parse_qs(parsed.query)

        if not check_admin_auth(self):
            self._send_json({"ok": False, "error": "未授权访问：请先登录管理员账号或携带有效 Admin Token"}, 401)
            return

        if path.startswith("/api/servers/") or path.startswith("/api/node-mgr/servers/"):
            server_uuid = path.rstrip("/").split("/")[-1]
            deleted_nodes_count = delete_server_fully(server_uuid)
            self._send_json({"ok": True, "deleted_nodes": deleted_nodes_count, "message": "服务器已彻底删除"})
            return
        if path.startswith("/api/nodes/") or path.startswith("/api/node-mgr/nodes/"):
            node_id = path.rstrip("/").split("/")[-1]
            redirect_to = query.get("redirect_to", ["PROXY"])[0]

            conn = sqlite3.connect(NODES_DB)
            c = conn.cursor()
            c.execute("SELECT name FROM nodes WHERE id = ?", (node_id,))
            row = c.fetchone()
            node_name = row[0] if row else ""
            c.execute("DELETE FROM nodes WHERE id = ?", (node_id,))
            conn.commit()
            conn.close()

            redirected_count = 0
            if node_name:
                redirected_count = redirect_rules_for_node(node_name, redirect_to)

            self._send_json({"ok": True, "redirected_count": redirected_count, "redirected_to": redirect_to})
            return
        self._send_json({"error": "not found"}, 404)

def run_401_watchdog():
    while True:
        try:
            scan_nginx_agent_401_log()
        except Exception:
            pass
        time.sleep(60)


if __name__ == "__main__":
    load_blocked_ips_on_startup()
    threading.Thread(target=run_notification_engine, daemon=True).start()
    threading.Thread(target=run_traffic_collector, daemon=True).start()
    threading.Thread(target=run_401_watchdog, daemon=True).start()
    print(f"Starting Node Manager server on 127.0.0.1:{PORT} (ThreadingHTTPServer)...")
    server = ThreadingHTTPServer(("127.0.0.1", PORT), NodeMgrHandler)
    server.daemon_threads = True
    server.serve_forever()