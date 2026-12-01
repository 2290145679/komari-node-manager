"""Theme management, remote version check, and Telegram file helpers."""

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
import config
from config import APP_VERSION, CERT_DIR, DATA_DIR, GITHUB_REPO, THEME_DIR, VERSION_CACHE, _market_cache, _safe_join_under

def check_remote_version(force=False):
    global VERSION_CACHE
    now = time.time()
    if not force and VERSION_CACHE["data"] and (now - VERSION_CACHE["ts"] < 300):
        return VERSION_CACHE["data"]

    cache_bust = f"?_={int(now)}" if force else f"?_={int(now // 60)}"
    urls = [
        f"https://raw.githubusercontent.com/{GITHUB_REPO}/main/version.json{cache_bust}",
        f"https://ghfast.top/https://raw.githubusercontent.com/{GITHUB_REPO}/main/version.json{cache_bust}"
    ]
    remote_info = None
    for url in urls:
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "Komari-Node-Manager"})
            with urllib.request.urlopen(req, timeout=4) as resp:
                if resp.status == 200:
                    remote_info = json.loads(resp.read().decode('utf-8'))
                    break
        except Exception:
            continue

    if not remote_info:
        res = {
            "ok": True,
            "current_version": APP_VERSION,
            "latest_version": APP_VERSION,
            "has_update": False,
            "title": f"v{APP_VERSION}",
            "description": "当前已是最新版本",
            "release_date": datetime.now().strftime("%Y-%m-%d"),
            "changelog": [],
            "checked_at": datetime.now().isoformat()
        }
        return res

    latest_ver = str(remote_info.get("version") or APP_VERSION).strip()

    def parse_ver(v_str):
        parts = []
        for p in v_str.lstrip("v").split("."):
            try: parts.append(int(p))
            except: parts.append(0)
        while len(parts) < 3:
            parts.append(0)
        return parts

    has_update = (parse_ver(latest_ver) > parse_ver(APP_VERSION))

    res = {
        "ok": True,
        "current_version": APP_VERSION,
        "latest_version": latest_ver,
        "has_update": has_update,
        "title": remote_info.get("title") or f"v{latest_ver}",
        "description": remote_info.get("description", ""),
        "release_date": remote_info.get("release_date", ""),
        "changelog": remote_info.get("changelog", []),
        "checked_at": datetime.now().isoformat()
    }
    VERSION_CACHE["ts"] = now
    VERSION_CACHE["data"] = res
    return res


def send_file_to_telegram(bot_token, chat_id, file_path, caption=""):
    """Sends a document file (e.g. backup gzip) to Telegram chat via multipart/form-data without external libs"""
    if not bot_token or not chat_id or not os.path.exists(file_path):
        return False
    try:
        filename = os.path.basename(file_path)
        boundary = "----KomariBoundary" + secrets.token_hex(8)
        body = bytearray()

        def add_field(name, value):
            body.extend(f"--{boundary}\r\n".encode("utf-8"))
            body.extend(f'Content-Disposition: form-data; name="{name}"\r\n\r\n'.encode("utf-8"))
            body.extend(f"{value}\r\n".encode("utf-8"))

        add_field("chat_id", chat_id)
        if caption:
            add_field("caption", caption)

        body.extend(f"--{boundary}\r\n".encode("utf-8"))
        body.extend(f'Content-Disposition: form-data; name="document"; filename="{filename}"\r\n'.encode("utf-8"))
        body.extend(b"Content-Type: application/octet-stream\r\n\r\n")
        with open(file_path, "rb") as f:
            body.extend(f.read())
        body.extend(b"\r\n")
        body.extend(f"--{boundary}--\r\n".encode("utf-8"))

        url = f"https://api.telegram.org/bot{bot_token}/sendDocument"
        req = urllib.request.Request(url, data=bytes(body), headers={
            "Content-Type": f"multipart/form-data; boundary={boundary}"
        })
        with urllib.request.urlopen(req, timeout=30) as resp:
            return resp.status == 200
    except Exception as e:
        print(f"[TelegramBackup] Error sending file: {e}")
        return False


DEFAULT_THEME_PREVIEW_SVG = """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 800 450" width="800" height="450">
  <defs>
    <linearGradient id="bg" x1="0%" y1="0%" x2="100%" y2="100%">
      <stop offset="0%" stop-color="#3B82F6"/>
      <stop offset="50%" stop-color="#6366F1"/>
      <stop offset="100%" stop-color="#8B5CF6"/>
    </linearGradient>
    <linearGradient id="cardBg" x1="0%" y1="0%" x2="0%" y2="100%">
      <stop offset="0%" stop-color="rgba(255,255,255,0.22)"/>
      <stop offset="100%" stop-color="rgba(255,255,255,0.08)"/>
    </linearGradient>
  </defs>
  <rect width="800" height="450" fill="url(#bg)"/>
  <circle cx="100" cy="80" r="160" fill="rgba(255,255,255,0.06)" />
  <circle cx="720" cy="360" r="200" fill="rgba(0,0,0,0.12)" />
  <g transform="translate(60, 40)">
    <rect x="0" y="0" width="680" height="46" rx="14" fill="rgba(255,255,255,0.2)" stroke="rgba(255,255,255,0.25)" stroke-width="1" />
    <circle cx="26" cy="23" r="8" fill="#10B981" />
    <text x="46" y="29" font-family="-apple-system,BlinkMacSystemFont,Segoe UI,Roboto,sans-serif" font-size="16" font-weight="900" fill="#FFFFFF">Komari 官方原生大屏</text>
    <rect x="560" y="12" width="96" height="22" rx="11" fill="rgba(255,255,255,0.25)" />
    <text x="608" y="27" text-anchor="middle" font-family="sans-serif" font-size="11" font-weight="bold" fill="#FFFFFF">全网在线 9/9</text>
    <rect x="0" y="62" width="213" height="135" rx="16" fill="url(#cardBg)" stroke="rgba(255,255,255,0.25)" stroke-width="1" />
    <circle cx="24" cy="88" r="5" fill="#10B981" />
    <text x="38" y="92" font-family="sans-serif" font-size="13" font-weight="bold" fill="#FFFFFF">香港优化 BGP 01</text>
    <text x="24" y="112" font-family="sans-serif" font-size="11" fill="rgba(255,255,255,0.7)">CPU 28%  RAM 35%</text>
    <rect x="24" y="124" width="165" height="6" rx="3" fill="rgba(255,255,255,0.2)" />
    <rect x="24" y="124" width="55" height="6" rx="3" fill="#34D399" />
    <text x="24" y="152" font-family="monospace" font-size="11" fill="rgba(255,255,255,0.85)">↓ 18.5 MB/s ↑ 4.2 MB/s</text>
    <text x="24" y="172" font-family="sans-serif" font-size="10" fill="rgba(255,255,255,0.6)">连通率 100.0% · 32ms</text>
    <rect x="233" y="62" width="213" height="135" rx="16" fill="url(#cardBg)" stroke="rgba(255,255,255,0.25)" stroke-width="1" />
    <circle cx="257" cy="88" r="5" fill="#10B981" />
    <text x="271" y="92" font-family="sans-serif" font-size="13" font-weight="bold" fill="#FFFFFF">韩国首尔 ARM 02</text>
    <text x="257" y="112" font-family="sans-serif" font-size="11" fill="rgba(255,255,255,0.7)">CPU 14%  RAM 22%</text>
    <rect x="257" y="124" width="165" height="6" rx="3" fill="rgba(255,255,255,0.2)" />
    <rect x="257" y="124" width="40" height="6" rx="3" fill="#60A5FA" />
    <text x="257" y="152" font-family="monospace" font-size="11" fill="rgba(255,255,255,0.85)">↓ 32.1 MB/s ↑ 12.8 MB/s</text>
    <text x="257" y="172" font-family="sans-serif" font-size="10" fill="rgba(255,255,255,0.6)">连通率 100.0% · 48ms</text>
    <rect x="467" y="62" width="213" height="135" rx="16" fill="url(#cardBg)" stroke="rgba(255,255,255,0.25)" stroke-width="1" />
    <circle cx="491" cy="88" r="5" fill="#10B981" />
    <text x="505" y="92" font-family="sans-serif" font-size="13" font-weight="bold" fill="#FFFFFF">日本东京 专线 03</text>
    <text x="491" y="112" font-family="sans-serif" font-size="11" fill="rgba(255,255,255,0.7)">CPU 45%  RAM 50%</text>
    <rect x="491" y="124" width="165" height="6" rx="3" fill="rgba(255,255,255,0.2)" />
    <rect x="491" y="124" width="90" height="6" rx="3" fill="#FBBF24" />
    <text x="491" y="152" font-family="monospace" font-size="11" fill="rgba(255,255,255,0.85)">↓ 8.4 MB/s ↑ 2.1 MB/s</text>
    <text x="491" y="172" font-family="sans-serif" font-size="10" fill="rgba(255,255,255,0.6)">连通率 99.8% · 65ms</text>
    <rect x="0" y="215" width="680" height="145" rx="18" fill="url(#cardBg)" stroke="rgba(255,255,255,0.25)" stroke-width="1" />
    <text x="32" y="260" font-family="-apple-system,BlinkMacSystemFont,Segoe UI,Roboto,sans-serif" font-size="22" font-weight="900" fill="#FFFFFF">Komari 官方原生默认主题 (Classic Default)</text>
    <text x="32" y="292" font-family="sans-serif" font-size="13" fill="rgba(255,255,255,0.9)">极简架构 · 响应敏捷 · 原生高帧率探针实时监控</text>
    <rect x="32" y="312" width="100" height="26" rx="13" fill="#10B981" />
    <text x="82" y="329" text-anchor="middle" font-family="sans-serif" font-size="12" font-weight="bold" fill="#FFFFFF">✓ 官方内置</text>
  </g>
</svg>"""

def get_installed_themes_list(active_theme=""):
    installed = [
        {
            "short": "default",
            "name": "Komari 默认主题 (Default)",
            "description": "Komari 官方原生极简监控大屏，经典轻量",
            "version": "1.0.0",
            "author": "Komari 官方",
            "url": "https://github.com/komari-monitor/komari",
            "homepage": "https://github.com/komari-monitor/komari",
            "preview": "/api/node-mgr/theme/preview?theme=default",
            "preview_url": "/api/node-mgr/theme/preview?theme=default",
            "builtin": True,
            "is_builtin": True,
            "is_active": (active_theme in ["default", "", None])
        }
    ]
    if os.path.exists(THEME_DIR):
        for d in sorted(os.listdir(THEME_DIR)):
            dp = os.path.join(THEME_DIR, d)
            if os.path.isdir(dp):
                cfg_path = os.path.join(dp, "komari-theme.json")
                has_preview = os.path.exists(os.path.join(dp, "preview.png")) or os.path.exists(os.path.join(dp, "preview.webp")) or os.path.exists(os.path.join(dp, "preview.jpg"))
                preview_url = f"/api/node-mgr/theme/preview?theme={d}" if has_preview else ""
                tinfo = {
                    "short": d,
                    "name": d,
                    "version": "1.0.0",
                    "author": "未知",
                    "description": "",
                    "url": "",
                    "homepage": "",
                    "preview": preview_url,
                    "preview_url": preview_url,
                    "builtin": False,
                    "is_builtin": False,
                    "is_active": (d == active_theme)
                }
                if os.path.exists(cfg_path):
                    try:
                        with open(cfg_path, "r", encoding="utf-8") as f:
                            parsed = json.load(f)
                            tinfo.update(parsed)
                            tinfo["short"] = parsed.get("short") or d
                            if preview_url:
                                tinfo["preview"] = preview_url
                                tinfo["preview_url"] = preview_url
                            tinfo["builtin"] = False
                            tinfo["is_builtin"] = False
                            tinfo["homepage"] = tinfo.get("url") or tinfo.get("homepage") or ""
                            tinfo["is_active"] = (tinfo["short"] == active_theme or d == active_theme)
                    except Exception:
                        pass
                installed.append(tinfo)
    return installed

def validate_public_http_url(url):
    """Ensure URL is public http/https and does not resolve to private/loopback/link-local targets."""
    raw = str(url or "").strip()
    parsed = urllib.parse.urlparse(raw)
    if parsed.scheme.lower() not in ("http", "https") or not parsed.hostname:
        raise ValueError("仅支持有效的 http/https 公网链接")
    host = parsed.hostname.strip("[]")
    try:
        ip_obj = ipaddress.ip_address(host)
        addrs = [ip_obj]
    except ValueError:
        try:
            infos = socket.getaddrinfo(host, parsed.port or (443 if parsed.scheme == "https" else 80), type=socket.SOCK_STREAM)
        except OSError as e:
            raise ValueError(f"无法解析目标域名: {e}")
        addrs = []
        for info in infos:
            try:
                addrs.append(ipaddress.ip_address(info[4][0]))
            except ValueError:
                pass
    if not addrs:
        raise ValueError("无法解析目标主机地址")
    for ip_obj in addrs:
        if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local or ip_obj.is_reserved or ip_obj.is_multicast or ip_obj.is_unspecified:
            raise ValueError("禁止访问内网、回环或保留 IP 地址")
    return raw


class _SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        validate_public_http_url(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def safe_urlopen_public(url, headers=None, timeout=30, max_bytes=30 * 1024 * 1024):
    """Fetch public HTTP(S) resource with SSRF validation on initial and redirect targets."""
    safe_url = validate_public_http_url(url)
    opener = urllib.request.build_opener(_SafeRedirectHandler())
    req = urllib.request.Request(safe_url, headers=headers or {})
    with opener.open(req, timeout=timeout) as resp:
        chunks = []
        total = 0
        while True:
            chunk = resp.read(65536)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ValueError("远程文件体积超出安全上限")
            chunks.append(chunk)
        return b"".join(chunks)


def install_theme_from_zip_bytes(zip_bytes, custom_short=None):
    with zipfile.ZipFile(io.BytesIO(zip_bytes)) as z:
        infos = z.infolist()
        if len(infos) > 1000:
            raise ValueError("主题压缩包文件数量过多")

        manifest_path = None
        for item in infos:
            name = item.filename
            if name.endswith("komari-theme.json") and not name.startswith("__MACOSX"):
                manifest_path = name
                break
        
        if not manifest_path:
            raise ValueError("ZIP 压缩包中未检测到 komari-theme.json 配置文件，非标准 Komari 主题包")
        
        manifest_data = json.loads(z.read(manifest_path).decode("utf-8"))
        short = custom_short or manifest_data.get("short") or manifest_data.get("name")
        if not short:
            raise ValueError("主题配置中缺少 short 或 name 标识")
        
        short = re.sub(r"[^a-zA-Z0-9_-]", "", short)
        if not short:
            short = "theme_" + str(int(time.time()))
        
        target_dir = os.path.join(THEME_DIR, short)
        if os.path.exists(target_dir):
            shutil.rmtree(target_dir)
        os.makedirs(target_dir, exist_ok=True)
        
        prefix = os.path.dirname(manifest_path)
        if prefix:
            prefix += "/"
        
        total_uncompressed = 0
        max_uncompressed = 50 * 1024 * 1024
        for item in infos:
            if item.filename.startswith("__MACOSX"):
                continue
            if stat.S_ISLNK(item.external_attr >> 16):
                raise ValueError("主题压缩包禁止包含符号链接")
            if prefix and not item.filename.startswith(prefix):
                continue
            rel_path = item.filename[len(prefix):] if prefix else item.filename
            if not rel_path or rel_path.endswith("/"):
                continue
            dest_file = _safe_join_under(target_dir, rel_path)
            if not dest_file:
                raise ValueError(f"检测到非法压缩包路径 (Zip Slip): {rel_path}")
            total_uncompressed += max(0, int(item.file_size))
            if total_uncompressed > max_uncompressed:
                raise ValueError("主题压缩包解压后体积过大")
            os.makedirs(os.path.dirname(dest_file), exist_ok=True)
            with z.open(item) as src, open(dest_file, "wb") as dst:
                shutil.copyfileobj(src, dst)
        
        return {
            "short": short,
            "name": manifest_data.get("name", short),
            "version": manifest_data.get("version", "1.0.0"),
            "author": manifest_data.get("author", ""),
            "description": manifest_data.get("description", ""),
            "url": manifest_data.get("url", "")
        }

def resolve_theme_download_url(url):
    url = validate_public_http_url(url)
    if url.endswith(".zip"):
        return url
    
    gh_match = re.match(r"^https?://github\.com/([a-zA-Z0-9_-]+)/([a-zA-Z0-9_-]+)/?$", url)
    if gh_match:
        owner, repo = gh_match.groups()
        api_url = f"https://api.github.com/repos/{owner}/{repo}/releases/latest"
        try:
            req = urllib.request.Request(api_url, headers={"User-Agent": "Komari-Theme-Manager"})
            with urllib.request.urlopen(req, timeout=8) as resp:
                rel = json.loads(resp.read().decode())
                assets = rel.get("assets", [])
                for a in assets:
                    if a.get("browser_download_url", "").endswith(".zip"):
                        return validate_public_http_url(a["browser_download_url"])
        except Exception:
            pass
        return f"https://github.com/{owner}/{repo}/archive/refs/heads/main.zip"
    return url

def get_theme_market_catalog():
    global _market_cache
    now = time.time()
    if _market_cache["data"] and (now - _market_cache["ts"]) < 300:
        return _market_cache["data"]
    
    catalog_urls = [
        "https://raw.githubusercontent.com/komari-monitor/theme-market/main/v1.json",
        "https://cdn.jsdelivr.net/gh/komari-monitor/theme-market@main/v1.json"
    ]
    for curl in catalog_urls:
        try:
            req = urllib.request.Request(curl, headers={"User-Agent": "Komari-Theme-Manager"})
            with urllib.request.urlopen(req, timeout=10) as resp:
                data = json.loads(resp.read().decode())
                themes = data.get("themes", [])
                if themes:
                    _market_cache["ts"] = now
                    _market_cache["data"] = themes
                    return themes
        except Exception:
            continue
    return _market_cache.get("data", [])

