"""Server synchronization, TCP/TLS node probing, stats aggregation, and user portal payload."""

import os
import sys
import random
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
from urllib.parse import urlparse, parse_qs
import config
from config import (
    KOMARI_DB, METRICS_DB, NODES_DB,
    _basic_servers_cache, _db_conn, _node_latency_cache,
    _probe_inflight, _probe_inflight_lock, _stats_cache, _stats_cache_lock,
    _validate_ip_literal, format_bytes, invalidate_stats_cache, is_node_in_failover,
    parse_iso_or_ts,
)
from db_ops import get_subscription_rules, redirect_rules_for_node
from sub_builder import build_node_share_link


def reload_komari_ping_tasks_rpc(task_ids=None, request_cookie=None):
    """
    Notify Komari Go Core to reload PingTaskManager in-memory schedules without restarting komari.service.
    Uses either an API key from komari.db configs or a valid active admin session cookie via /api/rpc2.
    """
    if not os.path.exists(KOMARI_DB):
        return False
    try:
        headers = {"Content-Type": "application/json"}
        now_ts = time.time()
        conn_k = sqlite3.connect(KOMARI_DB)
        conn_k.row_factory = sqlite3.Row
        c_k = conn_k.cursor()

        auth_ok = False
        if request_cookie and "session_token=" in request_cookie:
            headers["Cookie"] = request_cookie
            auth_ok = True
        else:
            try:
                row_api = c_k.execute("SELECT value FROM configs WHERE key = 'api_key' LIMIT 1").fetchone()
                api_val = json.loads(row_api[0]) if row_api and row_api[0] else ""
                if isinstance(api_val, str) and api_val.strip():
                    headers["Authorization"] = f"Bearer {api_val.strip()}"
                    auth_ok = True
            except Exception:
                pass
            if not auth_ok:
                try:
                    for srow in c_k.execute("SELECT session, expires FROM sessions ORDER BY expires DESC LIMIT 10"):
                        exp_ts = parse_iso_or_ts(srow["expires"]) if srow["expires"] else 0
                        if not srow["expires"] or exp_ts > now_ts:
                            headers["Cookie"] = f"session_token={srow['session']}"
                            auth_ok = True
                            break
                except Exception:
                    pass

        if not auth_ok:
            conn_k.close()
            return False

        if task_ids:
            placeholders = ",".join("?" for _ in task_ids)
            rows = c_k.execute(f"SELECT id, name, clients, all_clients, type, target, interval, weight FROM ping_tasks WHERE id IN ({placeholders})", list(task_ids)).fetchall()
        else:
            rows = c_k.execute("SELECT id, name, clients, all_clients, type, target, interval, weight FROM ping_tasks ORDER BY id ASC LIMIT 1").fetchall()
        conn_k.close()

        if not rows:
            return False

        task_objs = []
        for r in rows:
            try:
                clients = json.loads(r["clients"]) if r["clients"] else []
            except Exception:
                clients = []
            task_objs.append({
                "id": int(r["id"]),
                "name": str(r["name"] or ""),
                "clients": clients if isinstance(clients, list) else [],
                "default_on": bool(r["all_clients"]),
                "type": str(r["type"] or "tcp"),
                "target": str(r["target"] or ""),
                "interval": int(r["interval"] or 60),
                "weight": int(r["weight"] or 0),
            })

        req = urllib.request.Request(
            "http://127.0.0.1:25774/api/rpc2",
            data=json.dumps({"jsonrpc": "2.0", "id": 1, "method": "admin:editPingTask", "params": {"tasks": task_objs}}).encode("utf-8"),
            headers=headers,
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=2.0) as resp:
            if resp.status == 200:
                res_obj = json.loads(resp.read().decode("utf-8"))
                return "error" not in res_obj
    except Exception:
        pass
    return False

def sync_ping_tasks_all_clients():
    """
    Ensure ping tasks stay completely in sync with Komari clients:
    1. Prune all dead server UUIDs (servers deleted from Komari clients table) from ALL ping tasks.
    2. For ping tasks with all_clients = 1, ensure all current valid client UUIDs are included.
    3. For IPv6 tasks (name or target contains v6/ipv6) with all_clients = 0:
       If their client list has become empty (because previously assigned servers were deleted),
       automatically bind them to currently existing servers that have public IPv6!
    """
    if not os.path.exists(KOMARI_DB):
        return 0
    try:
        conn_k = sqlite3.connect(KOMARI_DB)
        c_k = conn_k.cursor()
        c_k.execute("SELECT uuid, name, ipv4, ipv6 FROM clients")
        all_clients_rows = c_k.fetchall()
        all_uuids = set(r[0] for r in all_clients_rows if r[0])
        v6_uuids = [r[0] for r in all_clients_rows if r[0] and r[3] and ":" in str(r[3])]

        if not all_uuids:
            conn_k.close()
            return 0

        c_k.execute("SELECT id, name, target, clients, all_clients FROM ping_tasks")
        tasks = c_k.fetchall()
        updated_count = 0
        updated_tids = []
        for tid, tname, target, clients_json, all_clients in tasks:
            try:
                clist = json.loads(clients_json) if clients_json else []
            except Exception:
                clist = []

            # 1. Prune any dead UUIDs that no longer exist in clients table
            clean_list = [u for u in clist if u in all_uuids]

            # 2. For all_clients = 1: ensure all alive UUIDs are present
            if all_clients:
                clean_set = set(clean_list)
                for u in all_uuids:
                    if u not in clean_set:
                        clean_list.append(u)
                        clean_set.add(u)

            # 3. For IPv6 tasks with all_clients = 0 whose assigned servers are now all dead:
            # Auto-heal by assigning current live servers that have IPv6
            is_v6_task = bool(tname and ("v6" in tname.lower() or "ipv6" in tname.lower())) or bool(target and ("v6" in target.lower() or "ipv6" in target.lower()))
            if not all_clients and len(clean_list) == 0 and is_v6_task and v6_uuids:
                clean_list = list(v6_uuids)

            # Check if list changed
            if set(clean_list) != set(clist) or len(clean_list) != len(clist):
                c_k.execute("UPDATE ping_tasks SET clients = ? WHERE id = ?", (json.dumps(clean_list), tid))
                updated_count += 1
                updated_tids.append(tid)

        if updated_count > 0:
            conn_k.commit()
            print(f"[PingSync] Safely updated ping_tasks in DB (updated {updated_count} tasks, probe daemon kept running)")
        conn_k.close()
        if updated_tids:
            reload_komari_ping_tasks_rpc(updated_tids)
        return updated_count
    except Exception as e:
        print(f"[PingSync] Error syncing all_clients ping tasks: {e}")
        return 0

def set_authoritative_server_ip(token, custom_ip="", custom_ipv6=""):
    """Lock authoritative IP (IPv4 and/or IPv6) for a server and sync across komari.db, nodes.db and all nodes."""
    token = str(token or "").strip()
    custom_ip = str(custom_ip or "").strip()
    custom_ipv6 = str(custom_ipv6 or "").strip()
    if not token or (not custom_ip and not custom_ipv6):
        return False, "missing token or ip", None
    if custom_ip and not _validate_ip_literal(custom_ip, version=4):
        return False, "invalid ipv4 address", None
    if custom_ipv6 and not _validate_ip_literal(custom_ipv6, version=6):
        return False, "invalid ipv6 address", None

    suuid = None
    if os.path.exists(KOMARI_DB):
        try:
            with _db_conn(KOMARI_DB) as conn_k:
                c_k = conn_k.cursor()
                c_k.execute("SELECT uuid, ipv4, ipv6 FROM clients WHERE token = ? LIMIT 1", (token,))
                row_k = c_k.fetchone()
                if row_k:
                    suuid = row_k[0]
                    cur_v4 = custom_ip if custom_ip else (row_k[1] or "")
                    cur_v6 = custom_ipv6 if custom_ipv6 else (row_k[2] or "")
                    c_k.execute("UPDATE clients SET ipv4 = ?, ipv6 = ?, updated_at = ? WHERE uuid = ?", (cur_v4, cur_v6, datetime.now(timezone.utc).isoformat(), suuid))
                    conn_k.commit()
        except Exception as e:
            print(f"[SetServerIP] komari.db error: {e}")

    if not suuid:
        return False, "server not found", None

    if os.path.exists(NODES_DB):
        try:
            with _db_conn(NODES_DB) as conn_r:
                c_r = conn_r.cursor()
                c_r.execute("CREATE TABLE IF NOT EXISTS server_realm_configs (uuid TEXT PRIMARY KEY, has_realm INTEGER DEFAULT 0, custom_ip TEXT DEFAULT '', is_landing INTEGER DEFAULT 0, custom_ipv6 TEXT DEFAULT '', updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP)")
                try:
                    c_r.execute("ALTER TABLE server_realm_configs ADD COLUMN custom_ipv6 TEXT DEFAULT ''")
                except Exception:
                    pass
                c_r.execute("SELECT has_realm, custom_ip, is_landing, custom_ipv6 FROM server_realm_configs WHERE uuid = ?", (suuid,))
                row_r = c_r.fetchone()
                hr = row_r[0] if row_r else 0
                cur_ip = custom_ip if custom_ip else (row_r[1] if row_r and row_r[1] else "")
                land = row_r[2] if row_r else 0
                cur_v6 = custom_ipv6 if custom_ipv6 else (row_r[3] if row_r and len(row_r) > 3 and row_r[3] else "")
                c_r.execute("INSERT OR REPLACE INTO server_realm_configs (uuid, has_realm, custom_ip, is_landing, custom_ipv6, updated_at) VALUES (?, ?, ?, ?, ?, CURRENT_TIMESTAMP)", (suuid, hr, cur_ip, land, cur_v6))

                # Update IPv4 nodes ONLY (never overwrite IPv6 nodes with IPv4)
                if cur_ip:
                    c_r.execute("""
                        UPDATE nodes SET server_ip = ? 
                        WHERE server_uuid = ? 
                          AND (server_ip NOT LIKE '%:%' OR server_ip IS NULL OR server_ip = '')
                          AND name NOT LIKE '%[IPv6]%'
                    """, (cur_ip, suuid))

                # Update IPv6 nodes
                if cur_v6:
                    c_r.execute("""
                        UPDATE nodes SET server_ip = ? 
                        WHERE server_uuid = ? 
                          AND (server_ip LIKE '%:%' OR name LIKE '%[IPv6]%')
                    """, (cur_v6, suuid))

                conn_r.commit()
            invalidate_stats_cache()
            return True, None, suuid
        except Exception as e:
            print(f"[SetServerIP] nodes.db error: {e}")
    return True, None, suuid

def auto_repair_node_ips():
    """Automatically resolve missing server_ip and server_name for native nodes from komari clients table,
    and enforce authoritative custom_ip / custom_ipv6 from server_realm_configs to prevent WARP / NAT overwrite."""
    if not os.path.exists(KOMARI_DB) or not os.path.exists(NODES_DB):
        return 0
    try:
        # 1. Load custom_ip & custom_ipv6 overrides (authoritative locks)
        conn_n = sqlite3.connect(NODES_DB)
        c_n = conn_n.cursor()
        c_n.execute("CREATE TABLE IF NOT EXISTS server_realm_configs (uuid TEXT PRIMARY KEY, has_realm INTEGER DEFAULT 0, custom_ip TEXT DEFAULT '', is_landing INTEGER DEFAULT 0, custom_ipv6 TEXT DEFAULT '', updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP)")
        try:
            c_n.execute("ALTER TABLE server_realm_configs ADD COLUMN custom_ipv6 TEXT DEFAULT ''")
        except Exception:
            pass
        c_n.execute("SELECT uuid, custom_ip, custom_ipv6 FROM server_realm_configs")
        custom_rows = c_n.fetchall()
        custom_ips = {r[0]: str(r[1]).strip() for r in custom_rows if r[1] and str(r[1]).strip()}
        custom_ipv6s = {r[0]: str(r[2]).strip() for r in custom_rows if len(r) > 2 and r[2] and str(r[2]).strip()}

        # 2. Sync with komari.db clients table
        conn_k = sqlite3.connect(KOMARI_DB)
        c_k = conn_k.cursor()
        try:
            # Auto-repair servers where billing_cycle is once/buyout (-1) and price is 0 or null -> set price to -1 for native Komari free display
            c_k.execute("UPDATE clients SET price = -1 WHERE billing_cycle = -1 AND (price = 0 OR price IS NULL)")
            conn_k.commit()
        except Exception:
            pass
        c_k.execute("SELECT uuid, name, ipv4, ipv6 FROM clients")
        clients_map = {r[0]: {"name": r[1] or "", "ipv4": r[2] or "", "ipv6": r[3] or ""} for r in c_k.fetchall() if r[0]}

        # If a server has an authoritative custom_ip / custom_ipv6, ensure komari.db clients is locked to it
        for suuid, cip in custom_ips.items():
            if suuid in clients_map and cip:
                clients_map[suuid]["ipv4"] = cip
                c_k.execute("UPDATE clients SET ipv4 = ? WHERE uuid = ? AND (ipv4 != ? OR ipv4 IS NULL)", (cip, suuid, cip))
        for suuid, cip6 in custom_ipv6s.items():
            if suuid in clients_map and cip6:
                clients_map[suuid]["ipv6"] = cip6
                c_k.execute("UPDATE clients SET ipv6 = ? WHERE uuid = ? AND (ipv6 != ? OR ipv6 IS NULL)", (cip6, suuid, cip6))
        conn_k.commit()
        conn_k.close()

        # 3. Enforce authoritative IP on all nodes bound to self-hosted servers
        c_n.execute("SELECT id, server_uuid, server_name, server_ip, name FROM nodes WHERE is_external = 0")
        rows = c_n.fetchall()
        repaired = 0
        for nid, suuid, sname, sip, nname in rows:
            if suuid in clients_map:
                cinfo = clients_map[suuid]
                new_name = sname if sname else cinfo["name"]
                
                # Check whether node is IPv6 or IPv4
                is_v6_node = bool((sip and ":" in sip) or (nname and "[IPv6]" in nname))
                if is_v6_node:
                    # IPv6 node: strictly protect and prefer IPv6
                    auth_v6 = custom_ipv6s.get(suuid) or cinfo.get("ipv6")
                    new_ip = auth_v6 if auth_v6 else sip
                else:
                    # IPv4 node: prefer IPv4
                    auth_v4 = custom_ips.get(suuid) or cinfo.get("ipv4")
                    new_ip = auth_v4 if auth_v4 else sip
                
                if (not sname and new_name) or (sip != new_ip and new_ip):
                    c_n.execute("UPDATE nodes SET server_name = ?, server_ip = ? WHERE id = ?", (new_name, new_ip, nid))
                    repaired += 1
        if repaired > 0:
            conn_n.commit()
        conn_n.close()
        return repaired
    except Exception as e:
        print(f"[NodeRepair] Error auto-repairing node IPs: {e}")
        return 0

def ping_node_handshake(server_ip, port, protocol="", sni="", timeout=3.5, flow=""):
    """
    真实发起网络握手检测节点连通性与延时
    1. 自适应解析 IPv4 与 IPv6 (socket.getaddrinfo)
    2. 发起真实 TCP 三次握手 (SYN -> SYN-ACK -> ACK)
    3. 若为 TLS/Reality/Trojan，尝试发起真实 TLS 握手 (ClientHello -> ServerHello)
    """
    if not server_ip or not port:
        return {"success": False, "latency_ms": None, "error": "缺少服务器IP或端口"}

    host = str(server_ip).strip("[] \t\r\n")
    try:
        port = int(port)
    except Exception:
        return {"success": False, "latency_ms": None, "error": "无效的端口号"}

    t0 = time.perf_counter()
    sock = None
    proto_l = str(protocol or "").lower()
    flow_l = str(flow or "").lower()
    if proto_l == "tsubasa" and flow_l != "tcp":
        try:
            infos = socket.getaddrinfo(host, port, socket.AF_UNSPEC, socket.SOCK_DGRAM)
            if not infos:
                return {"success": False, "latency_ms": None, "error": "无法解析目标主机地址"}
            family, socktype, proto_num, _, sockaddr = infos[0]
            sock = socket.socket(family, socktype, proto_num)
            sock.settimeout(min(1.2, float(timeout or 1.2)))
            sock.connect(sockaddr)
            sock.send(b"\x00" * 16)
            try:
                sock.recv(64)
            except socket.timeout:
                pass
            latency = max(1, round((time.perf_counter() - t0) * 1000))
            return {"success": True, "latency_ms": latency, "handshake_type": "UDP"}
        except ConnectionRefusedError:
            return {"success": False, "latency_ms": None, "error": "UDP 端口不可达 (tsubasa-tun 未在运行或端口被拦截)"}
        except Exception as e:
            err_msg = str(e)
            if "Network is unreachable" in err_msg or "101" in err_msg:
                err_msg = "网络不可达 (IPv6路由缺失或网络阻断)"
            return {"success": False, "latency_ms": None, "error": err_msg}
        finally:
            if sock:
                try: sock.close()
                except Exception: pass

    try:
        infos = socket.getaddrinfo(host, port, socket.AF_UNSPEC, socket.SOCK_STREAM)
        if not infos:
            return {"success": False, "latency_ms": None, "error": "无法解析目标主机地址"}

        family, socktype, proto_num, canonname, sockaddr = infos[0]
        sock = socket.socket(family, socktype, proto_num)
        sock.settimeout(timeout)

        # 真实 TCP 三次握手
        sock.connect(sockaddr)
        t_tcp = round((time.perf_counter() - t0) * 1000)

        latency = t_tcp
        handshake_type = "TCP"

        # 判断是否可继续进行 TLS 握手 (VLESS-Reality / Trojan / TLS)
        has_tls = any(k in str(protocol).lower() for k in ["tls", "reality", "trojan"]) or bool(sni)
        if has_tls and sni:
            try:
                ctx = ssl.create_default_context()
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                rem_timeout = max(1.5, timeout - (t_tcp / 1000.0))
                sock.settimeout(rem_timeout)
                ssock = ctx.wrap_socket(sock, server_hostname=sni)
                t_tls = round((time.perf_counter() - t0) * 1000)
                latency = t_tls
                handshake_type = "TLS"
                ssock.close()
                sock = None
            except Exception as e:
                # 若协议强依赖 TLS 握手 (VLESS-Reality / Trojan)，TLS 握手失败即代表节点服务不可用，不可误判为可用
                if any(k in str(protocol).lower() for k in ["reality", "trojan"]):
                    if sock:
                        try: sock.close()
                        except Exception: pass
                    return {"success": False, "latency_ms": None, "error": f"TLS 握手失败 (核心未运行或未对接: {e})"}
                handshake_type = "TCP"

        if sock:
            try: sock.close()
            except Exception: pass

        return {
            "success": True,
            "latency_ms": max(1, latency),
            "handshake_type": handshake_type
        }
    except socket.timeout:
        if sock:
            try: sock.close()
            except Exception: pass
        return {"success": False, "latency_ms": None, "error": "连接超时 (节点离线或端口被阻断)"}
    except ConnectionRefusedError:
        if sock:
            try: sock.close()
            except Exception: pass
        return {"success": False, "latency_ms": None, "error": "连接被拒绝 (节点核心未运行或端口未监听)"}
    except Exception as e:
        if sock:
            try: sock.close()
            except Exception: pass
        err_msg = str(e)
        if "Network is unreachable" in err_msg or "101" in err_msg:
            err_msg = "网络不可达 (IPv6路由缺失或网络阻断)"
        return {"success": False, "latency_ms": None, "error": err_msg}

def check_ip_port_reachability(server_ip, port, timeout=2.0):
    """
    智能诊断目标服务器IP与端口连通性 (公网暴露/NAT端口映射/防火墙放行判定)
    1. 判定 TCP 端口是否通畅，以及是否收到远程主机响应 (SYN-ACK / RST / Timeout / ICMP Reject)
    2. 兼容 IPv4 与 IPv6 (socket.getaddrinfo)
    """
    if not server_ip or not port:
        return {"ok": False, "reachable": False, "status": "invalid", "message": "缺少目标服务器 IP 或端口"}

    host = str(server_ip).strip("[] \t\r\n")
    try:
        port = int(port)
        if port <= 0 or port > 65535:
            raise ValueError()
    except Exception:
        return {"ok": False, "reachable": False, "status": "invalid_port", "message": "端口号无效 (必须为 1 - 65535)"}

    t0 = time.perf_counter()
    sock = None
    proto_l = str(protocol or "").lower()
    if proto_l == "tsubasa":
        try:
            infos = socket.getaddrinfo(host, port, socket.AF_UNSPEC, socket.SOCK_DGRAM)
            if not infos:
                return {"success": False, "latency_ms": None, "error": "无法解析目标主机地址"}
            family, socktype, proto_num, _, sockaddr = infos[0]
            sock = socket.socket(family, socktype, proto_num)
            sock.settimeout(min(1.2, float(timeout or 1.2)))
            sock.connect(sockaddr)
            sock.send(b"\x00" * 16)
            try:
                sock.recv(64)
            except socket.timeout:
                pass
            latency = max(1, round((time.perf_counter() - t0) * 1000))
            return {"success": True, "latency_ms": latency, "handshake_type": "UDP"}
        except ConnectionRefusedError:
            return {"success": False, "latency_ms": None, "error": "UDP 端口不可达 (tsubasa-tun 未在运行或端口被拦截)"}
        except Exception as e:
            err_msg = str(e)
            if "Network is unreachable" in err_msg or "101" in err_msg:
                err_msg = "网络不可达 (IPv6路由缺失或网络阻断)"
            return {"success": False, "latency_ms": None, "error": err_msg}
        finally:
            if sock:
                try: sock.close()
                except Exception: pass

    try:
        infos = socket.getaddrinfo(host, port, socket.AF_UNSPEC, socket.SOCK_STREAM)
        if not infos:
            return {"ok": False, "reachable": False, "status": "dns_error", "message": "无法解析目标服务器 IP 地址"}

        family, socktype, proto_num, canonname, sockaddr = infos[0]
        sock = socket.socket(family, socktype, proto_num)
        sock.settimeout(timeout)
        sock.connect(sockaddr)
        rtt = round((time.perf_counter() - t0) * 1000, 1)
        sock.close()
        return {
            "ok": True,
            "reachable": True,
            "status": "listening",
            "rtt_ms": rtt,
            "message": f"✓ 端口完全通畅！已有服务在监听响应 (延迟: {rtt}ms)",
            "detail": "TCP 三次握手成功 (SYN-ACK)，该端口已成功对外提供网络服务。"
        }
    except ConnectionRefusedError:
        if sock:
            try: sock.close()
            except Exception: pass
        rtt = round((time.perf_counter() - t0) * 1000, 1)
        return {
            "ok": True,
            "reachable": True,
            "status": "reachable_idle",
            "rtt_ms": rtt,
            "message": f"✓ 端口映射通畅！数据包成功到达主机 (延迟: {rtt}ms，当前空闲)",
            "detail": "成功收到目标主机内核返回的 RST 响应，说明光猫/路由器 NAT 映射与云安全组畅通，端口空闲可分配！"
        }
    except socket.timeout:
        if sock:
            try: sock.close()
            except Exception: pass
        return {
            "ok": False,
            "reachable": False,
            "status": "timeout_blocked",
            "rtt_ms": None,
            "message": "❌ 连接超时 (2秒无响应)！端口不通或未做映射",
            "detail": "数据包被光猫/路由器 NAT 或云服务商安全组直接丢弃，请检查光猫/路由器端口转发规则或云控制台安全组入站规则。"
        }
    except OSError as e:
        if sock:
            try: sock.close()
            except Exception: pass
        err_msg = str(e)
        if "No route to host" in err_msg or "113" in err_msg:
            return {
                "ok": False,
                "reachable": False,
                "status": "firewall_rejected",
                "rtt_ms": None,
                "message": "❌ 防火墙拒绝！主机安全组或 iptables 拦截了此端口",
                "detail": "目标主机拒绝了该端口的入站连接 (No route to host)。请检查主机防火墙 (ufw/iptables)。"
            }
        return {
            "ok": False,
            "reachable": False,
            "status": "error",
            "rtt_ms": None,
            "message": f"❌ 连接异常: {err_msg}",
            "detail": err_msg
        }
    except Exception as e:
        if sock:
            try: sock.close()
            except Exception: pass
        return {
            "ok": False,
            "reachable": False,
            "status": "error",
            "rtt_ms": None,
            "message": f"❌ 探测失败: {str(e)}",
            "detail": str(e)
        }

def get_reality_keypair():
    try:
        res = subprocess.run(["sing-box", "generate", "reality-keypair"], capture_output=True, text=True, check=True)
        priv, pub = "", ""
        for line in res.stdout.splitlines():
            if line.startswith("PrivateKey:"):
                priv = line.split(":", 1)[1].strip()
            elif line.startswith("PublicKey:"):
                pub = line.split(":", 1)[1].strip()
        return priv, pub
    except Exception as e:
        return "", ""

def get_short_id():
    return secrets.token_hex(4) # 8 chars hex

def get_random_free_port(target_server_uuid, min_port=10000, max_port=60000):
    reserved = {22, 53, 80, 443, 8080, 8443, 9090, 25774, 25775}
    if target_server_uuid and os.path.exists(NODES_DB):
        try:
            conn = sqlite3.connect(NODES_DB)
            c = conn.cursor()
            c.execute("""
                SELECT port, relay_port, server_uuid, relay_server_uuid 
                FROM nodes 
                WHERE enabled = 1 AND (server_uuid = ? OR relay_server_uuid = ?)
            """, (target_server_uuid, target_server_uuid))
            for row in c.fetchall():
                p, rp, s_uuid, rs_uuid = row
                if s_uuid == target_server_uuid and p:
                    try: reserved.add(int(p))
                    except: pass
                if rs_uuid == target_server_uuid:
                    if rp:
                        try: reserved.add(int(rp))
                        except: pass
                    elif p:
                        try: reserved.add(int(p))
                        except: pass
            conn.close()
        except Exception as e:
            print(f"Error fetching used ports for {target_server_uuid}: {e}")

    for _ in range(300):
        cand = random.randint(min_port, max_port)
        if cand not in reserved:
            return cand

    for cand in range(min_port, max_port + 1):
        if cand not in reserved:
            return cand

    return 20082

def parse_proxy_link(link):
    link = link.strip()
    if not link:
        return None
    node = {
        "server_uuid": "external",
        "server_name": "外部导入",
        "server_ip": "",
        "name": "外部节点",
        "protocol": "custom",
        "port": 443,
        "uuid_or_passwd": "",
        "sni": "",
        "public_key": "",
        "private_key": "",
        "short_id": "",
        "flow": "",
        "ws_path": "",
        "raw_link": link,
        "is_external": 1,
        "enabled": 1
    }
    try:
        def _clean_ctrl(val):
            return re.sub(r"[\r\n\x00-\x1f\x7f]", "", str(val or "")).strip()

        if link.startswith("vmess://"):
            b64_str = link[8:]
            b64_str += '=' * (-len(b64_str) % 4)
            data = json.loads(base64.b64decode(b64_str).decode('utf-8', errors='ignore'))
            node["name"] = _clean_ctrl(data.get("ps")) or "VMess 节点"
            node["server_ip"] = _clean_ctrl(data.get("add"))
            node["port"] = int(data.get("port") or 443)
            node["uuid_or_passwd"] = _clean_ctrl(data.get("id"))
            node["protocol"] = "vmess_ws" if data.get("net") == "ws" else "vmess"
            node["ws_path"] = _clean_ctrl(data.get("path"))
            node["sni"] = _clean_ctrl(data.get("sni") or data.get("host"))
            return node

        parsed = urlparse(link)
        scheme = parsed.scheme.lower()
        node["name"] = _clean_ctrl(urllib.parse.unquote(parsed.fragment)) if parsed.fragment else f"{scheme.upper()} 节点"
        node["server_ip"] = _clean_ctrl(parsed.hostname)
        node["port"] = parsed.port or 443
        node["uuid_or_passwd"] = _clean_ctrl(urllib.parse.unquote(parsed.username or ""))
        
        qs = parse_qs(parsed.query)
        node["sni"] = _clean_ctrl(qs.get("sni", [""])[0] or qs.get("peer", [""])[0])
        node["flow"] = _clean_ctrl(qs.get("flow", [""])[0])
        node["public_key"] = _clean_ctrl(qs.get("pbk", [""])[0])
        node["short_id"] = _clean_ctrl(qs.get("sid", [""])[0])
        node["ws_path"] = _clean_ctrl(qs.get("path", [""])[0])

        if scheme in ["vless"]:
            security = qs.get("security", [""])[0]
            if security == "reality" or node["public_key"]:
                node["protocol"] = "vless_reality"
            else:
                node["protocol"] = "vless"
        elif scheme in ["hysteria2", "hy2"]:
            node["protocol"] = "hysteria2"
            if not node["uuid_or_passwd"] and parsed.password:
                node["uuid_or_passwd"] = parsed.password
        elif scheme in ["tuic"]:
            node["protocol"] = "tuic"
        elif scheme in ["trojan"]:
            node["protocol"] = "trojan"
        elif scheme in ["ss"]:
            node["protocol"] = "shadowsocks"
        elif scheme == "tsubasa":
            node["protocol"] = "tsubasa"
            look_val = _clean_ctrl(qs.get("look", [""])[0]).lower()
            obfs_val = _clean_ctrl(qs.get("obfs", [""])[0]).lower()
            trans_val = _clean_ctrl(qs.get("transport", [""])[0]).lower()
            node["flow"] = trans_val if trans_val in ("udp", "faketcp-auto", "faketcp", "tcp") else "udp"
            if look_val == "quic":
                node["ws_path"] = "quic"
            elif obfs_val == "none":
                node["ws_path"] = "none"
            else:
                node["ws_path"] = "obfs"
        else:
            node["protocol"] = scheme

        return node
    except Exception as e:
        node["name"] = "外部节点"
        node["protocol"] = "custom"
        return node



def _schedule_async_probe(nid, nname, target_ip, nport, nproto, nsni, token):
    """Run fallback TCP/TLS probe in a deduped background thread so HTTP requests stay non-blocking."""
    if not target_ip or not nport:
        return
    with _probe_inflight_lock:
        if nid in _probe_inflight:
            return
        _probe_inflight.add(nid)

    def _worker():
        try:
            res = ping_node_handshake(target_ip, nport, protocol=nproto, sni=nsni, timeout=2.5)
            if res.get("success"):
                now_ts = int(time.time())
                _node_latency_cache[nid] = {
                    "ok": True,
                    "node_id": nid,
                    "node_name": nname,
                    "latency_ms": res.get("latency_ms"),
                    "handshake_type": res.get("handshake_type", "TCP"),
                    "ts": now_ts
                }
                if token:
                    try:
                        with _db_conn(NODES_DB) as conn_hb:
                            conn_hb.execute("INSERT OR REPLACE INTO agent_heartbeats (token, last_seen) VALUES (?, ?)", (token, now_ts))
                            conn_hb.commit()
                    except Exception:
                        pass
                invalidate_stats_cache()
        except Exception:
            pass
        finally:
            with _probe_inflight_lock:
                _probe_inflight.discard(nid)

    threading.Thread(target=_worker, daemon=True).start()

def get_servers_basic():
    """
    Ultra-lightweight query for server auth and token mapping from KOMARI_DB (clients table).
    Cached in memory for 5 seconds to eliminate SQLite overhead on high-frequency agent requests.
    Zero ThreadPool, zero metrics.db queries, near 0ms execution time.
    """
    global _basic_servers_cache
    now = time.time()
    if _basic_servers_cache["data"] and (now - _basic_servers_cache["ts"] < 5.0):
        return _basic_servers_cache["data"]

    if not os.path.exists(KOMARI_DB):
        return []
    try:
        conn = sqlite3.connect(KOMARI_DB)
        conn.row_factory = sqlite3.Row
        c = conn.cursor()
        c.execute("SELECT uuid, token, name, ipv4, ipv6 FROM clients")
        rows = [dict(r) for r in c.fetchall()]
        conn.close()
        _basic_servers_cache["ts"] = now
        _basic_servers_cache["data"] = rows
        return rows
    except Exception:
        return _basic_servers_cache.get("data") or []

def get_cached_servers_with_stats():
    global _stats_cache
    with _stats_cache_lock:
        now = time.time()
        if _stats_cache["data"] and (now - _stats_cache["ts"]) < 3.0:
            return _stats_cache["data"]
        data = get_servers_with_stats()
        _stats_cache["ts"] = time.time()
        _stats_cache["data"] = data
        return data

_housekeeping_lock = threading.Lock()
_last_housekeeping_ts = 0.0


def get_servers_with_stats():
    global _last_housekeeping_ts
    servers = []
    if not os.path.exists(KOMARI_DB):
        return {"ok": True, "servers": [], "singbox_online_count": 0, "total_servers": 0, "total_traffic": 0, "total_raw_traffic": 0}

    with _db_conn(KOMARI_DB) as conn_k:
        conn_k.row_factory = sqlite3.Row
        c_k = conn_k.cursor()
        c_k.execute('SELECT * FROM clients ORDER BY weight DESC, name ASC')
        clients = [dict(r) for r in c_k.fetchall()]

    # Throttle periodic ping sync, IP repair, and orphan cleanup to once per 60s
    now_hk = time.time()
    run_hk = False
    with _housekeeping_lock:
        if now_hk - _last_housekeeping_ts >= 60.0:
            _last_housekeeping_ts = now_hk
            run_hk = True

    if run_hk:
        try:
            sync_ping_tasks_all_clients()
            auto_repair_node_ips()
        except Exception:
            pass

        # Auto-cleanup orphan nodes whose server was deleted from Komari (including relay/landing machines)
        try:
            valid_uuids = set(r["uuid"] for r in clients)
            with _db_conn(NODES_DB) as conn_clean:
                c_clean = conn_clean.cursor()
                c_clean.execute("SELECT id, server_uuid, name, is_relay, relay_server_uuid FROM nodes WHERE is_external = 0 AND server_uuid != 'external'")
                all_self_nodes = c_clean.fetchall()
                orphan_nodes = []
                for r in all_self_nodes:
                    nid, suuid, nname, is_r, r_suuid = r[0], r[1], r[2], r[3], r[4]
                    if suuid not in valid_uuids:
                        orphan_nodes.append((nid, suuid, nname))
                    elif is_r and r_suuid and r_suuid not in valid_uuids:
                        orphan_nodes.append((nid, r_suuid, nname))

                if orphan_nodes:
                    orphan_ids = [r[0] for r in orphan_nodes]
                    c_clean.execute(f"DELETE FROM nodes WHERE id IN ({','.join('?' * len(orphan_ids))})", orphan_ids)
                    conn_clean.commit()
                    for oid, osuuid, oname in orphan_nodes:
                        redirect_rules_for_node(oname, "PROXY")
        except Exception:
            pass

    with _db_conn(NODES_DB) as conn_n:
        c_n = conn_n.cursor()
        c_n.execute("SELECT token, last_seen FROM agent_heartbeats")
        heartbeats = dict(c_n.fetchall())
        c_n.execute("SELECT token, last_seen FROM realm_heartbeats")
        realm_heartbeats = dict(c_n.fetchall())
        c_n.execute("SELECT uuid, has_realm, custom_ip, is_landing, custom_ipv6 FROM server_realm_configs")
        realm_configs = {r[0]: (r[1], r[2] if len(r) > 2 else '', r[3] if len(r) > 3 else 0, r[4] if len(r) > 4 else '') for r in c_n.fetchall()}
        c_n.execute("SELECT DISTINCT relay_server_uuid FROM nodes WHERE is_relay = 1")
        active_relay_uuids = set(r[0] for r in c_n.fetchall() if r[0])
        c_n.execute("SELECT uuid, baseline_up, baseline_down FROM server_traffic_baselines")
        baselines = {r[0]: (r[1], r[2]) for r in c_n.fetchall()}
        c_n.execute("SELECT server_uuid, traffic_used_bytes FROM server_node_traffic")
        server_node_traffic_map = dict(c_n.fetchall())

        c_n.execute("SELECT id, server_uuid, name, server_ip, port, enabled, protocol, sni, COALESCE(traffic_used_bytes, 0) FROM nodes WHERE is_external = 0 AND server_uuid != 'external'")
        nodes_by_server = {}
        for r in c_n.fetchall():
            nodes_by_server.setdefault(r[1], []).append(r)

        c_n.execute("PRAGMA table_info(subscriptions)")
        sub_cols = [r[1] for r in c_n.fetchall()]
        has_pres = ("last_seen" in sub_cols and "last_seen_ip" in sub_cols and "last_seen_server" in sub_cols)
        pres_cols = ", COALESCE(last_seen, 0), COALESCE(last_seen_ip, ''), COALESCE(last_seen_server, '')" if has_pres else ""
        c_n.execute(f"SELECT id, name, username, traffic_limit_bytes, traffic_used_bytes, enabled, remark, expire_time{pres_cols} FROM subscriptions ORDER BY traffic_used_bytes DESC")
        sub_rows_raw = c_n.fetchall()
        try:
            from db_ops import get_user_device_stats_map, get_server_name_map
            dev_map_live = get_user_device_stats_map()
            srv_name_map = get_server_name_map()
        except Exception:
            dev_map_live = {}
            srv_name_map = {}
        now_u_ts = int(time.time())
        users_traffic = []
        for r in sub_rows_raw:
            uid_v = int(r[0])
            udev = dev_map_live.get(uid_v, {})
            p_cnt = int(udev.get("proxy_count", 0))
            pt_cnt = int(udev.get("portal_count", 0))
            db_ls = int(r[8] or 0) if (has_pres and len(r) > 8) else 0
            ls_ts = max(db_ls, int(udev.get("proxy_last_seen", 0)))
            ls_ip = str(r[9] or "") if (has_pres and len(r) > 9) else ""
            ls_srv = str(r[10] or "") if (has_pres and len(r) > 10) else ""
            act_p = [d for d in (udev.get("devices") or []) if d.get("type") == "proxy" and not d.get("blocked")]
            if act_p:
                ls_ip = str(act_p[0].get("ip") or ls_ip)
                ls_srv = str(act_p[0].get("server_uuid") or ls_srv)
            users_traffic.append({
                "id": uid_v,
                "name": r[1] or "用户",
                "username": r[2] or r[1] or "user",
                "traffic_limit_bytes": int(r[3] or 0),
                "traffic_used_bytes": int(r[4] or 0),
                "enabled": bool(r[5]),
                "remark": r[6] or "",
                "expire_time": r[7] or "",
                "is_online": p_cnt > 0,
                "online_proxy_devices": p_cnt,
                "online_portal_devices": pt_cnt,
                "last_seen": ls_ts,
                "last_seen_ago": max(0, now_u_ts - ls_ts) if ls_ts > 0 else None,
                "last_seen_ip": ls_ip,
                "last_seen_server": ls_srv,
                "last_seen_server_name": srv_name_map.get(ls_srv, "") if ls_srv else "",
            })

    try:
        import ssh_ops
        ssh_meta_map = ssh_ops.get_ssh_metadata_map()
    except Exception:
        ssh_meta_map = {}

    # Query real-time instantaneous metrics from Komari internal recent API (live second-by-second)
    recent_metrics = {}
    try:
        def fetch_recent(uuid_val):
            try:
                req = urllib.request.Request(f"http://127.0.0.1:25774/api/recent/{uuid_val}")
                with urllib.request.urlopen(req, timeout=0.8) as resp:
                    data = json.loads(resp.read().decode())
                    items = data.get("data", [])
                    return uuid_val, items[-1] if items else None
            except Exception:
                return uuid_val, None

        with concurrent.futures.ThreadPoolExecutor(max_workers=10) as executor:
            recent_metrics = dict(executor.map(fetch_recent, [r["uuid"] for r in clients]))
    except Exception:
        pass

    # Historical metrics fallback (only scan metrics.db when at least one server lacks a baseline)
    missing_baseline_uuids = [r["uuid"] for r in clients if r["uuid"] not in baselines]
    first_seen_by_uuid = {}
    if missing_baseline_uuids and os.path.exists(METRICS_DB):
        try:
            with _db_conn(METRICS_DB) as conn_m:
                c_m = conn_m.cursor()
                placeholders = ",".join("?" * len(missing_baseline_uuids))
                c_m.execute(f"""
                    SELECT s.entity_id, s.metric_name, min(r.first_val)
                    FROM metric_series s
                    JOIN metric_rollups r ON s.id = r.series_id
                    WHERE s.entity_id IN ({placeholders})
                      AND s.metric_name IN ('net.total.up', 'net.total.down')
                    GROUP BY s.entity_id, s.metric_name
                """, missing_baseline_uuids)
                for eid, mname, val in c_m.fetchall():
                    if eid not in first_seen_by_uuid:
                        first_seen_by_uuid[eid] = {}
                    first_seen_by_uuid[eid][mname] = val
        except Exception:
            pass

    # Auto-initialize missing baselines
    new_baselines = []
    for row in clients:
        uuid_val = row["uuid"]
        rec = recent_metrics.get(uuid_val)
        if rec and "network" in rec:
            cur_up = int(rec["network"].get("totalUp", 0))
            cur_down = int(rec["network"].get("totalDown", 0))
        else:
            cur_up = 0
            cur_down = 0

        if uuid_val not in baselines:
            first_m = first_seen_by_uuid.get(uuid_val, {})
            base_up = int(first_m.get('net.total.up', cur_up))
            base_down = int(first_m.get('net.total.down', cur_down))
            new_baselines.append((uuid_val, base_up, base_down))
            baselines[uuid_val] = (base_up, base_down)

    if new_baselines:
        try:
            conn_b = sqlite3.connect(NODES_DB)
            conn_b.executemany("INSERT OR REPLACE INTO server_traffic_baselines (uuid, baseline_up, baseline_down) VALUES (?, ?, ?)", new_baselines)
            conn_b.commit()
            conn_b.close()
        except Exception:
            pass

    now = int(time.time())
    online_count = 0
    total_traffic = 0
    total_raw_traffic = 0
    nic_samples = []

    for row in clients:
        uuid_val = row["uuid"]
        name = row.get("name")
        ip4 = row.get("ipv4")
        ip6 = row.get("ipv6")
        os_name = row.get("os")
        arch = row.get("arch")
        token = row.get("token")
        updated_at = row.get("updated_at")
        price = row.get("price")
        billing_cycle = row.get("billing_cycle")
        currency = row.get("currency") or "$"
        auto_renewal = bool(row.get("auto_renewal"))
        expired_at = row.get("expired_at")
        traffic_limit = row.get("traffic_limit") or 0
        traffic_limit_type = row.get("traffic_limit_type") or "max"
        group_name = row.get("group") or ""
        tags = row.get("tags") or ""
        hidden = bool(row.get("hidden"))
        weight = row.get("weight") or 0
        remark = row.get("remark") or ""
        public_remark = row.get("public_remark") or ""
        region = row.get("region") or ""

        rec = recent_metrics.get(uuid_val)
        rec_ts = parse_iso_or_ts(rec.get("updated_at")) if (isinstance(rec, dict) and len(rec) > 0) else 0
        cli_ts = parse_iso_or_ts(updated_at)
        eff_ts = rec_ts or cli_ts
        # Require probe telemetry timestamp to be fresh (<= 90s) when available
        is_probe_online = bool(
            rec
            and len(rec) > 0
            and (eff_ts <= 0 or (now - eff_ts) <= 90)
        )

        last_seen = heartbeats.get(token, 0)
        is_online = (now - last_seen) <= 75 if last_seen > 0 else False

        r_last_seen = realm_heartbeats.get(token, 0)
        is_realm_online = (now - r_last_seen) <= 90 if r_last_seen > 0 else False
        r_conf = realm_configs.get(uuid_val, (0, '', 0, ''))
        is_realm_configured = bool(r_conf[0]) if isinstance(r_conf, (list, tuple)) else bool(r_conf)
        custom_ip = str(r_conf[1] if isinstance(r_conf, (list, tuple)) and len(r_conf) > 1 else '').strip()
        is_landing = bool(r_conf[2]) if isinstance(r_conf, (list, tuple)) and len(r_conf) > 2 else False
        custom_ipv6 = str(r_conf[3] if isinstance(r_conf, (list, tuple)) and len(r_conf) > 3 else '').strip()
        if custom_ip:
            ip4 = custom_ip
        if custom_ipv6:
            ip6 = custom_ipv6

        # Dual-channel health fallback:
        # If agent heartbeat is overdue but host machine is online (probe alive),
        # check cached handshake or schedule an async probe without blocking HTTP threads.
        if not is_online and is_probe_online and uuid_val in nodes_by_server:
            for snode in nodes_by_server[uuid_val]:
                nid, _, nname, nip, nport, n_enabled, nproto, nsni = snode[:8]
                if not n_enabled:
                    continue
                p_cached = _node_latency_cache.get(nid)
                if p_cached and p_cached.get("latency_ms") and (now - p_cached.get("ts", 0)) < 180:
                    is_online = True
                    last_seen = now
                    heartbeats[token] = now
                    break
                target_ip = nip or custom_ip or ip4
                if target_ip and nport:
                    _schedule_async_probe(nid, nname, target_ip, nport, nproto, nsni, token)

        is_relay_assigned = uuid_val in active_relay_uuids
        has_realm = is_realm_online or (r_last_seen > 0) or is_realm_configured or is_relay_assigned

        is_server_online = is_probe_online or is_online
        if is_server_online:
            online_count += 1
        if rec and "network" in rec:
            net = rec["network"]
            cur_up = int(net.get("totalUp", 0))
            cur_down = int(net.get("totalDown", 0))
            # Komari: net.down is download rate, net.up is upload rate
            in_rate = int(net.get("down", 0)) if is_probe_online else 0
            out_rate = int(net.get("up", 0)) if is_probe_online else 0
            rec_updated = rec.get("updated_at") or updated_at
        else:
            cur_up = 0
            cur_down = 0
            in_rate = 0
            out_rate = 0
            rec_updated = updated_at

        raw_tot = cur_up + cur_down
        total_raw_traffic += raw_tot

        base_up, base_down = baselines.get(uuid_val, (0, 0))
        # Handle reboot (if interface reset below baseline)
        if cur_up < base_up:
            base_up = 0
        if cur_down < base_down:
            base_down = 0

        delta_up = max(0, cur_up - base_up)
        delta_down = max(0, cur_down - base_down)
        delta_tot = delta_up + delta_down
        total_traffic += delta_tot
        nic_samples.append((uuid_val, cur_up, cur_down, delta_up, delta_down))

        ip_flag = f" --ip {custom_ip}" if custom_ip else ""
        ipv6_flag = f" --ipv6 {custom_ipv6 or ip6}" if (custom_ipv6 or ip6) else ""

        s_node_traffic = int(server_node_traffic_map.get(uuid_val, 0) or 0)
        s_nodes_raw = nodes_by_server.get(uuid_val, [])
        nodes_traffic_sum = sum(int(n[8] or 0) for n in s_nodes_raw)
        if nodes_traffic_sum > s_node_traffic:
            s_node_traffic = nodes_traffic_sum

        nodes_info = [
            {
                "id": n[0],
                "name": n[2] or "节点",
                "server_ip": n[3] or "",
                "port": n[4] or 0,
                "enabled": bool(n[5]),
                "protocol": n[6] or "vless",
                "traffic_used": int(n[8] or 0)
            }
            for n in s_nodes_raw
        ]

        servers.append({
            "uuid": uuid_val,
            "name": name or ip4 or "Server-" + uuid_val[:6],
            "region": region,
            "ipv4": ip4 or "",
            "custom_ip": custom_ip or "",
            "ipv6": ip6 or "",
            "custom_ipv6": custom_ipv6 or "",
            "os": os_name or "",
            "arch": arch or "",
            "token": token or "",
            "install_cmd_wget": f"wget -qO- https://{config.DOMAIN}/install-node.sh | sudo bash -s -- -e https://{config.DOMAIN} -t {token}{ip_flag}{ipv6_flag}",
            "install_cmd_curl": f"curl -fsSL https://{config.DOMAIN}/install-node.sh | sudo bash -s -- -e https://{config.DOMAIN} -t {token}{ip_flag}{ipv6_flag}",
            "updated_at": str(rec_updated) if rec_updated else "",
            "price": float(price) if price is not None else 0.0,
            "billing_cycle": int(billing_cycle) if billing_cycle is not None else 0,
            "currency": currency or "$",
            "auto_renewal": bool(auto_renewal),
            "expired_at": str(expired_at) if expired_at else "",
            "traffic_limit": int(traffic_limit) if traffic_limit is not None else 0,
            "traffic_limit_type": traffic_limit_type or "max",
            "group": group_name or "",
            "tags": tags or "",
            "hidden": bool(hidden),
            "weight": int(weight) if weight is not None else 0,
            "remark": remark or "",
            "public_remark": public_remark or "",
            "probe_online": is_probe_online,
            "singbox_online": is_online,
            "server_online": is_server_online,
            "singbox_installed": last_seen > 0,
            "realm_online": is_realm_online,
            "realm_installed": (r_last_seen > 0) or is_realm_configured or is_relay_assigned,
            "has_realm": has_realm,
            "custom_ip": custom_ip,
            "is_landing": is_landing,
            "realm_last_seen": r_last_seen,
            "last_seen": last_seen,
            "last_seen_ago": (now - last_seen) if last_seen > 0 else None,
            "traffic_up": delta_up,
            "traffic_down": delta_down,
            "traffic_total": delta_tot,
            "raw_up": cur_up,
            "raw_down": cur_down,
            "raw_total": raw_tot,
            "baseline_up": base_up,
            "baseline_down": base_down,
            "node_traffic_total": s_node_traffic,
            "nodes_traffic": nodes_info,
            "in_rate": in_rate,
            "out_rate": out_rate,
            "cpu_usage": rec.get("cpu", {}).get("usage", 0) if rec else 0,
            "ram_pct": (rec.get("ram", {}).get("used", 0) / rec.get("ram", {}).get("total", 1) * 100) if (rec and rec.get("ram", {}).get("total", 0) > 0) else 0,
            "disk_pct": (rec.get("disk", {}).get("used", 0) / rec.get("disk", {}).get("total", 1) * 100) if (rec and rec.get("disk", {}).get("total", 0) > 0) else 0,
            "ssh_configured": bool(ssh_meta_map.get(uuid_val, {}).get("ssh_configured", False)),
            "ssh_host": ssh_meta_map.get(uuid_val, {}).get("ssh_host", ""),
            "ssh_port": ssh_meta_map.get(uuid_val, {}).get("ssh_port", 22),
            "ssh_username": ssh_meta_map.get(uuid_val, {}).get("ssh_username", "root"),
            "ssh_auth_type": ssh_meta_map.get(uuid_val, {}).get("ssh_auth_type", "password"),
            "ssh_has_secret": bool(ssh_meta_map.get(uuid_val, {}).get("ssh_has_secret", False)),
            "ssh_has_passphrase": bool(ssh_meta_map.get(uuid_val, {}).get("ssh_has_passphrase", False)),
            "ssh_verified": bool(ssh_meta_map.get(uuid_val, {}).get("ssh_verified", False)),
            "ssh_auto_repair": bool(ssh_meta_map.get(uuid_val, {}).get("ssh_auto_repair", False))
        })

    try:
        import traffic
        traffic.sample_nic_traffic_deltas(nic_samples)
    except Exception as e:
        print(f"[ServerOps] NIC period sampling skipped: {e}")

    total_node_traffic = sum(s.get("node_traffic_total", 0) for s in servers)
    return {
        "ok": True,
        "servers": servers,
        "singbox_online_count": online_count,
        "total_servers": len(servers),
        "total_traffic": total_traffic,
        "total_raw_traffic": total_raw_traffic,
        "total_node_traffic": total_node_traffic,
        "users_traffic": users_traffic
    }
def get_servers():
    """
    Fast, lightweight server metadata retrieval for agent endpoints and background tasks.
    """
    return get_servers_basic()


def get_user_portal_payload(token, domain=None, proto=None):
    use_domain = domain if (domain and domain not in ["127.0.0.1", "localhost", "0.0.0.0"]) else config.DOMAIN
    if not use_domain or use_domain in ["127.0.0.1", "localhost", "0.0.0.0"]:
        use_domain = "127.0.0.1"
    use_proto = proto or "https"
    conn = sqlite3.connect(NODES_DB)
    c = conn.cursor()
    c.execute("PRAGMA table_info(subscriptions)")
    sub_cols = [r[1] for r in c.fetchall()]
    has_user_cols = ('username' in sub_cols and 'password' in sub_cols)
    has_pres_cols = ('last_seen' in sub_cols and 'last_seen_server' in sub_cols)
    pres_sel = ", COALESCE(last_seen, 0), COALESCE(last_seen_server, '')" if has_pres_cols else ""

    if has_user_cols:
        c.execute(f"SELECT id, name, token, enabled, remark, created_at, user_uuid, traffic_limit_bytes, traffic_used_bytes, expire_time, username, password, COALESCE(max_devices, 0){pres_sel} FROM subscriptions WHERE token = ?", (token,))
    else:
        c.execute(f"SELECT id, name, token, enabled, remark, created_at, user_uuid, traffic_limit_bytes, traffic_used_bytes, expire_time, COALESCE(max_devices, 0){pres_sel} FROM subscriptions WHERE token = ?", (token,))
    sub_row = c.fetchone()
    if not sub_row:
        conn.close()
        return None, None

    uid, uname, tok, en, rmk, cat, u_uuid = (
        sub_row[0], sub_row[1] or "专属用户", sub_row[2], bool(sub_row[3]), sub_row[4] or "",
        str(sub_row[5]), sub_row[6] or ""
    )
    limit_b = int(sub_row[7] or 0) if len(sub_row) > 7 and sub_row[7] is not None else 0
    used_b = int(sub_row[8] or 0) if len(sub_row) > 8 and sub_row[8] is not None else 0
    exp = str(sub_row[9] or "").strip() if len(sub_row) > 9 and sub_row[9] is not None else ""
    if has_user_cols:
        username = sub_row[10] if len(sub_row) > 10 and sub_row[10] else uname
        max_devices = max(0, int(sub_row[12] or 0)) if len(sub_row) > 12 and sub_row[12] is not None else 0
        p_idx = 13
    else:
        username = uname
        max_devices = max(0, int(sub_row[10] or 0)) if len(sub_row) > 10 and sub_row[10] is not None else 0
        p_idx = 11
    db_last_seen = int(sub_row[p_idx] or 0) if (has_pres_cols and len(sub_row) > p_idx) else 0
    db_last_srv = str(sub_row[p_idx + 1] or "") if (has_pres_cols and len(sub_row) > p_idx + 1) else ""

    rem_b = max(0, limit_b - used_b) if limit_b > 0 else 0
    pct = round((used_b / limit_b) * 100, 1) if limit_b > 0 else 0
    today_str = datetime.now().strftime("%Y-%m-%d")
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
        st_text = "已暂停服务"
    elif is_exh:
        st = "exhausted"
        st_text = "流量已耗尽"
    elif is_exp:
        st = "expired"
        st_text = "订阅已过期"
    else:
        st = "normal"
        st_text = "正常使用中"

    c.execute("SELECT * FROM nodes WHERE enabled = 1 AND is_landing = 0 ORDER BY is_external ASC, id DESC")
    cols = [d[0] for d in c.description]
    raw_nodes = [dict(zip(cols, row)) for row in c.fetchall()]
    conn.close()

    servers_data = get_cached_servers_with_stats()
    all_server_uuids = set(s["uuid"] for s in servers_data.get("servers", []))
    online_server_uuids = set(
        s["uuid"] for s in servers_data.get("servers", [])
        if s.get("server_online") and s.get("singbox_online")
    )
    online_host_uuids = set(
        s["uuid"] for s in servers_data.get("servers", [])
        if s.get("server_online")
    )

    user_nodes = []
    for n in raw_nodes:
        # Strictly exclude pure landing base nodes from subscriber view
        if n.get("is_landing") or (n.get("name") and "[落地]" in n.get("name")):
            continue
        if not n.get("is_external") and n.get("server_uuid") != "external":
            if n.get("server_uuid") not in all_server_uuids:
                continue
            if n.get("is_relay") and n.get("relay_server_uuid") and n.get("relay_server_uuid") not in all_server_uuids:
                continue

        n_copy = dict(n)
        if not n.get("is_external") and n.get("server_uuid") != "external" and u_uuid:
            n_copy["uuid_or_passwd"] = u_uuid
        is_on = bool(n.get("is_external") or n.get("server_uuid") == "external" or (
            n.get("server_uuid") in online_server_uuids and (
                not n.get("is_relay") or not n.get("relay_server_uuid") or n.get("relay_server_uuid") in online_host_uuids
            )
        ))
        if is_node_in_failover(n.get("id")) or bool(n.get("is_failover")):
            is_on = False
        user_nodes.append({
            "id": n.get("id"),
            "name": n.get("name"),
            "protocol": n.get("protocol"),
            "server_ip": n.get("server_ip"),
            "port": n.get("port"),
            "online": is_on,
            "share_link": build_node_share_link(n_copy, sub_id=uid)
        })

    rules_cfg = get_subscription_rules()
    base_title = rules_cfg.get("sub_title") or "Komari Pro 优质节点"
    p_title = f"{base_title} - {uname}" if (uname and uname != "default") else base_title
    frag = f"#{urllib.parse.quote(p_title)}"

    try:
        from db_ops import get_user_device_stats_map, get_server_name_map
        dev_stat = get_user_device_stats_map().get(uid, {})
        srv_names_map = get_server_name_map()
    except Exception:
        dev_stat = {}
        srv_names_map = {}

    try:
        import traffic
        personal_traffic = traffic.get_user_personal_traffic_stats(uid, fallback_total_bytes=used_b)
    except Exception:
        personal_traffic = {
            "today_bytes": 0, "today_formatted": "0 B",
            "yesterday_bytes": 0, "yesterday_formatted": "0 B",
            "month_bytes": used_b, "month_formatted": format_bytes(used_b),
            "total_bytes": used_b, "daily_trend": [], "monthly_history": [],
        }

    now_u = int(time.time())
    last_seen_ts = max(db_last_seen, int(dev_stat.get("proxy_last_seen", 0)))
    act_p_devs = [d for d in (dev_stat.get("devices") or []) if d.get("type") == "proxy" and not d.get("blocked")]
    last_srv = str(act_p_devs[0].get("server_uuid") or db_last_srv) if act_p_devs else db_last_srv
    last_srv_name = srv_names_map.get(last_srv, "") if last_srv else ""

    user_info = {
        "id": uid,
        "name": uname,
        "username": username,
        "token": tok,
        "enabled": en,
        "remark": rmk,
        "created_at": cat,
        "user_uuid": u_uuid,
        "max_devices": max_devices,
        "is_online": int(dev_stat.get("proxy_count", 0)) > 0,
        "online_devices": int(dev_stat.get("online_count", 0)),
        "online_proxy_devices": int(dev_stat.get("proxy_count", 0)),
        "online_portal_devices": int(dev_stat.get("portal_count", 0)),
        "last_seen": last_seen_ts,
        "last_seen_ago": max(0, now_u - last_seen_ts) if last_seen_ts > 0 else None,
        "last_seen_server_name": last_srv_name,
        "traffic_stats": personal_traffic,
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
        "status": st,
        "status_text": st_text,
        "profile_title": p_title,
        "sub_url": f"{use_proto}://{use_domain}/sub/{tok}{frag}",
        "clash_url": f"{use_proto}://{use_domain}/sub/{tok}?clash=1{frag}",
        "singbox_url": f"{use_proto}://{use_domain}/sub/{tok}?singbox=1{frag}",
        "tsubasa_url": f"{use_proto}://{use_domain}/sub/{tok}?format=tsubasa{frag}",
    }
    return user_info, user_nodes

