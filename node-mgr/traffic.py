"""User & node traffic accounting, Clash API collector, and traffic calibration."""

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
from config import NODES_DB, _db_conn, _traffic_lock, invalidate_stats_cache
from db_ops import get_active_users

def record_user_traffic(traffic_dict):
    """
    traffic_dict: dict of { sub_id (int or str): delta_bytes (int) }
    Updates subscriptions table with real-time consumed bytes, and enforces quota cutoffs.
    """
    if not traffic_dict:
        return
    with _traffic_lock:
        try:
            conn = sqlite3.connect(NODES_DB)
            c = conn.cursor()
            quota_exceeded = False
            for sub_id, delta in traffic_dict.items():
                try:
                    sid = int(sub_id)
                    delta_b = int(delta or 0)
                except (ValueError, TypeError):
                    continue
                if delta_b <= 0:
                    continue
                c.execute(
                    "UPDATE subscriptions SET traffic_used_bytes = COALESCE(traffic_used_bytes, 0) + ? WHERE id = ?",
                    (delta_b, sid)
                )
                if c.rowcount == 0:
                    # Fallback to the first active subscription if sid not explicitly matched
                    c.execute(
                        "UPDATE subscriptions SET traffic_used_bytes = COALESCE(traffic_used_bytes, 0) + ? WHERE id = (SELECT id FROM subscriptions ORDER BY id ASC LIMIT 1)",
                        (delta_b,)
                    )
                    c.execute("SELECT traffic_limit_bytes, traffic_used_bytes FROM subscriptions ORDER BY id ASC LIMIT 1")
                else:
                    c.execute("SELECT traffic_limit_bytes, traffic_used_bytes FROM subscriptions WHERE id = ?", (sid,))
                row = c.fetchone()
                if row and row[0] is not None and row[1] is not None:
                    limit_b = int(row[0] or 0)
                    used_b = int(row[1] or 0)
                    if limit_b > 0 and used_b >= limit_b:
                        quota_exceeded = True
            conn.commit()
            conn.close()

            if quota_exceeded:
                get_active_users(force_refresh=True)
                terminate_clash_connections()
        except Exception as e:
            print(f"[Traffic] Failed to record traffic: {e}")

def record_server_node_traffic(server_uuid, server_delta, node_deltas=None):
    if not server_uuid:
        return
    with _traffic_lock:
        try:
            conn = sqlite3.connect(NODES_DB)
            c = conn.cursor()
            c.execute('''
                CREATE TABLE IF NOT EXISTS server_node_traffic (
                    server_uuid TEXT PRIMARY KEY,
                    traffic_used_bytes INTEGER DEFAULT 0,
                    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
            ''')
            c.execute("PRAGMA table_info(nodes)")
            cols = [r[1] for r in c.fetchall()]
            if 'traffic_used_bytes' not in cols:
                c.execute("ALTER TABLE nodes ADD COLUMN traffic_used_bytes INTEGER DEFAULT 0")

            # 1. Update server total node traffic
            if server_delta and server_delta > 0:
                c.execute("""
                    INSERT INTO server_node_traffic (server_uuid, traffic_used_bytes, updated_at)
                    VALUES (?, ?, CURRENT_TIMESTAMP)
                    ON CONFLICT(server_uuid) DO UPDATE SET
                    traffic_used_bytes = traffic_used_bytes + excluded.traffic_used_bytes,
                    updated_at = CURRENT_TIMESTAMP
                """, (server_uuid, server_delta))

            # 2. Update specific node traffic if reported
            updated_node_ids = set()
            if node_deltas and isinstance(node_deltas, dict):
                for nid_key, d_bytes in node_deltas.items():
                    try:
                        d_val = int(d_bytes or 0)
                        if d_val <= 0:
                            continue
                        nid_int = int(nid_key)
                        c.execute("SELECT id FROM nodes WHERE id = ? AND server_uuid = ?", (nid_int, server_uuid))
                        row = c.fetchone()
                        if row:
                            c.execute("UPDATE nodes SET traffic_used_bytes = COALESCE(traffic_used_bytes, 0) + ? WHERE id = ?", (d_val, nid_int))
                            updated_node_ids.add(nid_int)
                        else:
                            c.execute("SELECT id FROM nodes WHERE port = ? AND server_uuid = ?", (nid_int, server_uuid))
                            row = c.fetchone()
                            if row:
                                c.execute("UPDATE nodes SET traffic_used_bytes = COALESCE(traffic_used_bytes, 0) + ? WHERE id = ?", (d_val, row[0]))
                                updated_node_ids.add(row[0])
                    except Exception:
                        pass

            # If specific node_deltas were empty or not matched, distribute server_delta across server's enabled nodes
            if server_delta and server_delta > 0 and not updated_node_ids:
                c.execute("SELECT id FROM nodes WHERE server_uuid = ? AND enabled = 1", (server_uuid,))
                s_nodes = [r[0] for r in c.fetchall()]
                if s_nodes:
                    per_node = server_delta // len(s_nodes)
                    if per_node > 0:
                        for nid in s_nodes:
                            c.execute("UPDATE nodes SET traffic_used_bytes = COALESCE(traffic_used_bytes, 0) + ? WHERE id = ?", (per_node, nid))

            conn.commit()
            conn.close()
        except Exception as e:
            print(f"[Traffic] Failed to record server node traffic: {e}")

def calibrate_server_node_traffic(server_uuid, traffic_bytes):
    """Calibrate recorded node proxy traffic for a server and proportionally align its nodes."""
    if not server_uuid:
        raise ValueError("missing server uuid")
    target_bytes = max(0, int(traffic_bytes))
    with _traffic_lock:
        with _db_conn(NODES_DB) as conn:
            c = conn.cursor()
            c.execute('''
                CREATE TABLE IF NOT EXISTS server_node_traffic (
                    server_uuid TEXT PRIMARY KEY,
                    traffic_used_bytes INTEGER DEFAULT 0,
                    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
            ''')
            c.execute("PRAGMA table_info(nodes)")
            cols = [r[1] for r in c.fetchall()]
            if "traffic_used_bytes" not in cols:
                c.execute("ALTER TABLE nodes ADD COLUMN traffic_used_bytes INTEGER DEFAULT 0")

            c.execute("""
                INSERT INTO server_node_traffic (server_uuid, traffic_used_bytes, updated_at)
                VALUES (?, ?, CURRENT_TIMESTAMP)
                ON CONFLICT(server_uuid) DO UPDATE SET
                traffic_used_bytes = excluded.traffic_used_bytes,
                updated_at = CURRENT_TIMESTAMP
            """, (server_uuid, target_bytes))

            c.execute("SELECT id, COALESCE(traffic_used_bytes, 0), COALESCE(enabled, 1) FROM nodes WHERE server_uuid = ? ORDER BY id ASC", (server_uuid,))
            rows = c.fetchall()
            if rows:
                cur_sum = sum(max(0, int(r[1])) for r in rows)
                if cur_sum > 0:
                    allocs = [(r[0], (target_bytes * max(0, int(r[1]))) // cur_sum) for r in rows]
                    rem = target_bytes - sum(a[1] for a in allocs)
                    if rem != 0:
                        max_idx = max(range(len(rows)), key=lambda i: max(0, int(rows[i][1])))
                        allocs[max_idx] = (allocs[max_idx][0], allocs[max_idx][1] + rem)
                else:
                    active_ids = [r[0] for r in rows if r[2]] or [r[0] for r in rows]
                    per = target_bytes // len(active_ids)
                    rem = target_bytes % len(active_ids)
                    active_map = {nid: per + (rem if i == 0 else 0) for i, nid in enumerate(active_ids)}
                    allocs = [(r[0], active_map.get(r[0], 0)) for r in rows]
                c.executemany("UPDATE nodes SET traffic_used_bytes = ? WHERE id = ?", [(val, nid) for nid, val in allocs])
            conn.commit()
    invalidate_stats_cache()
    return target_bytes

def terminate_clash_connections():
    try:
        req = urllib.request.Request("http://127.0.0.1:9090/connections", method="DELETE")
        urllib.request.urlopen(req, timeout=1)
    except Exception:
        pass

class TrafficCollector:
    def __init__(self, clash_api_url="http://127.0.0.1:9090"):
        self.clash_api_url = clash_api_url
        self.tracked_conns = {}  # conn_id: (upload, download, sub_id)
        self.last_global_total = None
        self.last_active_sub_id = None
        self.recent_subs = {}  # sub_id_str: timestamp

    def extract_sub_id(self, c):
        meta = c.get("metadata") or {}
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
        return None

    def poll_once(self):
        try:
            req = urllib.request.Request(f"{self.clash_api_url}/connections")
            with urllib.request.urlopen(req, timeout=2) as resp:
                data = json.loads(resp.read().decode())
        except Exception:
            self.tracked_conns.clear()
            self.last_global_total = None
            return {}

        dl_total = int(data.get("downloadTotal") or 0)
        up_total = int(data.get("uploadTotal") or 0)
        global_total = dl_total + up_total

        connections = data.get("connections", [])
        current_ids = set()
        user_deltas = {}
        sum_active_deltas = 0
        now = time.time()

        for c in connections:
            conn_id = c.get("id")
            if not conn_id:
                continue
            current_ids.add(conn_id)

            sub_id = self.extract_sub_id(c)
            if sub_id is None and conn_id in self.tracked_conns:
                sub_id = self.tracked_conns[conn_id][2]

            u = int(c.get("upload") or 0)
            d = int(c.get("download") or 0)

            if conn_id in self.tracked_conns:
                last_u, last_d, _ = self.tracked_conns[conn_id]
                delta_u = max(0, u - last_u)
                delta_d = max(0, d - last_d)
            else:
                delta_u = u
                delta_d = d

            self.tracked_conns[conn_id] = (u, d, sub_id)
            delta = delta_u + delta_d

            if sub_id is not None:
                sid_str = str(sub_id)
                self.recent_subs[sid_str] = now
                self.last_active_sub_id = sub_id
                if delta > 0:
                    user_deltas[sub_id] = user_deltas.get(sub_id, 0) + delta
                    sum_active_deltas += delta
            else:
                sum_active_deltas += delta

        # Clean closed connections
        closed_ids = [cid for cid in self.tracked_conns if cid not in current_ids]
        for cid in closed_ids:
            del self.tracked_conns[cid]

        # Attribute unaccounted bytes from short-lived connections
        if self.last_global_total is not None:
            if global_total < self.last_global_total:
                # Core restarted
                self.tracked_conns.clear()
                self.last_global_total = global_total
            elif global_total >= self.last_global_total:
                global_delta = global_total - self.last_global_total
                if global_delta > sum_active_deltas:
                    unaccounted = global_delta - sum_active_deltas
                    if len(user_deltas) == 1:
                        target_sub = next(iter(user_deltas.keys()))
                        user_deltas[target_sub] = user_deltas.get(target_sub, 0) + unaccounted
                    elif len(user_deltas) > 1:
                        total_active = sum(user_deltas.values()) or 1
                        for uid in list(user_deltas.keys()):
                            user_deltas[uid] += int(unaccounted * (user_deltas[uid] / total_active))
                    else:
                        target_sub = self.last_active_sub_id
                        if not target_sub and self.recent_subs:
                            try:
                                target_sub = int(max(self.recent_subs.keys(), key=lambda k: self.recent_subs[k]))
                            except Exception:
                                target_sub = 1
                        if not target_sub:
                            target_sub = 1
                        user_deltas[target_sub] = user_deltas.get(target_sub, 0) + unaccounted

        self.last_global_total = global_total
        self.recent_subs = {k: v for k, v in self.recent_subs.items() if now - v < 300}
        return user_deltas

def run_traffic_collector():
    collector = TrafficCollector(clash_api_url="http://127.0.0.1:9090")
    while True:
        try:
            deltas = collector.poll_once()
            if deltas:
                record_user_traffic(deltas)
        except Exception:
            pass
        time.sleep(2)

