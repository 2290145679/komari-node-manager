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
from datetime import datetime, timedelta, timezone
import config
from config import METRICS_DB, NODES_DB, _db_conn, _traffic_lock, invalidate_stats_cache
from db_ops import get_active_users


def _ensure_period_traffic_tables(conn):
    c = conn.cursor()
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


def _add_period_traffic_rows(cur, scope_type, entity_id, up_delta=0, down_delta=0, total_delta=None, now_dt=None):
    up_d = max(0, int(up_delta or 0))
    dn_d = max(0, int(down_delta or 0))
    tot_d = max(0, int(total_delta)) if total_delta is not None else (up_d + dn_d)
    if tot_d <= 0 and up_d <= 0 and dn_d <= 0:
        return
    dt = now_dt or datetime.now()
    day_key = dt.strftime("%Y-%m-%d")
    month_key = dt.strftime("%Y-%m")
    eid = str(entity_id)
    for p_type, p_key in (("day", day_key), ("month", month_key)):
        cur.execute(
            """
            INSERT INTO traffic_period_usage (period_type, period_key, scope_type, entity_id, up_bytes, down_bytes, total_bytes, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
            ON CONFLICT(period_type, period_key, scope_type, entity_id) DO UPDATE SET
                up_bytes = up_bytes + excluded.up_bytes,
                down_bytes = down_bytes + excluded.down_bytes,
                total_bytes = total_bytes + excluded.total_bytes,
                updated_at = CURRENT_TIMESTAMP
            """,
            (p_type, p_key, scope_type, eid, up_d, dn_d, tot_d),
        )


def _set_period_traffic_row(cur, period_type, period_key, scope_type, entity_id, up_bytes=0, down_bytes=0, total_bytes=None):
    up_v = max(0, int(up_bytes or 0))
    dn_v = max(0, int(down_bytes or 0))
    tot_v = max(0, int(total_bytes)) if total_bytes is not None else (up_v + dn_v)
    cur.execute(
        """
        INSERT INTO traffic_period_usage (period_type, period_key, scope_type, entity_id, up_bytes, down_bytes, total_bytes, updated_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
        ON CONFLICT(period_type, period_key, scope_type, entity_id) DO UPDATE SET
            up_bytes = excluded.up_bytes,
            down_bytes = excluded.down_bytes,
            total_bytes = excluded.total_bytes,
            updated_at = CURRENT_TIMESTAMP
        """,
        (period_type, period_key, scope_type, str(entity_id), up_v, dn_v, tot_v),
    )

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
            _ensure_period_traffic_tables(conn)
            c = conn.cursor()
            c.execute("PRAGMA table_info(subscriptions)")
            has_last_seen = "last_seen" in [r[1] for r in c.fetchall()]
            now_dt = datetime.now()
            now_ts = int(now_dt.timestamp())
            quota_exceeded = False
            for sub_id, delta in traffic_dict.items():
                try:
                    sid = int(sub_id)
                    delta_b = int(delta or 0)
                except (ValueError, TypeError):
                    continue
                if delta_b <= 0:
                    continue
                if has_last_seen:
                    c.execute(
                        "UPDATE subscriptions SET traffic_used_bytes = COALESCE(traffic_used_bytes, 0) + ?, last_seen = MAX(COALESCE(last_seen, 0), ?) WHERE id = ?",
                        (delta_b, now_ts, sid)
                    )
                else:
                    c.execute(
                        "UPDATE subscriptions SET traffic_used_bytes = COALESCE(traffic_used_bytes, 0) + ? WHERE id = ?",
                        (delta_b, sid)
                    )
                target_sid = sid
                if c.rowcount == 0:
                    # Fallback to the first active subscription if sid not explicitly matched
                    row_fb = c.execute("SELECT id FROM subscriptions ORDER BY id ASC LIMIT 1").fetchone()
                    if row_fb:
                        target_sid = int(row_fb[0])
                        if has_last_seen:
                            c.execute(
                                "UPDATE subscriptions SET traffic_used_bytes = COALESCE(traffic_used_bytes, 0) + ?, last_seen = MAX(COALESCE(last_seen, 0), ?) WHERE id = ?",
                                (delta_b, now_ts, target_sid)
                            )
                        else:
                            c.execute(
                                "UPDATE subscriptions SET traffic_used_bytes = COALESCE(traffic_used_bytes, 0) + ? WHERE id = ?",
                                (delta_b, target_sid)
                            )
                    c.execute("SELECT traffic_limit_bytes, traffic_used_bytes FROM subscriptions ORDER BY id ASC LIMIT 1")
                else:
                    c.execute("SELECT traffic_limit_bytes, traffic_used_bytes FROM subscriptions WHERE id = ?", (sid,))
                _add_period_traffic_rows(c, "user", str(target_sid), total_delta=delta_b, now_dt=now_dt)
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
            _ensure_period_traffic_tables(conn)
            c = conn.cursor()
            now_dt = datetime.now()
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
                _add_period_traffic_rows(c, "node", server_uuid, total_delta=server_delta, now_dt=now_dt)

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
            _ensure_period_traffic_tables(conn)
            cur_ym = datetime.now().strftime("%Y-%m")
            _set_period_traffic_row(c, "month", cur_ym, "node", server_uuid, total_bytes=target_bytes)
            conn.commit()
    invalidate_stats_cache()
    return target_bytes


def _backfill_today_nic_from_metrics(server_uuids, start_ms):
    """Best-effort calculation of today's NIC up/down delta from Komari metrics.db rollups."""
    result = {}
    if not server_uuids or not os.path.exists(METRICS_DB):
        return result
    try:
        with _db_conn(METRICS_DB) as conn_m:
            cm = conn_m.cursor()
            placeholders = ",".join("?" * len(server_uuids))
            rows = cm.execute(
                f"""
                SELECT s.entity_id, s.metric_name, r.resolution_id, r.bucket_milli, r.first_val, r.last_val
                FROM metric_series s
                JOIN metric_rollups r ON s.id = r.series_id
                WHERE s.entity_id IN ({placeholders})
                  AND s.metric_name IN ('net.total.up', 'net.total.down')
                  AND r.bucket_milli >= ?
                ORDER BY r.bucket_milli ASC
                """,
                (*server_uuids, int(start_ms)),
            ).fetchall()
    except Exception:
        return result

    grouped = {}
    for eid, mname, res_id, b_ms, f_val, l_val in rows:
        grouped.setdefault((eid, mname), {}).setdefault(int(res_id or 0), []).append((int(b_ms or 0), int(f_val or 0), int(l_val or 0)))

    for (eid, mname), by_res in grouped.items():
        # Pick resolution covering the earliest bucket today (fallback to finest if tied)
        best_res = min(by_res.keys(), key=lambda r: (by_res[r][0][0], r))
        pts = by_res[best_res]
        inc = 0
        prev_val = None
        last_val = 0
        for _b_ms, f_v, l_v in pts:
            if prev_val is None:
                prev_val = f_v
            elif f_v < prev_val:
                # Reboot counter reset between buckets
                inc += max(0, f_v)
                prev_val = f_v
            if l_v >= prev_val:
                inc += (l_v - prev_val)
            else:
                inc += max(0, l_v)
            prev_val = l_v
            last_val = l_v
        result.setdefault(eid, {})[mname] = (max(0, inc), max(0, last_val))
    return result


def sample_nic_traffic_deltas(samples, now_dt=None):
    """
    Record reboot-safe incremental NIC traffic deltas into daily/monthly ledgers.
    samples: list of (server_uuid, cur_raw_up, cur_raw_down, cur_cycle_up, cur_cycle_down)
    """
    if not samples:
        return
    dt = now_dt or datetime.now()
    day_key = dt.strftime("%Y-%m-%d")
    month_key = dt.strftime("%Y-%m")
    start_of_day = dt.replace(hour=0, minute=0, second=0, microsecond=0)
    start_ms = int(start_of_day.timestamp() * 1000)

    with _traffic_lock:
        try:
            with _db_conn(NODES_DB) as conn:
                _ensure_period_traffic_tables(conn)
                c = conn.cursor()
                existing_cp = {
                    r[0]: (int(r[1] or 0), int(r[2] or 0))
                    for r in c.execute("SELECT server_uuid, last_raw_up, last_raw_down FROM server_nic_checkpoints").fetchall()
                }
                missing_uuids = [str(s[0]) for s in samples if s[0] and str(s[0]) not in existing_cp]
                backfill = _backfill_today_nic_from_metrics(missing_uuids, start_ms) if missing_uuids else {}

                for suuid_raw, raw_up, raw_down, cyc_up, cyc_down in samples:
                    suuid = str(suuid_raw or "").strip()
                    if not suuid:
                        continue
                    r_up = max(0, int(raw_up or 0))
                    r_dn = max(0, int(raw_down or 0))
                    c_up = max(0, int(cyc_up or 0))
                    c_dn = max(0, int(cyc_down or 0))

                    if suuid not in existing_cp:
                        # Initialize checkpoint & backfill today's NIC usage from metrics.db when available
                        bf = backfill.get(suuid, {})
                        up_bf_inc, up_bf_last = bf.get("net.total.up", (0, r_up))
                        dn_bf_inc, dn_bf_last = bf.get("net.total.down", (0, r_dn))
                        tail_up = (r_up - up_bf_last) if (bf and r_up >= up_bf_last) else (r_up if bf else 0)
                        tail_dn = (r_dn - dn_bf_last) if (bf and r_dn >= dn_bf_last) else (r_dn if bf else 0)
                        today_up = min(c_up, up_bf_inc + max(0, tail_up)) if c_up > 0 else (up_bf_inc + max(0, tail_up))
                        today_dn = min(c_dn, dn_bf_inc + max(0, tail_dn)) if c_dn > 0 else (dn_bf_inc + max(0, tail_dn))

                        existing_day = c.execute(
                            "SELECT total_bytes FROM traffic_period_usage WHERE period_type='day' AND period_key=? AND scope_type='nic' AND entity_id=?",
                            (day_key, suuid),
                        ).fetchone()
                        if not existing_day and (today_up > 0 or today_dn > 0):
                            _set_period_traffic_row(c, "day", day_key, "nic", suuid, today_up, today_dn)

                        existing_mon = c.execute(
                            "SELECT total_bytes FROM traffic_period_usage WHERE period_type='month' AND period_key=? AND scope_type='nic' AND entity_id=?",
                            (month_key, suuid),
                        ).fetchone()
                        if not existing_mon and (c_up > 0 or c_dn > 0):
                            _set_period_traffic_row(c, "month", month_key, "nic", suuid, c_up, c_dn)

                        c.execute(
                            "INSERT OR REPLACE INTO server_nic_checkpoints (server_uuid, last_raw_up, last_raw_down, updated_at) VALUES (?, ?, ?, CURRENT_TIMESTAMP)",
                            (suuid, r_up, r_dn),
                        )
                    else:
                        last_u, last_d = existing_cp[suuid]
                        # If probe momentarily reported 0/0 while offline, don't reset checkpoint downward!
                        if r_up == 0 and r_dn == 0 and (last_u > 0 or last_d > 0):
                            continue
                        d_up = (r_up - last_u) if r_up >= last_u else r_up
                        d_dn = (r_dn - last_d) if r_dn >= last_d else r_dn
                        if d_up > 0 or d_dn > 0:
                            _add_period_traffic_rows(c, "nic", suuid, up_delta=d_up, down_delta=d_dn, now_dt=dt)
                        if r_up != last_u or r_dn != last_d:
                            c.execute(
                                "UPDATE server_nic_checkpoints SET last_raw_up = ?, last_raw_down = ?, updated_at = CURRENT_TIMESTAMP WHERE server_uuid = ?",
                                (r_up, r_dn, suuid),
                            )
                conn.commit()
        except Exception as e:
            print(f"[Traffic] Failed to sample NIC period deltas: {e}")


def reset_period_nic_month(target_uuid="all", now_dt=None):
    """Reset current month NIC period traffic when admin resets traffic baselines."""
    dt = now_dt or datetime.now()
    month_key = dt.strftime("%Y-%m")
    with _traffic_lock:
        try:
            with _db_conn(NODES_DB) as conn:
                _ensure_period_traffic_tables(conn)
                if target_uuid == "all" or not target_uuid:
                    conn.execute(
                        "DELETE FROM traffic_period_usage WHERE period_type='month' AND period_key=? AND scope_type='nic'",
                        (month_key,),
                    )
                else:
                    conn.execute(
                        "DELETE FROM traffic_period_usage WHERE period_type='month' AND period_key=? AND scope_type='nic' AND entity_id=?",
                        (month_key, str(target_uuid)),
                    )
                conn.commit()
        except Exception as e:
            print(f"[Traffic] Failed to reset period NIC month: {e}")


def get_traffic_rankings(period_type="day", period_key=None, live_servers=None, users_list=None, now_dt=None):
    """Build daily or monthly traffic rankings across NIC, Node, and User scopes."""
    dt = now_dt or datetime.now()
    ptype = "month" if str(period_type or "").lower() == "month" else "day"
    today_key = dt.strftime("%Y-%m-%d")
    cur_month_key = dt.strftime("%Y-%m")
    pkey = str(period_key or "").strip()
    if ptype == "day":
        if not re.match(r"^\d{4}-\d{2}-\d{2}$", pkey):
            pkey = today_key
        is_current = (pkey == today_key)
    else:
        if not re.match(r"^\d{4}-\d{2}$", pkey):
            pkey = cur_month_key
        is_current = (pkey == cur_month_key)

    srv_map = {str(s.get("uuid")): s for s in (live_servers or []) if s.get("uuid")}
    usr_map = {str(u.get("id")): u for u in (users_list or []) if u.get("id") is not None}

    with _db_conn(NODES_DB) as conn:
        _ensure_period_traffic_tables(conn)
        c = conn.cursor()
        rows = c.execute(
            """
            SELECT scope_type, entity_id, up_bytes, down_bytes, total_bytes
            FROM traffic_period_usage
            WHERE period_type = ? AND period_key = ?
            """,
            (ptype, pkey),
        ).fetchall()
        day_rows = c.execute(
            "SELECT DISTINCT period_key FROM traffic_period_usage WHERE period_type = 'day' ORDER BY period_key DESC LIMIT 31"
        ).fetchall()
        month_rows = c.execute(
            "SELECT DISTINCT period_key FROM traffic_period_usage WHERE period_type = 'month' ORDER BY period_key DESC LIMIT 12"
        ).fetchall()
        trend_start = (dt - timedelta(days=13)).strftime("%Y-%m-%d")
        trend_rows = c.execute(
            """
            SELECT period_key, scope_type, COALESCE(SUM(up_bytes), 0), COALESCE(SUM(down_bytes), 0), COALESCE(SUM(total_bytes), 0)
            FROM traffic_period_usage
            WHERE period_type = 'day' AND period_key >= ? AND period_key <= ?
            GROUP BY period_key, scope_type
            ORDER BY period_key ASC
            """,
            (trend_start, today_key),
        ).fetchall()

    avail_days = sorted({today_key, *(r[0] for r in day_rows if r and r[0])}, reverse=True)[:31]
    avail_months = sorted({cur_month_key, *(r[0] for r in month_rows if r and r[0])}, reverse=True)[:12]

    ledger = {"nic": {}, "node": {}, "user": {}}
    for stype, eid, up_b, dn_b, tot_b in rows:
        if stype in ledger:
            ledger[stype][str(eid)] = (int(up_b or 0), int(dn_b or 0), int(tot_b or 0))

    # 1. NIC Ranking
    nic_items = []
    seen_nic = set()
    for suuid, s in srv_map.items():
        seen_nic.add(suuid)
        l_up, l_dn, l_tot = ledger["nic"].get(suuid, (0, 0, 0))
        if ptype == "month" and is_current:
            up_b = int(s.get("traffic_up") or 0)
            dn_b = int(s.get("traffic_down") or 0)
            tot_b = int(s.get("traffic_total") or (up_b + dn_b))
        else:
            up_b, dn_b, tot_b = l_up, l_dn, l_tot
        nic_items.append({
            "id": suuid,
            "name": s.get("name") or suuid[:8],
            "ip": s.get("ipv4") or s.get("ipv6") or "",
            "up_bytes": up_b,
            "down_bytes": dn_b,
            "total_bytes": tot_b,
            "in_rate": int(s.get("in_rate") or 0) if is_current else 0,
            "out_rate": int(s.get("out_rate") or 0) if is_current else 0,
        })
    for suuid, (up_b, dn_b, tot_b) in ledger["nic"].items():
        if suuid not in seen_nic and tot_b > 0:
            nic_items.append({
                "id": suuid,
                "name": f"已归档服务器 ({suuid[:8]})",
                "ip": "",
                "up_bytes": up_b,
                "down_bytes": dn_b,
                "total_bytes": tot_b,
                "in_rate": 0,
                "out_rate": 0,
            })
    nic_items.sort(key=lambda x: x["total_bytes"], reverse=True)

    # 2. Node Proxy Ranking
    node_items = []
    seen_node = set()
    for suuid, s in srv_map.items():
        seen_node.add(suuid)
        _, _, l_tot = ledger["node"].get(suuid, (0, 0, 0))
        live_node_tot = int(s.get("node_traffic_total") or 0)
        tot_b = max(l_tot, live_node_tot) if (ptype == "month" and is_current) else l_tot
        node_items.append({
            "id": suuid,
            "uuid": suuid,
            "name": s.get("name") or suuid[:8],
            "ip": s.get("ipv4") or s.get("ipv6") or "",
            "total_bytes": tot_b,
            "nodes_traffic": (s.get("nodes_traffic") or []) if (ptype == "month" and is_current) else [],
            "node_count": len(s.get("nodes_traffic") or []),
        })
    for suuid, (_, _, tot_b) in ledger["node"].items():
        if suuid not in seen_node and tot_b > 0:
            node_items.append({
                "id": suuid,
                "uuid": suuid,
                "name": f"已归档服务器 ({suuid[:8]})",
                "ip": "",
                "total_bytes": tot_b,
                "nodes_traffic": [],
                "node_count": 0,
            })
    node_items.sort(key=lambda x: x["total_bytes"], reverse=True)

    # 3. User Ranking
    user_items = []
    seen_user = set()
    for uid_str, u in usr_map.items():
        seen_user.add(uid_str)
        _, _, l_tot = ledger["user"].get(uid_str, (0, 0, 0))
        live_u_tot = int(u.get("traffic_used_bytes") or 0)
        tot_b = max(l_tot, live_u_tot) if (ptype == "month" and is_current) else l_tot
        user_items.append({
            "id": u.get("id"),
            "name": u.get("name") or u.get("username") or f"用户 {uid_str}",
            "username": u.get("username") or "",
            "remark": u.get("remark") or "",
            "enabled": bool(u.get("enabled", True)),
            "total_bytes": tot_b,
            "traffic_limit_bytes": int(u.get("traffic_limit_bytes") or 0),
            "is_online": bool(u.get("is_online", False)),
            "online_proxy_devices": int(u.get("online_proxy_devices") or 0),
            "online_portal_devices": int(u.get("online_portal_devices") or 0),
            "last_seen": int(u.get("last_seen") or 0),
            "last_seen_ago": u.get("last_seen_ago"),
            "last_seen_ip": u.get("last_seen_ip") or "",
            "last_seen_server_name": u.get("last_seen_server_name") or "",
        })
    for uid_str, (_, _, tot_b) in ledger["user"].items():
        if uid_str not in seen_user and tot_b > 0:
            user_items.append({
                "id": uid_str,
                "name": f"已删除用户 #{uid_str}",
                "username": "",
                "remark": "",
                "enabled": False,
                "total_bytes": tot_b,
                "traffic_limit_bytes": 0,
                "is_online": False,
                "online_proxy_devices": 0,
                "online_portal_devices": 0,
                "last_seen": 0,
                "last_seen_ago": None,
                "last_seen_ip": "",
                "last_seen_server_name": "",
            })
    user_items.sort(key=lambda x: x["total_bytes"], reverse=True)

    # 4. 14-day Daily Traffic Trend (oldest -> today)
    trend_map = {}
    for pk, stype, u_b, d_b, t_b in trend_rows:
        bucket = trend_map.setdefault(str(pk), {"nic_bytes": 0, "nic_up": 0, "nic_down": 0, "node_bytes": 0, "user_bytes": 0})
        if stype == "nic":
            bucket["nic_bytes"] += int(t_b or 0)
            bucket["nic_up"] += int(u_b or 0)
            bucket["nic_down"] += int(d_b or 0)
        elif stype == "node":
            bucket["node_bytes"] += int(t_b or 0)
        elif stype == "user":
            bucket["user_bytes"] += int(t_b or 0)

    daily_trend = []
    for offset in range(13, -1, -1):
        d_str = (dt - timedelta(days=offset)).strftime("%Y-%m-%d")
        b = trend_map.get(d_str, {})
        daily_trend.append({
            "date": d_str,
            "label": d_str[5:],
            "nic_bytes": int(b.get("nic_bytes", 0)),
            "nic_up": int(b.get("nic_up", 0)),
            "nic_down": int(b.get("nic_down", 0)),
            "node_bytes": int(b.get("node_bytes", 0)),
            "user_bytes": int(b.get("user_bytes", 0)),
        })

    # 5. Activity Highlights (Most Active User & Busiest Server)
    online_users_cnt = sum(1 for u in user_items if u.get("is_online"))
    online_devs_cnt = sum(int(u.get("online_proxy_devices") or 0) for u in user_items)
    active_user_candidates = [
        u for u in user_items
        if u.get("is_online") or int(u.get("total_bytes") or 0) > 0 or int(u.get("last_seen") or 0) > 0
    ]
    most_active_user = None
    if active_user_candidates:
        best_u = max(
            active_user_candidates,
            key=lambda u: (
                1 if u.get("is_online") else 0,
                int(u.get("online_proxy_devices") or 0),
                int(u.get("total_bytes") or 0),
                int(u.get("last_seen") or 0),
            ),
        )
        most_active_user = {
            "id": best_u.get("id"),
            "name": best_u.get("name"),
            "username": best_u.get("username"),
            "is_online": bool(best_u.get("is_online")),
            "online_proxy_devices": int(best_u.get("online_proxy_devices") or 0),
            "total_bytes": int(best_u.get("total_bytes") or 0),
            "last_seen": int(best_u.get("last_seen") or 0),
            "last_seen_ago": best_u.get("last_seen_ago"),
            "last_seen_server_name": best_u.get("last_seen_server_name") or "",
        }

    nic_by_id = {x["id"]: x["total_bytes"] for x in nic_items}
    node_by_id = {x["id"]: x["total_bytes"] for x in node_items}
    server_candidates = []
    for s in (live_servers or []):
        suuid = str(s.get("uuid") or "")
        if not suuid:
            continue
        in_r = int(s.get("in_rate") or 0)
        out_r = int(s.get("out_rate") or 0)
        n_b = int(node_by_id.get(suuid, 0))
        c_b = int(nic_by_id.get(suuid, 0))
        server_candidates.append({
            "uuid": suuid,
            "name": s.get("name") or suuid[:8],
            "ip": s.get("ipv4") or s.get("ipv6") or "",
            "server_online": bool(s.get("server_online") or s.get("probe_online") or s.get("singbox_online")),
            "in_rate": in_r,
            "out_rate": out_r,
            "rate_total": in_r + out_r,
            "cpu_usage": round(float(s.get("cpu_usage") or 0), 1),
            "ram_pct": round(float(s.get("ram_pct") or 0), 1),
            "nic_bytes": c_b,
            "node_bytes": n_b,
        })
    if not server_candidates and nic_items:
        for ni in nic_items:
            suuid = str(ni.get("id") or "")
            server_candidates.append({
                "uuid": suuid,
                "name": ni.get("name") or suuid[:8],
                "ip": ni.get("ip") or "",
                "server_online": True,
                "in_rate": int(ni.get("in_rate") or 0),
                "out_rate": int(ni.get("out_rate") or 0),
                "rate_total": int(ni.get("in_rate") or 0) + int(ni.get("out_rate") or 0),
                "cpu_usage": 0.0,
                "ram_pct": 0.0,
                "nic_bytes": int(ni.get("total_bytes") or 0),
                "node_bytes": int(node_by_id.get(suuid, 0)),
            })
    busiest_server = None
    if server_candidates:
        busiest_server = max(
            server_candidates,
            key=lambda s: (
                1 if s["server_online"] else 0,
                s["node_bytes"],
                s["rate_total"],
                s["cpu_usage"],
            ),
        )

    return {
        "ok": True,
        "period_type": ptype,
        "period_key": pkey,
        "is_current_period": is_current,
        "available_days": avail_days,
        "available_months": avail_months,
        "daily_trend": daily_trend,
        "highlights": {
            "online_user_count": online_users_cnt,
            "online_device_count": online_devs_cnt,
            "most_active_user": most_active_user,
            "busiest_server": busiest_server,
        },
        "nic": {
            "total_bytes": sum(x["total_bytes"] for x in nic_items),
            "total_up": sum(x["up_bytes"] for x in nic_items),
            "total_down": sum(x["down_bytes"] for x in nic_items),
            "items": nic_items,
        },
        "node": {
            "total_bytes": sum(x["total_bytes"] for x in node_items),
            "items": node_items,
        },
        "user": {
            "total_bytes": sum(x["total_bytes"] for x in user_items),
            "items": user_items,
        },
    }


def get_user_personal_traffic_stats(sub_id, fallback_total_bytes=0, now_dt=None):
    """Return personal daily trend (14d), monthly history (6m), today/yesterday/month totals for one user."""
    dt = now_dt or datetime.now()
    today_key = dt.strftime("%Y-%m-%d")
    yest_key = (dt - timedelta(days=1)).strftime("%Y-%m-%d")
    cur_month_key = dt.strftime("%Y-%m")
    trend_start = (dt - timedelta(days=13)).strftime("%Y-%m-%d")
    eid = str(sub_id)

    day_map = {}
    month_map = {}
    with _db_conn(NODES_DB) as conn:
        _ensure_period_traffic_tables(conn)
        c = conn.cursor()
        for pk, tot_b in c.execute(
            """
            SELECT period_key, COALESCE(total_bytes, 0)
            FROM traffic_period_usage
            WHERE period_type = 'day' AND scope_type = 'user' AND entity_id = ?
              AND period_key >= ? AND period_key <= ?
            """,
            (eid, trend_start, today_key),
        ).fetchall():
            day_map[str(pk)] = int(tot_b or 0)

        for pk, tot_b in c.execute(
            """
            SELECT period_key, COALESCE(total_bytes, 0)
            FROM traffic_period_usage
            WHERE period_type = 'month' AND scope_type = 'user' AND entity_id = ?
            ORDER BY period_key DESC LIMIT 6
            """,
            (eid,),
        ).fetchall():
            month_map[str(pk)] = int(tot_b or 0)

    daily_trend = []
    for offset in range(13, -1, -1):
        d_str = (dt - timedelta(days=offset)).strftime("%Y-%m-%d")
        daily_trend.append({
            "date": d_str,
            "label": d_str[5:],
            "bytes": int(day_map.get(d_str, 0)),
        })

    today_bytes = int(day_map.get(today_key, 0))
    yesterday_bytes = int(day_map.get(yest_key, 0))
    month_bytes = int(month_map.get(cur_month_key, 0))
    if month_bytes == 0 and today_bytes > 0:
        month_bytes = today_bytes
    if cur_month_key not in month_map:
        month_map[cur_month_key] = month_bytes

    monthly_history = [
        {"month": mk, "bytes": int(month_map[mk])}
        for mk in sorted(month_map.keys(), reverse=True)[:6]
    ]

    return {
        "today_bytes": today_bytes,
        "today_formatted": config.format_bytes(today_bytes),
        "yesterday_bytes": yesterday_bytes,
        "yesterday_formatted": config.format_bytes(yesterday_bytes),
        "month_bytes": month_bytes,
        "month_formatted": config.format_bytes(month_bytes),
        "total_bytes": int(fallback_total_bytes or 0),
        "daily_trend": daily_trend,
        "monthly_history": monthly_history,
    }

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

