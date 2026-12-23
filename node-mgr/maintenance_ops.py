"""Log management, SQLite integrity diagnostics, retention pruning, and disk usage alerts."""

import json
import os
import re
import shutil
import sqlite3
import subprocess
import time
from datetime import datetime, timedelta

import config
import backup_ops


DEFAULT_MAINTENANCE_CONFIG = {
    "disk_warn_pct": 85,
    "journal_max_mb": 300,
    "audit_retain_days": 30,
    "auto_maintenance_enabled": True,
}


def get_maintenance_configs():
    """Load log & database maintenance settings from NODES_DB."""
    cfg = dict(DEFAULT_MAINTENANCE_CONFIG)
    if not os.path.exists(config.NODES_DB):
        return cfg
    try:
        with config._db_conn(config.NODES_DB) as conn:
            c = conn.cursor()
            c.execute(
                "CREATE TABLE IF NOT EXISTS notification_states "
                "(state_key TEXT PRIMARY KEY, state_val TEXT, updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP)"
            )
            row = c.execute("SELECT state_val FROM notification_states WHERE state_key = 'maintenance_config'").fetchone()
            if row and row[0]:
                loaded = json.loads(row[0])
                if isinstance(loaded, dict):
                    cfg.update(loaded)
    except Exception:
        pass
    try:
        cfg["disk_warn_pct"] = max(50, min(98, int(cfg.get("disk_warn_pct") or 85)))
    except (TypeError, ValueError):
        cfg["disk_warn_pct"] = 85
    try:
        cfg["journal_max_mb"] = max(50, min(2048, int(cfg.get("journal_max_mb") or 300)))
    except (TypeError, ValueError):
        cfg["journal_max_mb"] = 300
    try:
        cfg["audit_retain_days"] = max(7, min(365, int(cfg.get("audit_retain_days") or 30)))
    except (TypeError, ValueError):
        cfg["audit_retain_days"] = 30
    cfg["auto_maintenance_enabled"] = bool(cfg.get("auto_maintenance_enabled", True))
    return cfg


def save_maintenance_configs(payload):
    """Persist maintenance configuration settings to NODES_DB."""
    cur = get_maintenance_configs()
    if isinstance(payload, dict):
        if "disk_warn_pct" in payload:
            try:
                cur["disk_warn_pct"] = max(50, min(98, int(payload["disk_warn_pct"])))
            except (TypeError, ValueError):
                pass
        if "journal_max_mb" in payload:
            try:
                cur["journal_max_mb"] = max(50, min(2048, int(payload["journal_max_mb"])))
            except (TypeError, ValueError):
                pass
        if "audit_retain_days" in payload:
            try:
                cur["audit_retain_days"] = max(7, min(365, int(payload["audit_retain_days"])))
            except (TypeError, ValueError):
                pass
        if "auto_maintenance_enabled" in payload:
            cur["auto_maintenance_enabled"] = bool(payload["auto_maintenance_enabled"])

    os.makedirs(os.path.dirname(config.NODES_DB), exist_ok=True)
    with config._db_conn(config.NODES_DB) as conn:
        c = conn.cursor()
        c.execute(
            "CREATE TABLE IF NOT EXISTS notification_states "
            "(state_key TEXT PRIMARY KEY, state_val TEXT, updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP)"
        )
        c.execute(
            "INSERT OR REPLACE INTO notification_states (state_key, state_val, updated_at) "
            "VALUES ('maintenance_config', ?, CURRENT_TIMESTAMP)",
            (json.dumps(cur, ensure_ascii=False),),
        )
        conn.commit()
    return cur


def _dir_size_bytes(path):
    total = 0
    count = 0
    if not path or not os.path.exists(path):
        return 0, 0
    for root, _, files in os.walk(path):
        for fn in files:
            fp = os.path.join(root, fn)
            try:
                total += os.path.getsize(fp)
                count += 1
            except OSError:
                pass
    return total, count


def _parse_size_str_to_bytes(val_str, unit_str):
    num = float(val_str)
    u = (unit_str or "B").upper()
    mult = {
        "B": 1,
        "K": 1024, "KB": 1024, "KI": 1024, "KIB": 1024,
        "M": 1024 ** 2, "MB": 1024 ** 2, "MI": 1024 ** 2, "MIB": 1024 ** 2,
        "G": 1024 ** 3, "GB": 1024 ** 3, "GI": 1024 ** 3, "GIB": 1024 ** 3,
        "T": 1024 ** 4, "TB": 1024 ** 4, "TI": 1024 ** 4, "TIB": 1024 ** 4,
    }.get(u, 1)
    return int(num * mult)


def get_journal_disk_usage_bytes():
    """Measure systemd journald disk footprint safely."""
    if shutil.which("journalctl") and not os.environ.get("KOMARI_SKIP_SYSTEMD"):
        try:
            res = subprocess.run(["journalctl", "--disk-usage"], capture_output=True, text=True, timeout=5)
            txt = (res.stdout or res.stderr or "").strip()
            m = re.search(r"([0-9]+(?:\.[0-9]+)?)\s*([KMGT]?i?B?)\b", txt, re.IGNORECASE)
            if m:
                return _parse_size_str_to_bytes(m.group(1), m.group(2))
        except Exception:
            pass
    jdir = os.environ.get("KOMARI_JOURNAL_DIR", "/var/log/journal")
    sz, _ = _dir_size_bytes(jdir)
    return sz


def _check_single_sqlite(db_path, full=False):
    if not db_path or not os.path.exists(db_path):
        return {"exists": False, "size_bytes": 0, "wal_bytes": 0, "status": "missing", "detail": "文件不存在"}

    size_bytes = os.path.getsize(db_path)
    wal_bytes = 0
    for ext in ("-wal", "-shm"):
        sp = db_path + ext
        if os.path.exists(sp):
            wal_bytes += os.path.getsize(sp)

    status = "unchecked"
    detail = ""
    try:
        conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=5)
        try:
            pragma_sql = "PRAGMA integrity_check" if full else "PRAGMA quick_check"
            rows = conn.execute(pragma_sql).fetchall()
            msgs = [str(r[0]) for r in rows if r]
            status = "ok" if msgs == ["ok"] else "error"
            detail = "ok" if status == "ok" else "; ".join(msgs[:5])
        finally:
            conn.close()
    except Exception as ex:
        status = "error"
        detail = str(ex)

    return {
        "exists": True,
        "size_bytes": size_bytes,
        "wal_bytes": wal_bytes,
        "status": status,
        "detail": detail,
    }


def run_sqlite_integrity_check(full=True):
    """Run SQLite quick_check or integrity_check across core databases and persist report."""
    targets = {
        "nodes.db": config.NODES_DB,
        "komari.db": config.KOMARI_DB,
        "metrics.db": config.METRICS_DB,
    }
    report = {}
    all_ok = True
    for name, path in targets.items():
        info = _check_single_sqlite(path, full=full)
        report[name] = info
        if info["exists"] and info["status"] != "ok":
            all_ok = False

    payload = {
        "checked_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "full": bool(full),
        "all_ok": all_ok,
        "databases": report,
    }
    if os.path.exists(config.NODES_DB):
        try:
            with config._db_conn(config.NODES_DB) as conn:
                c = conn.cursor()
                c.execute(
                    "INSERT OR REPLACE INTO notification_states (state_key, state_val, updated_at) "
                    "VALUES ('maintenance_last_check', ?, CURRENT_TIMESTAMP)",
                    (json.dumps(payload, ensure_ascii=False),),
                )
                conn.commit()
        except Exception:
            pass
    return payload


def _get_cached_integrity_report():
    if os.path.exists(config.NODES_DB):
        try:
            with config._db_conn(config.NODES_DB) as conn:
                row = conn.execute(
                    "SELECT state_val FROM notification_states WHERE state_key = 'maintenance_last_check'"
                ).fetchone()
                if row and row[0]:
                    return json.loads(row[0])
        except Exception:
            pass
    return None


def get_maintenance_status(run_check=False):
    """Collect disk, journald, Nginx log, backup storage, and SQLite DB health telemetry."""
    cfg = get_maintenance_configs()
    target_dir = config.DATA_DIR if os.path.exists(config.DATA_DIR) else "/"
    du = shutil.disk_usage(target_dir)
    used_pct = round((du.used / du.total) * 100, 1) if du.total else 0.0

    nginx_log_dir = os.environ.get("KOMARI_NGINX_LOG_DIR", "/var/log/nginx")
    nginx_bytes, nginx_files = _dir_size_bytes(nginx_log_dir)
    journal_bytes = get_journal_disk_usage_bytes()
    backup_bytes, backup_files = _dir_size_bytes(backup_ops.get_backup_dir())

    if run_check:
        db_report = run_sqlite_integrity_check(full=False)
    else:
        cached = _get_cached_integrity_report()
        # Refresh sizes live while keeping cached integrity result
        live_sizes = {
            "nodes.db": _check_single_sqlite(config.NODES_DB, full=False),
            "komari.db": _check_single_sqlite(config.KOMARI_DB, full=False),
            "metrics.db": _check_single_sqlite(config.METRICS_DB, full=False),
        }
        if cached and isinstance(cached.get("databases"), dict):
            for k, v in live_sizes.items():
                if k in cached["databases"]:
                    v["last_integrity"] = cached["databases"][k].get("status", v["status"])
        db_report = {
            "checked_at": (cached or {}).get("checked_at") or datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "all_ok": all(v["status"] == "ok" for v in live_sizes.values() if v["exists"]),
            "databases": live_sizes,
        }

    return {
        "ok": True,
        "configs": cfg,
        "disk": {
            "total_bytes": du.total,
            "used_bytes": du.used,
            "free_bytes": du.free,
            "used_pct": used_pct,
            "warn": used_pct >= cfg["disk_warn_pct"],
        },
        "logs": {
            "journal_bytes": journal_bytes,
            "nginx_bytes": nginx_bytes,
            "nginx_files": nginx_files,
            "backup_bytes": backup_bytes,
            "backup_files": backup_files,
        },
        "databases": db_report.get("databases", {}),
        "checked_at": db_report.get("checked_at", ""),
        "all_db_ok": db_report.get("all_ok", True),
    }


def vacuum_system_logs(max_mb=None):
    """Apply journald max size limit, vacuum old journals, and rotate Nginx logs if available."""
    cfg = get_maintenance_configs()
    limit_mb = int(max_mb or cfg.get("journal_max_mb") or 300)
    limit_mb = max(50, min(2048, limit_mb))
    before_bytes = get_journal_disk_usage_bytes()
    actions = []

    conf_dir = "/etc/systemd/journald.conf.d"
    if not os.environ.get("KOMARI_SKIP_SYSTEMD") and os.path.isdir("/etc/systemd") and os.geteuid() == 0:
        try:
            os.makedirs(conf_dir, exist_ok=True)
            conf_path = os.path.join(conf_dir, "komari-limit.conf")
            with open(conf_path, "w", encoding="utf-8") as f:
                f.write(f"[Journal]\nSystemMaxUse={limit_mb}M\nMaxRetentionSec=14day\n")
            actions.append(f"已写入 {conf_path} (SystemMaxUse={limit_mb}M)")
        except Exception as ex:
            actions.append(f"写入 journald 限容配置跳过: {ex}")

    if not os.environ.get("KOMARI_SKIP_SYSTEMD") and shutil.which("journalctl"):
        try:
            subprocess.run(["journalctl", "--rotate"], capture_output=True, text=True, timeout=10)
            res = subprocess.run(
                ["journalctl", f"--vacuum-size={limit_mb}M"],
                capture_output=True, text=True, timeout=20,
            )
            if res.returncode == 0:
                actions.append(f"journald 已清理至 {limit_mb}MB 以内")
            if os.geteuid() == 0 and shutil.which("systemctl"):
                subprocess.run(["systemctl", "restart", "systemd-journald"], capture_output=True, timeout=10)
        except Exception as ex:
            actions.append(f"journalctl 清理异常: {ex}")

    if not os.environ.get("KOMARI_SKIP_SYSTEMD") and shutil.which("logrotate") and os.path.isfile("/etc/logrotate.d/nginx"):
        try:
            lr = subprocess.run(["logrotate", "-f", "/etc/logrotate.d/nginx"], capture_output=True, text=True, timeout=15)
            if lr.returncode == 0:
                actions.append("Nginx 日志已按 logrotate 轮转压缩")
        except Exception:
            pass

    after_bytes = get_journal_disk_usage_bytes()
    freed_bytes = max(0, before_bytes - after_bytes)
    return {
        "ok": True,
        "before_journal_bytes": before_bytes,
        "after_journal_bytes": after_bytes,
        "freed_bytes": freed_bytes,
        "limit_mb": limit_mb,
        "actions": actions,
    }


def prune_stale_db_records(retain_days=None):
    """Prune expired audit/access/rate-limit records across NODES_DB & KOMARI_DB and checkpoint WAL."""
    cfg = get_maintenance_configs()
    days = int(retain_days or cfg.get("audit_retain_days") or 30)
    days = max(7, min(365, days))
    cutoff_dt = (datetime.now() - timedelta(days=days)).strftime("%Y-%m-%d %H:%M:%S")
    cutoff_ts = int(time.time()) - days * 86400
    removed = {}

    if os.path.exists(config.NODES_DB):
        with config._db_conn(config.NODES_DB) as conn:
            c = conn.cursor()
            now_i = int(time.time())
            existing = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}

            def _cols(tname):
                return {r[1] for r in c.execute(f"PRAGMA table_info({tname})").fetchall()}

            prune_queries = [
                ("subscription_access_logs", "created_at", "DELETE FROM subscription_access_logs WHERE created_at < ?", (cutoff_dt,)),
                ("panel_audit", "created_at", "DELETE FROM panel_audit WHERE created_at < ?", (cutoff_dt,)),
                ("email_send_events", "sent_at", "DELETE FROM email_send_events WHERE sent_at < ?", (now_i - min(days, 14) * 86400,)),
                ("captcha_challenges", "expires_at", "DELETE FROM captcha_challenges WHERE expires_at < ?", (now_i - 3600,)),
                ("email_verify_codes", "expires_at", "DELETE FROM email_verify_codes WHERE expires_at < ?", (now_i - 86400,)),
                ("auth_rate_limits", "last_fail_ts", "DELETE FROM auth_rate_limits WHERE locked_until < ? AND last_fail_ts < ?", (now_i, now_i - 7 * 86400)),
                ("user_device_sessions", "last_seen", "DELETE FROM user_device_sessions WHERE last_seen < ?", (cutoff_ts,)),
            ]
            for tbl, req_col, sql, params in prune_queries:
                if tbl in existing and req_col in _cols(tbl):
                    c.execute(sql, params)
                    if c.rowcount > 0:
                        removed[tbl] = c.rowcount

            if "notification_logs" in existing:
                c.execute(
                    "DELETE FROM notification_logs WHERE id NOT IN "
                    "(SELECT id FROM notification_logs ORDER BY id DESC LIMIT 200)"
                )
                if c.rowcount > 0:
                    removed["notification_logs"] = c.rowcount

            conn.commit()
            try:
                c.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            except Exception:
                pass

    if os.path.exists(config.KOMARI_DB):
        try:
            with config._db_conn(config.KOMARI_DB) as conn_k:
                ck = conn_k.cursor()
                has_logs = ck.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='logs'").fetchone()
                if has_logs:
                    cols = {r[1] for r in ck.execute("PRAGMA table_info(logs)").fetchall()}
                    time_col = "time" if "time" in cols else ("created_at" if "created_at" in cols else "")
                    if time_col:
                        ck.execute(f"DELETE FROM logs WHERE {time_col} < ?", (cutoff_dt,))
                        if ck.rowcount > 0:
                            removed["komari.logs"] = ck.rowcount
                        conn_k.commit()
        except Exception as ex:
            print(f"[Maintenance] komari.db logs prune skipped: {ex}")

    return {"ok": True, "retain_days": days, "removed": removed}


def run_scheduled_maintenance():
    """Run daily automated DB health check, pruning, and disk warning alerts around 03:30 AM."""
    cfg = get_maintenance_configs()
    if not cfg.get("auto_maintenance_enabled", True):
        return {"ok": False, "msg": "Disabled"}

    now_dt = datetime.now()
    today_str = now_dt.strftime("%Y%m%d")
    if now_dt.hour != 3 or not os.path.exists(config.NODES_DB):
        return {"ok": False, "msg": "Skipped"}

    try:
        with config._db_conn(config.NODES_DB) as conn:
            c = conn.cursor()
            c.execute(
                "CREATE TABLE IF NOT EXISTS notification_states "
                "(state_key TEXT PRIMARY KEY, state_val TEXT, updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP)"
            )
            if c.execute("SELECT state_val FROM notification_states WHERE state_key = ?", (f"auto_maint:{today_str}",)).fetchone():
                return {"ok": False, "msg": "Already maintained today"}
            c.execute(
                "INSERT OR REPLACE INTO notification_states (state_key, state_val, updated_at) "
                "VALUES (?, '1', CURRENT_TIMESTAMP)",
                (f"auto_maint:{today_str}",),
            )
            conn.commit()
    except Exception:
        return {"ok": False, "msg": "State error"}

    prune_res = prune_stale_db_records(cfg["audit_retain_days"])
    chk_res = run_sqlite_integrity_check(full=True)
    disk_res = get_maintenance_status(run_check=False)

    # Emit alert if disk threshold exceeded or DB integrity error detected
    try:
        import notifications
        if not chk_res.get("all_ok", True):
            bad_dbs = [k for k, v in chk_res.get("databases", {}).items() if v.get("exists") and v.get("status") != "ok"]
            notifications.dispatch_notification(
                title="🔴 数据库完整性体检发现异常",
                message=f"每日凌晨自动校验发现异常数据库: <code>{', '.join(bad_dbs)}</code>\n建议立即检查并从最新灾备恢复。",
                level="error",
                rule_key="server_offline",
            )
        if disk_res.get("disk", {}).get("warn"):
            used_pct = disk_res["disk"]["used_pct"]
            free_gb = round(disk_res["disk"]["free_bytes"] / (1024 ** 3), 2)
            notifications.dispatch_notification(
                title=f"⚠️ 主控服务器磁盘容量预警 ({used_pct}%)",
                message=(
                    f"主控磁盘使用率已达到 <b>{used_pct}%</b>（警戒线 {cfg['disk_warn_pct']}%），"
                    f"剩余空间仅 <code>{free_gb} GB</code>。\n"
                    f"建议前往「系统设置 → 灾备与维护」清理系统日志或旧备份。"
                ),
                level="warning",
                rule_key="traffic_threshold",
            )
    except Exception as ex:
        print(f"[Maintenance] Alert check error: {ex}")

    return {"ok": True, "pruned": prune_res, "integrity": chk_res}
