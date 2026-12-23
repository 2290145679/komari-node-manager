"""Full disaster-recovery backup and point-in-time restore engine."""

import base64
import glob
import gzip
import hashlib
import io
import json
import os
import shutil
import sqlite3
import subprocess
import tarfile
import tempfile
import threading
import time
from datetime import datetime

import config
import themes


_BACKUP_LOCK = threading.Lock()
_LAST_CFG_SNAPSHOT_TS = 0.0

DEFAULT_BACKUP_CONFIG = {
    "retain_days": 7,
    "include_metrics": False,
    "encrypt_enabled": False,
    "encrypt_passphrase": "",
    "backup_on_config_change": True,
}


def get_backup_dir():
    """Return the active backup directory, staying isolated inside test/custom data roots."""
    env_dir = os.environ.get("KOMARI_BACKUP_DIR", "").strip()
    if env_dir:
        return env_dir
    data_dir = os.path.abspath(config.DATA_DIR)
    return os.path.join(os.path.dirname(data_dir), "backups")


def get_backup_configs():
    """Load disaster-recovery backup preferences from NODES_DB."""
    cfg = dict(DEFAULT_BACKUP_CONFIG)
    if not os.path.exists(config.NODES_DB):
        return cfg
    try:
        with config._db_conn(config.NODES_DB) as conn:
            c = conn.cursor()
            c.execute(
                "CREATE TABLE IF NOT EXISTS notification_states "
                "(state_key TEXT PRIMARY KEY, state_val TEXT, updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP)"
            )
            c.execute("SELECT state_val FROM notification_states WHERE state_key = 'backup_config'")
            row = c.fetchone()
            if row and row[0]:
                loaded = json.loads(row[0])
                if isinstance(loaded, dict):
                    cfg.update(loaded)
    except Exception as e:
        print(f"[Backup] Failed loading config: {e}")

    try:
        cfg["retain_days"] = max(1, min(90, int(cfg.get("retain_days") or 7)))
    except (TypeError, ValueError):
        cfg["retain_days"] = 7
    cfg["include_metrics"] = bool(cfg.get("include_metrics", False))
    cfg["encrypt_enabled"] = bool(cfg.get("encrypt_enabled", False))
    cfg["encrypt_passphrase"] = str(cfg.get("encrypt_passphrase") or "")
    cfg["backup_on_config_change"] = bool(cfg.get("backup_on_config_change", True))
    return cfg


def get_public_backup_configs():
    """Return sanitized backup config safe for Admin UI responses."""
    cfg = get_backup_configs()
    pw = cfg.pop("encrypt_passphrase", "")
    cfg["encrypt_passphrase_set"] = bool(pw)
    return cfg


def save_backup_configs(payload):
    """Persist backup configuration changes while preserving secret passphrase unless updated/cleared."""
    cur = get_backup_configs()
    if not isinstance(payload, dict):
        return cur
    if "retain_days" in payload:
        try:
            cur["retain_days"] = max(1, min(90, int(payload["retain_days"])))
        except (TypeError, ValueError):
            pass
    if "include_metrics" in payload:
        cur["include_metrics"] = bool(payload["include_metrics"])
    if "encrypt_enabled" in payload:
        cur["encrypt_enabled"] = bool(payload["encrypt_enabled"])
    if "backup_on_config_change" in payload:
        cur["backup_on_config_change"] = bool(payload["backup_on_config_change"])
    if payload.get("encrypt_passphrase_clear"):
        cur["encrypt_passphrase"] = ""
    elif payload.get("encrypt_passphrase"):
        cur["encrypt_passphrase"] = str(payload["encrypt_passphrase"]).strip()[:256]

    os.makedirs(os.path.dirname(config.NODES_DB), exist_ok=True)
    with config._db_conn(config.NODES_DB) as conn:
        c = conn.cursor()
        c.execute(
            "CREATE TABLE IF NOT EXISTS notification_states "
            "(state_key TEXT PRIMARY KEY, state_val TEXT, updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP)"
        )
        c.execute(
            "INSERT OR REPLACE INTO notification_states (state_key, state_val, updated_at) "
            "VALUES ('backup_config', ?, CURRENT_TIMESTAMP)",
            (json.dumps(cur, ensure_ascii=False),),
        )
        conn.commit()
    return cur


def _sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(65536):
            h.update(chunk)
    return h.hexdigest()


def _sqlite_hot_backup_and_check(src_db, dst_db):
    """Copy a live SQLite DB cleanly via sqlite3.backup() and run integrity_check."""
    src = sqlite3.connect(src_db)
    dst = sqlite3.connect(dst_db)
    try:
        src.backup(dst)
    finally:
        dst.close()
        src.close()

    chk = sqlite3.connect(dst_db)
    try:
        rows = chk.execute("PRAGMA integrity_check").fetchall()
        msgs = [str(r[0]) for r in rows if r]
        return "ok" if msgs == ["ok"] else "; ".join(msgs[:5])
    finally:
        chk.close()


def _collect_system_config_snapshot():
    """Export panel system configs & subscription rule summary for fast inspection."""
    snap = {"panel_name": config.APP_NAME, "domain": config.DOMAIN, "komari_configs": {}}
    if os.path.exists(config.KOMARI_DB):
        try:
            with config._db_conn(config.KOMARI_DB) as conn_k:
                c_k = conn_k.cursor()
                c_k.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='configs'")
                if c_k.fetchone():
                    for k, v in c_k.execute("SELECT key, value FROM configs").fetchall():
                        if k == "smtp_pass":
                            snap["komari_configs"][k] = "<redacted>"
                        else:
                            try:
                                snap["komari_configs"][k] = json.loads(v)
                            except Exception:
                                snap["komari_configs"][k] = v
        except Exception:
            pass
    return snap


def _collect_extra_config_paths():
    """Discover Nginx, systemd, secret key, and security state files to archive."""
    paths = []
    nginx_cands = [
        "/etc/nginx/sites-available/komari.conf",
        "/etc/nginx/sites-enabled/komari.conf",
        "/etc/nginx/conf.d/komari.conf",
        "/etc/nginx/conf.d/komari_dead_tokens.conf",
        "/etc/nginx/conf.d/komari-ratelimit.conf",
    ]
    for p in nginx_cands:
        if os.path.isfile(p):
            paths.append((p, f"config/nginx/{os.path.basename(p)}"))

    for svc in ["/etc/systemd/system/komari.service", "/etc/systemd/system/komari-node-mgr.service"]:
        if os.path.isfile(svc):
            paths.append((svc, f"config/systemd/{os.path.basename(svc)}"))

    data_files = [
        (os.path.join(config.DATA_DIR, ".ssh_master.key"), "secrets/ssh_master.key"),
        (os.path.join(config.DATA_DIR, "blocked_ips.txt"), "secrets/blocked_ips.txt"),
        (os.path.join(config.DATA_DIR, "blocked_agent_tokens.txt"), "secrets/blocked_agent_tokens.txt"),
    ]
    for src, arc in data_files:
        if os.path.isfile(src):
            paths.append((src, arc))
    return paths


def _run_openssl_cipher(encrypt, src_path, dst_path, passphrase):
    """Encrypt or decrypt a backup bundle using OpenSSL AES-256-CBC + PBKDF2 without leaking key in argv."""
    if not passphrase:
        raise ValueError("Encryption passphrase is required")
    if not shutil.which("openssl"):
        raise RuntimeError("OpenSSL binary not found on host")
    cmd = ["openssl", "enc", "-aes-256-cbc", "-pbkdf2", "-iter", "100000", "-salt"]
    if not encrypt:
        cmd.append("-d")
    cmd.extend(["-in", src_path, "-out", dst_path, "-pass", "env:KOMARI_BAK_PASS"])
    env = dict(os.environ, KOMARI_BAK_PASS=passphrase)
    res = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=60)
    if res.returncode != 0:
        err = (res.stderr or res.stdout or "OpenSSL cipher failed").strip()
        raise RuntimeError(err)


def _cleanup_old_backups(backup_dir, retain_days):
    """Prune expired daily/manual/config snapshots while always preserving newest files cleanly."""
    now = time.time()
    cutoff = now - max(1, int(retain_days)) * 86400
    files = []
    for fname in os.listdir(backup_dir):
        fp = os.path.join(backup_dir, fname)
        if os.path.isfile(fp) and (
            fname.endswith(".tar.gz") or fname.endswith(".tar.gz.enc") or fname.endswith(".db.gz")
        ):
            files.append((fp, fname, os.path.getmtime(fp)))

    # Keep at most 10 config-change snapshots regardless of age
    cfg_files = sorted([x for x in files if x[1].startswith("komari_cfg_")], key=lambda x: x[2], reverse=True)
    for fp, _, mtime in cfg_files[10:]:
        try:
            os.remove(fp)
        except Exception:
            pass

    # Keep at least the newest non-config backup, delete expired older ones
    main_files = sorted([x for x in files if not x[1].startswith("komari_cfg_")], key=lambda x: x[2], reverse=True)
    for idx, (fp, _, mtime) in enumerate(main_files):
        if idx > 0 and mtime < cutoff:
            try:
                os.remove(fp)
            except Exception:
                pass


def run_full_backup_job(force=False, kind=None, include_metrics=None, encrypt=None):
    """Create a complete disaster-recovery archive covering DBs, configs, secrets, and manifest."""
    now_dt = datetime.now()
    today_str = now_dt.strftime("%Y%m%d")
    ts_str = now_dt.strftime("%Y%m%d_%H%M%S")
    job_kind = kind or ("manual" if force else "daily")

    # Daily scheduled mode runs once around 03:00 unless forced or config_change
    if job_kind == "daily" and not force and now_dt.hour != 3:
        return {"ok": False, "msg": "Skipped (not scheduled hour)"}

    if not _BACKUP_LOCK.acquire(blocking=False):
        return {"ok": False, "error": "已有备份任务正在进行中，请稍候"}

    try:
        cfg = get_backup_configs()
        if job_kind == "daily" and not force and os.path.exists(config.NODES_DB):
            with config._db_conn(config.NODES_DB) as conn:
                c = conn.cursor()
                c.execute(
                    "CREATE TABLE IF NOT EXISTS notification_states "
                    "(state_key TEXT PRIMARY KEY, state_val TEXT, updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP)"
                )
                c.execute("SELECT state_val FROM notification_states WHERE state_key = ?", (f"auto_backup:{today_str}",))
                if c.fetchone():
                    return {"ok": False, "msg": "Already backed up today"}

        use_metrics = cfg["include_metrics"] if include_metrics is None else bool(include_metrics)
        if job_kind == "config_change":
            use_metrics = False

        passphrase = cfg.get("encrypt_passphrase") or ""
        want_encrypt = cfg["encrypt_enabled"] if encrypt is None else bool(encrypt)
        do_encrypt = bool(want_encrypt and passphrase)

        backup_dir = get_backup_dir()
        os.makedirs(backup_dir, exist_ok=True)

        prefix_map = {
            "daily": f"komari_daily_{today_str}",
            "manual": f"komari_manual_{ts_str}",
            "config_change": f"komari_cfg_{ts_str}",
            "pre_restore": f"komari_pre_restore_{ts_str}",
        }
        base_name = prefix_map.get(job_kind, f"komari_backup_{ts_str}")
        final_ext = ".tar.gz.enc" if do_encrypt else ".tar.gz"
        final_path = os.path.join(backup_dir, base_name + final_ext)

        with tempfile.TemporaryDirectory(prefix="komari_bak_") as stage_dir:
            db_checks = {}
            manifest_files = {}

            def _stage_bytes(arc_name, raw_bytes):
                dst = os.path.join(stage_dir, arc_name)
                os.makedirs(os.path.dirname(dst), exist_ok=True)
                with open(dst, "wb") as f:
                    f.write(raw_bytes)
                manifest_files[arc_name] = {
                    "size": len(raw_bytes),
                    "sha256": hashlib.sha256(raw_bytes).hexdigest(),
                }
                return dst

            # 1. SQLite hot snapshots
            db_targets = [
                ("nodes.db", config.NODES_DB, "db/nodes.db"),
                ("komari.db", config.KOMARI_DB, "db/komari.db"),
            ]
            if use_metrics:
                db_targets.append(("metrics.db", config.METRICS_DB, "db/metrics.db"))

            for label, src_path, arc_name in db_targets:
                if src_path and os.path.exists(src_path):
                    dst_db = os.path.join(stage_dir, arc_name)
                    os.makedirs(os.path.dirname(dst_db), exist_ok=True)
                    chk = _sqlite_hot_backup_and_check(src_path, dst_db)
                    db_checks[label] = chk
                    manifest_files[arc_name] = {
                        "size": os.path.getsize(dst_db),
                        "sha256": _sha256_file(dst_db),
                    }

            # 2. Panel config summary JSON + live config files
            cfg_snap_bytes = json.dumps(_collect_system_config_snapshot(), ensure_ascii=False, indent=2).encode("utf-8")
            _stage_bytes("config/system_configs_snapshot.json", cfg_snap_bytes)

            for src_file, arc_name in _collect_extra_config_paths():
                dst = os.path.join(stage_dir, arc_name)
                os.makedirs(os.path.dirname(dst), exist_ok=True)
                shutil.copy2(src_file, dst)
                manifest_files[arc_name] = {
                    "size": os.path.getsize(dst),
                    "sha256": _sha256_file(dst),
                }

            # 3. Manifest
            manifest = {
                "format_version": 2,
                "kind": job_kind,
                "created_at": now_dt.isoformat(),
                "app_version": config.APP_VERSION,
                "domain": config.DOMAIN,
                "include_metrics": use_metrics,
                "encrypted": do_encrypt,
                "db_checks": db_checks,
                "files": manifest_files,
            }
            manifest_path = os.path.join(stage_dir, "manifest.json")
            with open(manifest_path, "w", encoding="utf-8") as mf:
                json.dump(manifest, mf, ensure_ascii=False, indent=2)

            # 4. Pack tar.gz atomically
            tmp_tar = os.path.join(stage_dir, "bundle.tar.gz")
            with tarfile.open(tmp_tar, "w:gz") as tf:
                tf.add(manifest_path, arcname="manifest.json")
                for arc_name in sorted(manifest_files.keys()):
                    tf.add(os.path.join(stage_dir, arc_name), arcname=arc_name)

            tmp_final = final_path + ".tmp"
            if do_encrypt:
                _run_openssl_cipher(True, tmp_tar, tmp_final, passphrase)
            else:
                shutil.copy2(tmp_tar, tmp_final)
            os.replace(tmp_final, final_path)

        # Mark daily completion
        if job_kind == "daily" and os.path.exists(config.NODES_DB):
            with config._db_conn(config.NODES_DB) as conn:
                c = conn.cursor()
                c.execute(
                    "INSERT OR REPLACE INTO notification_states (state_key, state_val, updated_at) "
                    "VALUES (?, '1', CURRENT_TIMESTAMP)",
                    (f"auto_backup:{today_str}",),
                )
                conn.commit()

        _cleanup_old_backups(backup_dir, cfg["retain_days"])

        # Push to Telegram for daily/manual backups (respecting Telegram 50MB Bot upload cap)
        tg_sent = False
        file_size = os.path.getsize(final_path) if os.path.exists(final_path) else 0
        if job_kind in ("daily", "manual") and file_size <= 45 * 1024 * 1024 and os.path.exists(config.NODES_DB):
            try:
                with config._db_conn(config.NODES_DB) as conn:
                    row = conn.execute(
                        "SELECT config FROM notification_channels WHERE type = 'telegram' AND enabled = 1 LIMIT 1"
                    ).fetchone()
                if row and row[0]:
                    tg_cfg = json.loads(row[0])
                    b_tok = (tg_cfg.get("bot_token") or "").strip()
                    c_id = (tg_cfg.get("chat_id") or "").strip()
                    if b_tok and c_id:
                        tag_str = "即时全量灾备快照" if force else "每日全量灾备快照"
                        enc_badge = " 🔐AES256" if do_encrypt else ""
                        chk_txt = ", ".join(f"{k}:{v}" for k, v in db_checks.items())
                        panel_brand = config.APP_NAME
                        try:
                            import db_ops
                            panel_brand = db_ops.get_panel_name()
                        except Exception:
                            pass
                        caption = (
                            f"📦 {panel_brand} {tag_str}{enc_badge}\n"
                            f"时间: {now_dt.strftime('%Y-%m-%d %H:%M:%S')}\n"
                            f"数据库校验: {chk_txt or 'ok'}"
                        )
                        tg_sent = themes.send_file_to_telegram(b_tok, c_id, final_path, caption=caption)
            except Exception as e:
                print(f"[Backup] Telegram push error: {e}")

        print(f"[Backup] Completed: {final_path} (size={file_size}, checks={db_checks}, tg_sent={tg_sent})")
        return {
            "ok": True,
            "file": os.path.basename(final_path),
            "size": file_size,
            "encrypted": do_encrypt,
            "db_checks": db_checks,
            "tg_sent": tg_sent,
            "kind": job_kind,
        }
    except Exception as e:
        print(f"[Backup] Error during backup: {e}")
        return {"ok": False, "error": str(e)}
    finally:
        _BACKUP_LOCK.release()


def snapshot_on_config_change(reason="config_change"):
    """Debounced async snapshot triggered when panel or Nginx configuration changes."""
    global _LAST_CFG_SNAPSHOT_TS
    cfg = get_backup_configs()
    if not cfg.get("backup_on_config_change", True):
        return False
    now = time.time()
    if now - _LAST_CFG_SNAPSHOT_TS < 45:
        return False
    _LAST_CFG_SNAPSHOT_TS = now

    def _worker():
        run_full_backup_job(force=True, kind="config_change", include_metrics=False)

    threading.Thread(target=_worker, daemon=True).start()
    return True


def _peek_tar_manifest(filepath):
    """Inspect manifest.json inside an unencrypted .tar.gz archive without full extraction."""
    try:
        with tarfile.open(filepath, "r:gz") as tf:
            m = tf.getmember("manifest.json")
            if m.size > 1024 * 1024:
                return None
            f = tf.extractfile(m)
            if f:
                return json.loads(f.read().decode("utf-8"))
    except Exception:
        pass
    return None


def list_backups():
    """List available disaster-recovery archives and legacy DB backups sorted newest first."""
    backup_dir = get_backup_dir()
    os.makedirs(backup_dir, exist_ok=True)
    items = []
    for fname in os.listdir(backup_dir):
        fp = os.path.join(backup_dir, fname)
        if not os.path.isfile(fp):
            continue
        if not (fname.endswith(".tar.gz") or fname.endswith(".tar.gz.enc") or fname.endswith(".db.gz")):
            continue
        st = os.stat(fp)
        encrypted = fname.endswith(".enc")
        kind = "legacy_db"
        if fname.startswith("komari_daily_"):
            kind = "daily"
        elif fname.startswith("komari_manual_"):
            kind = "manual"
        elif fname.startswith("komari_cfg_"):
            kind = "config_change"
        elif fname.startswith("komari_pre_restore_"):
            kind = "pre_restore"

        manifest = None
        if fname.endswith(".tar.gz") and not encrypted:
            manifest = _peek_tar_manifest(fp)
            if manifest and manifest.get("kind"):
                kind = manifest["kind"]

        items.append({
            "name": fname,
            "size": st.st_size,
            "mtime": int(st.st_mtime),
            "created_at": (manifest or {}).get("created_at") or datetime.fromtimestamp(st.st_mtime).strftime("%Y-%m-%d %H:%M:%S"),
            "kind": kind,
            "encrypted": encrypted,
            "app_version": (manifest or {}).get("app_version") or "",
            "db_checks": (manifest or {}).get("db_checks") or {},
            "file_count": len((manifest or {}).get("files") or {}),
            "include_metrics": bool((manifest or {}).get("include_metrics", False)),
        })

    items.sort(key=lambda x: x["mtime"], reverse=True)
    return items


def resolve_backup_file(filename):
    """Safely resolve a backup archive filename within BACKUP_DIR."""
    clean = os.path.basename(str(filename or "").strip())
    if not clean or clean != str(filename or "").strip():
        return None
    if not (clean.endswith(".tar.gz") or clean.endswith(".tar.gz.enc") or clean.endswith(".db.gz")):
        return None
    return config._safe_join_under(get_backup_dir(), clean)


def delete_backup_file(filename):
    """Delete a validated backup archive from BACKUP_DIR."""
    fp = resolve_backup_file(filename)
    if not fp or not os.path.isfile(fp):
        return {"ok": False, "error": "备份文件不存在"}
    os.remove(fp)
    return {"ok": True, "deleted": os.path.basename(fp)}


def _safe_extract_tar(tar_path, dest_dir):
    """Safely extract tar members preventing path traversal, symlinks, and device files."""
    dest_real = os.path.realpath(dest_dir)
    extracted = []
    with tarfile.open(tar_path, "r:gz") as tf:
        for member in tf.getmembers():
            if not (member.isfile() or member.isdir()):
                continue
            rel = os.path.normpath(member.name.lstrip("/"))
            if rel.startswith("..") or os.path.isabs(rel):
                raise ValueError(f"Unsafe archive entry blocked: {member.name}")
            target = os.path.realpath(os.path.join(dest_real, rel))
            if target != dest_real and not target.startswith(dest_real + os.sep):
                raise ValueError(f"Archive traversal blocked: {member.name}")
            if member.isdir():
                os.makedirs(target, exist_ok=True)
                continue
            os.makedirs(os.path.dirname(target), exist_ok=True)
            src_f = tf.extractfile(member)
            if src_f is not None:
                with src_f, open(target, "wb") as out_f:
                    shutil.copyfileobj(src_f, out_f)
                extracted.append(rel)
    return extracted


def _replace_sqlite_file(src_db, dst_db):
    """Verify integrity of src_db, replace dst_db, and clear stale WAL/SHM sidecars."""
    chk = sqlite3.connect(src_db)
    try:
        rows = chk.execute("PRAGMA integrity_check").fetchall()
        msgs = [str(r[0]) for r in rows if r]
        if msgs != ["ok"]:
            raise ValueError(f"Integrity check failed for {os.path.basename(dst_db)}: {'; '.join(msgs[:3])}")
    finally:
        chk.close()

    os.makedirs(os.path.dirname(dst_db), exist_ok=True)
    tmp_dst = dst_db + f".restore.{int(time.time())}"
    shutil.copy2(src_db, tmp_dst)
    os.replace(tmp_dst, dst_db)
    for suffix in ("-wal", "-shm"):
        sidecar = dst_db + suffix
        if os.path.exists(sidecar):
            try:
                os.remove(sidecar)
            except Exception:
                pass


def restore_backup_archive(filename=None, file_b64=None, uploaded_name="", passphrase="", restore_metrics=False):
    """Restore panel databases and secrets from a server archive or uploaded backup bundle."""
    if not filename and not file_b64:
        return {"ok": False, "error": "请指定要还原的备份文件"}

    if not _BACKUP_LOCK.acquire(blocking=False):
        return {"ok": False, "error": "已有备份或还原任务正在执行，请稍候"}

    try:
        with tempfile.TemporaryDirectory(prefix="komari_restore_") as work_dir:
            src_archive = None
            is_encrypted = False
            is_legacy_db_gz = False

            if filename:
                resolved = resolve_backup_file(filename)
                if not resolved or not os.path.isfile(resolved):
                    return {"ok": False, "error": "指定的备份文件不存在"}
                src_archive = resolved
                is_encrypted = resolved.endswith(".enc")
                is_legacy_db_gz = resolved.endswith(".db.gz")
            else:
                raw_b64 = str(file_b64).strip()
                if "," in raw_b64 and raw_b64.startswith("data:"):
                    raw_b64 = raw_b64.split(",", 1)[1]
                raw_bytes = base64.b64decode(raw_b64)
                clean_up = os.path.basename(uploaded_name or "upload.tar.gz")
                is_encrypted = clean_up.endswith(".enc")
                is_legacy_db_gz = clean_up.endswith(".db.gz")
                src_archive = os.path.join(work_dir, clean_up)
                with open(src_archive, "wb") as f:
                    f.write(raw_bytes)

            # Decrypt if needed before extracting
            tar_source = src_archive
            if is_encrypted:
                pw = passphrase or get_backup_configs().get("encrypt_passphrase") or ""
                if not pw:
                    return {"ok": False, "error": "该备份已加密，请输入还原密码"}
                tar_source = os.path.join(work_dir, "decrypted.tar.gz")
                try:
                    _run_openssl_cipher(False, src_archive, tar_source, pw)
                except Exception as ex:
                    return {"ok": False, "error": f"备份解密失败（请检查密码是否正确）: {ex}"}

            extract_dir = os.path.join(work_dir, "extracted")
            os.makedirs(extract_dir, exist_ok=True)
            restored_items = []

            if is_legacy_db_gz:
                legacy_db = os.path.join(extract_dir, "nodes.db")
                with gzip.open(tar_source, "rb") as f_in, open(legacy_db, "wb") as f_out:
                    shutil.copyfileobj(f_in, f_out)
                # Pre-restore safety backup (release lock temporarily? No, do lightweight inline copy)
                _create_inline_pre_restore_snapshot()
                _replace_sqlite_file(legacy_db, config.NODES_DB)
                restored_items.append("nodes.db")
            else:
                _safe_extract_tar(tar_source, extract_dir)
                nodes_src = os.path.join(extract_dir, "db", "nodes.db")
                komari_src = os.path.join(extract_dir, "db", "komari.db")
                metrics_src = os.path.join(extract_dir, "db", "metrics.db")
                if not os.path.isfile(nodes_src) and not os.path.isfile(komari_src):
                    return {"ok": False, "error": "备份包内未找到有效的核心数据库文件"}

                # Validate all extracted DBs BEFORE touching live files
                for chk_path in (nodes_src, komari_src):
                    if os.path.isfile(chk_path):
                        with sqlite3.connect(chk_path) as cchk:
                            rows = cchk.execute("PRAGMA integrity_check").fetchall()
                            if [str(r[0]) for r in rows if r] != ["ok"]:
                                return {"ok": False, "error": f"{os.path.basename(chk_path)} 完整性校验未通过，已中止还原"}

                _create_inline_pre_restore_snapshot()

                if os.path.isfile(nodes_src):
                    _replace_sqlite_file(nodes_src, config.NODES_DB)
                    restored_items.append("nodes.db")
                if os.path.isfile(komari_src):
                    _replace_sqlite_file(komari_src, config.KOMARI_DB)
                    restored_items.append("komari.db")
                if restore_metrics and os.path.isfile(metrics_src):
                    _replace_sqlite_file(metrics_src, config.METRICS_DB)
                    restored_items.append("metrics.db")

                # Restore secrets safely inside DATA_DIR
                secret_map = [
                    (os.path.join(extract_dir, "secrets", "ssh_master.key"), os.path.join(config.DATA_DIR, ".ssh_master.key"), 0o600),
                    (os.path.join(extract_dir, "secrets", "blocked_ips.txt"), config.BLOCKED_IPS_FILE, 0o644),
                    (os.path.join(extract_dir, "secrets", "blocked_agent_tokens.txt"), os.path.join(config.DATA_DIR, "blocked_agent_tokens.txt"), 0o644),
                ]
                for s_src, s_dst, mode in secret_map:
                    if os.path.isfile(s_src):
                        os.makedirs(os.path.dirname(s_dst), exist_ok=True)
                        shutil.copy2(s_src, s_dst)
                        try:
                            os.chmod(s_dst, mode)
                        except Exception:
                            pass
                        restored_items.append(os.path.basename(s_dst))

            config.invalidate_stats_cache()
            return {
                "ok": True,
                "restored": restored_items,
                "msg": f"还原成功（已还原: {', '.join(restored_items)}），已自动生成还原前安全快照；建议重启服务以确保核心进程完全重载最新数据。",
            }
    except Exception as e:
        return {"ok": False, "error": f"还原失败: {e}"}
    finally:
        _BACKUP_LOCK.release()


def _create_inline_pre_restore_snapshot():
    """Write a fast safety archive of live DBs before overwriting them during restore."""
    backup_dir = get_backup_dir()
    os.makedirs(backup_dir, exist_ok=True)
    ts_str = datetime.now().strftime("%Y%m%d_%H%M%S")
    pre_path = os.path.join(backup_dir, f"komari_pre_restore_{ts_str}.tar.gz")
    with tempfile.TemporaryDirectory(prefix="komari_prerestore_") as tmp:
        with tarfile.open(pre_path, "w:gz") as tf:
            for label, db_p in (("db/nodes.db", config.NODES_DB), ("db/komari.db", config.KOMARI_DB)):
                if db_p and os.path.exists(db_p):
                    dst = os.path.join(tmp, os.path.basename(db_p))
                    _sqlite_hot_backup_and_check(db_p, dst)
                    tf.add(dst, arcname=label)
