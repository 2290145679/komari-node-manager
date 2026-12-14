"""Alert dispatching, periodic health monitor, monthly reset, and auto-backup engine."""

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
from config import (
    BASE_DIR, DATA_DIR, KOMARI_DB, NODES_DB,
    format_bytes, mark_node_failover_status, parse_iso_or_ts,
)
from server_ops import get_cached_servers_with_stats, ping_node_handshake
from db_ops import get_panel_name
from themes import send_file_to_telegram

AUTO_REPAIR_COOLDOWN_SEC = 900
AUTO_REPAIR_MAX_STREAK = 3


def _maybe_trigger_component_auto_repair(s, in_komari_grace, now, get_state, set_state):
    """
    When a server with verified SSH and auto_repair enabled has a live host signal
    but one or more managed components (Sing-box / Realm / Komari Probe) are offline,
    automatically run targeted SSH repair ONLY for the offline component(s).
    """
    uuid_val = s.get("uuid") or ""
    if not uuid_val:
        return
    if not (s.get("ssh_configured") and s.get("ssh_verified") and s.get("ssh_auto_repair")):
        return

    probe_up = bool(s.get("probe_online"))
    sb_installed = bool(s.get("singbox_installed"))
    sb_up = bool(s.get("singbox_online"))
    realm_installed = bool(s.get("has_realm") or s.get("realm_installed"))
    realm_up = bool(s.get("realm_online"))

    host_alive = probe_up or sb_up or realm_up
    if not host_alive:
        if get_state(f"repair_fail_cnt:{uuid_val}", "0") != "0":
            set_state(f"repair_fail_cnt:{uuid_val}", "0")
        return

    need_singbox = sb_installed and (not sb_up)
    need_realm = realm_installed and (not realm_up)
    need_probe = (not probe_up) and (sb_up or realm_up) and (not in_komari_grace)

    if not (need_singbox or need_realm or need_probe):
        if get_state(f"repair_fail_cnt:{uuid_val}", "0") != "0":
            set_state(f"repair_fail_cnt:{uuid_val}", "0")
        if get_state(f"repair_err_streak:{uuid_val}", "0") != "0":
            set_state(f"repair_err_streak:{uuid_val}", "0")
        return

    fail_cnt = int(get_state(f"repair_fail_cnt:{uuid_val}", "0") or "0") + 1
    set_state(f"repair_fail_cnt:{uuid_val}", str(fail_cnt))
    if fail_cnt < 2:
        return

    err_streak = int(get_state(f"repair_err_streak:{uuid_val}", "0") or "0")
    if err_streak >= AUTO_REPAIR_MAX_STREAK:
        return

    last_ts = int(get_state(f"repair_last_ts:{uuid_val}", "0") or "0")
    if now - last_ts < AUTO_REPAIR_COOLDOWN_SEC:
        return

    import ssh_ops
    if ssh_ops.is_deploy_running(uuid_val):
        return

    token = str(s.get("token") or "").strip()
    if not token:
        return

    dom = str(config.DOMAIN or "").strip()
    if not dom or dom in ("127.0.0.1", "localhost", "0.0.0.0"):
        dom = "127.0.0.1"
    proto = "http" if dom in ("127.0.0.1", "localhost") else "https"
    endpoint = f"{proto}://{dom}"

    targets = []
    if need_probe:
        targets.append("探针监控 (Komari Agent)")
    if need_singbox:
        targets.append("Sing-box 核心")
    if need_realm:
        targets.append("Realm 端口转发")
    targets_txt = "、".join(targets)

    s_name = s.get("name") or uuid_val[:8]
    ip = s.get("ipv4") or s.get("ipv6") or s.get("ssh_host") or "未知 IP"

    def _on_repair_done(snap):
        st = snap.get("status")
        try:
            conn_st = sqlite3.connect(NODES_DB)
            cs = conn_st.cursor()
            if st == "success":
                cs.execute(
                    "INSERT OR REPLACE INTO notification_states (state_key, state_val, updated_at) VALUES (?, '0', CURRENT_TIMESTAMP)",
                    (f"repair_err_streak:{uuid_val}",),
                )
                conn_st.commit()
                conn_st.close()
                dispatch_notification(
                    title="🟢 组件异常自动 SSH 修复完成",
                    message=f"<b>服务器</b>: <code>{s_name}</code> ({ip})\n<b>修复组件</b>: {targets_txt}\n<b>执行结果</b>: 远程部署命令已完成并重启对应服务，请留意组件心跳恢复。",
                    level="success",
                    rule_key="singbox_status",
                )
            else:
                row = cs.execute("SELECT state_val FROM notification_states WHERE state_key = ?", (f"repair_err_streak:{uuid_val}",)).fetchone()
                new_streak = (int(row[0] or 0) if row else 0) + 1
                cs.execute(
                    "INSERT OR REPLACE INTO notification_states (state_key, state_val, updated_at) VALUES (?, ?, CURRENT_TIMESTAMP)",
                    (f"repair_err_streak:{uuid_val}", str(new_streak)),
                )
                conn_st.commit()
                conn_st.close()
                err_txt = html.escape(str(snap.get("error") or "未知错误"))
                extra = f"\n<b>熔断保护</b>: 已连续失败 {new_streak} 次，自动修复已暂停，请人工排查。" if new_streak >= AUTO_REPAIR_MAX_STREAK else ""
                dispatch_notification(
                    title="⚠️ 组件异常自动 SSH 修复失败",
                    message=f"<b>服务器</b>: <code>{s_name}</code> ({ip})\n<b>目标组件</b>: {targets_txt}\n<b>失败原因</b>: {err_txt}{extra}",
                    level="warning",
                    rule_key="singbox_status",
                )
        except Exception:
            pass

    set_state(f"repair_last_ts:{uuid_val}", str(now))
    set_state(f"repair_fail_cnt:{uuid_val}", "0")

    ok, _deploy_id, _err = ssh_ops.start_remote_deploy(
        server_uuid=uuid_val,
        endpoint=endpoint,
        token=token,
        custom_ip=s.get("custom_ip") or "",
        custom_ipv6=s.get("custom_ipv6") or "",
        skip_probe=not need_probe,
        skip_singbox=not need_singbox,
        with_realm=need_realm,
        use_sudo=True,
        on_complete=_on_repair_done,
    )
    if ok:
        dispatch_notification(
            title="🛠️ 已触发组件异常自动 SSH 修复",
            message=f"<b>服务器</b>: <code>{s_name}</code> ({ip})\n<b>异常组件</b>: {targets_txt}\n<b>修复动作</b>: 已按需自动通过已验证 SSH 执行定向部署修复命令（冷却期 15 分钟）。",
            level="info",
            rule_key="singbox_status",
        )

def dispatch_notification(title, message, level="info", rule_key=""):
    """
    Sends notification to all enabled channels and logs result in notification_logs.
    """
    conn = sqlite3.connect(NODES_DB)
    c = conn.cursor()
    c.execute("SELECT id, type, name, config FROM notification_channels WHERE enabled = 1")
    channels = c.fetchall()
    conn.close()

    if not channels:
        return {"ok": False, "msg": "没有已启用的通知渠道"}

    results = []
    for ch_id, ch_type, ch_name, ch_cfg_str in channels:
        success = False
        err_msg = ""
        try:
            cfg = json.loads(ch_cfg_str) if isinstance(ch_cfg_str, str) else ch_cfg_str
            if ch_type == "telegram":
                bot_token = cfg.get("bot_token", "").strip()
                chat_id = cfg.get("chat_id", "").strip()
                if not bot_token or not chat_id:
                    raise Exception("缺少 Telegram Bot Token 或 Chat ID")

                icon = "🔔"
                if level in ("danger", "error"):
                    icon = "🔴"
                elif level == "warning":
                    icon = "⚠️"
                elif level == "success":
                    icon = "🟢"
                elif level == "report":
                    icon = "📊"

                text = f"{icon} <b>{title}</b>\n\n{message}\n\n<i>Komari 监控运维 · {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</i>"
                url = f"https://api.telegram.org/bot{bot_token}/sendMessage"
                data = urllib.parse.urlencode({"chat_id": chat_id, "text": text, "parse_mode": "HTML"}).encode("utf-8")
                req = urllib.request.Request(url, data=data)
                with urllib.request.urlopen(req, timeout=10) as resp:
                    resp_data = json.loads(resp.read().decode())
                    if resp_data.get("ok"):
                        success = True
                    else:
                        err_msg = str(resp_data)

            elif ch_type == "webhook":
                webhook_url = cfg.get("url", "").strip()
                if webhook_url:
                    payload = json.dumps({
                        "title": title,
                        "message": message,
                        "level": level,
                        "rule_key": rule_key,
                        "timestamp": datetime.now().isoformat()
                    }).encode("utf-8")
                    req = urllib.request.Request(webhook_url, data=payload, headers={"Content-Type": "application/json"})
                    with urllib.request.urlopen(req, timeout=10) as resp:
                        if resp.status < 400:
                            success = True
                        else:
                            err_msg = f"HTTP {resp.status}"

            elif ch_type == "wechat":
                pp_token = cfg.get("token", "").strip()
                if pp_token:
                    url = "https://www.pushplus.plus/send"
                    payload = json.dumps({
                        "token": pp_token,
                        "title": title,
                        "content": message.replace("\n", "<br>"),
                        "template": "html"
                    }).encode("utf-8")
                    req = urllib.request.Request(url, data=payload, headers={"Content-Type": "application/json"})
                    with urllib.request.urlopen(req, timeout=10) as resp:
                        success = True

            elif ch_type == "feishu":
                fs_url = cfg.get("url", "").strip()
                if fs_url:
                    payload = json.dumps({
                        "msg_type": "text",
                        "content": {"text": f"{title}\n\n{message}"}
                    }).encode("utf-8")
                    req = urllib.request.Request(fs_url, data=payload, headers={"Content-Type": "application/json"})
                    with urllib.request.urlopen(req, timeout=10) as resp:
                        success = True

            elif ch_type == "dingtalk":
                dt_url = cfg.get("url", "").strip()
                if dt_url:
                    payload = json.dumps({
                        "msgtype": "text",
                        "text": {"content": f"【Komari 监控】{title}\n\n{message}"}
                    }).encode("utf-8")
                    req = urllib.request.Request(dt_url, data=payload, headers={"Content-Type": "application/json"})
                    with urllib.request.urlopen(req, timeout=10) as resp:
                        success = True

        except Exception as e:
            err_msg = str(e)

        results.append({"channel": ch_name, "success": success, "error": err_msg})

        # Save record to notification_logs
        try:
            conn_l = sqlite3.connect(NODES_DB)
            cl = conn_l.cursor()
            cl.execute("""
                INSERT INTO notification_logs (rule_key, title, message, channel, status, error, created_at)
                VALUES (?, ?, ?, ?, ?, ?, datetime('now', 'localtime'))
            """, (rule_key, title, message, ch_name, "success" if success else "failed", err_msg))
            cl.execute("DELETE FROM notification_logs WHERE id NOT IN (SELECT id FROM notification_logs ORDER BY id DESC LIMIT 200)")
            conn_l.commit()
            conn_l.close()
        except Exception:
            pass

    return {"ok": True, "results": results}

_last_komari_restart_ts = 0.0


def _get_komari_uptime_seconds(now_ts=None):
    """Return seconds since the local komari probe service started, or None if unavailable."""
    now_f = float(now_ts or time.time())
    grace_candidates = []
    if _last_komari_restart_ts > 0:
        grace_candidates.append(max(0.0, now_f - _last_komari_restart_ts))
    try:
        out = subprocess.check_output(["pgrep", "-x", "komari"], text=True, timeout=1).strip()
        pids = [p.strip() for p in out.splitlines() if p.strip().isdigit()]
        if pids:
            st = os.stat(f"/proc/{pids[0]}")
            grace_candidates.append(max(0.0, now_f - float(st.st_mtime)))
    except Exception:
        pass
    return min(grace_candidates) if grace_candidates else None


def check_and_notify_events():
    if not os.path.exists(NODES_DB) or not os.path.exists(KOMARI_DB):
        return

    conn_n = sqlite3.connect(NODES_DB)
    c_n = conn_n.cursor()
    c_n.execute("SELECT rule_key, config FROM notification_rules WHERE enabled = 1")
    enabled_rules = {}
    for r in c_n.fetchall():
        try:
            enabled_rules[r[0]] = json.loads(r[1])
        except Exception:
            enabled_rules[r[0]] = {}

    def get_state(key, default=""):
        c_n.execute("SELECT state_val FROM notification_states WHERE state_key = ?", (key,))
        row = c_n.fetchone()
        return row[0] if row else default

    def set_state(key, val):
        c_n.execute("INSERT OR REPLACE INTO notification_states (state_key, state_val, updated_at) VALUES (?, ?, CURRENT_TIMESTAMP)", (key, str(val)))
        conn_n.commit()

    now = int(time.time())
    now_dt = datetime.now()
    komari_uptime = _get_komari_uptime_seconds(now)

    # 1. Fetch live servers stats (reuse short TTL cache)
    try:
        stats = get_cached_servers_with_stats()
        servers = stats.get("servers", [])
    except Exception as e:
        conn_n.close()
        return

    # A. Check Server Status, Singbox Status, Resource Exhaustion, Traffic Surge
    for s in servers:
        uuid_val = s["uuid"]
        s_name = s["name"]
        ip = s.get("ipv4") or s.get("ipv6") or "未知 IP"

        # Host Agent Online / Offline (rule: server_status)
        cfg_srv_st = enabled_rules.get("server_status", {})
        host_timeout = int(cfg_srv_st.get("offline_timeout", 120))
        notify_host_rec = bool(cfg_srv_st.get("notify_recovery", True))
        last_rec_time = parse_iso_or_ts(s.get("updated_at"))
        in_komari_grace = (komari_uptime is not None and komari_uptime < max(90, host_timeout))
        host_online = bool(
            s.get("probe_online")
            or s.get("server_online")
            or ((now - last_rec_time) <= host_timeout if last_rec_time > 0 else True)
        )

        if "server_status" in enabled_rules:
            last_host_st = get_state(f"host_st:{uuid_val}")
            host_fail_cnt = int(get_state(f"host_fail_cnt:{uuid_val}", "0") or "0")
            if not last_host_st:
                set_state(f"host_st:{uuid_val}", "online" if host_online else "offline")
                set_state(f"host_fail_cnt:{uuid_val}", "0")
            elif last_host_st == "online":
                if not host_online and not in_komari_grace:
                    host_fail_cnt += 1
                    set_state(f"host_fail_cnt:{uuid_val}", str(host_fail_cnt))
                    # Require 2 consecutive checks before alerting to absorb brief probe reconnects
                    if host_fail_cnt >= 2:
                        set_state(f"host_st:{uuid_val}", "offline")
                        set_state(f"host_off_time:{uuid_val}", str(now))
                        set_state(f"host_fail_cnt:{uuid_val}", "0")
                        timeout_desc = f"{host_timeout // 60} 分钟" if host_timeout >= 60 else f"{host_timeout} 秒"
                        dispatch_notification(
                            title="🔴 服务器系统离线告警",
                            message=f"<b>服务器名称</b>: <code>{s_name}</code>\n<b>IP 地址</b>: <code>{ip}</code>\n<b>状态</b>: 探针心跳已失联超过 {timeout_desc}！主机可能已宕机、断网或被服务商关机。",
                            level="danger",
                            rule_key="server_status"
                        )
                elif host_fail_cnt > 0:
                    set_state(f"host_fail_cnt:{uuid_val}", "0")
            elif last_host_st == "offline" and host_online:
                set_state(f"host_st:{uuid_val}", "online")
                set_state(f"host_fail_cnt:{uuid_val}", "0")
                if notify_host_rec:
                    off_time = int(get_state(f"host_off_time:{uuid_val}", str(now)))
                    dur_s = max(0, now - off_time)
                    dur_txt = f"{dur_s // 60} 分 {dur_s % 60} 秒" if dur_s >= 60 else f"{dur_s} 秒"
                    dispatch_notification(
                        title="🟢 服务器探针恢复上线",
                        message=f"<b>服务器名称</b>: <code>{s_name}</code>\n<b>IP 地址</b>: <code>{ip}</code>\n<b>状态</b>: 探针心跳已恢复正常响应。\n<b>本次离线持续时长</b>: {dur_txt}",
                        level="success",
                        rule_key="server_status"
                    )

        # Sing-box Core Online / Offline (rule: singbox_status)
        cfg_sb = enabled_rules.get("singbox_status") or {}
        sb_timeout = max(60, int(cfg_sb.get("offline_timeout", 75)))
        sb_online = bool(s.get("singbox_online"))
        notify_sb_rec = bool(cfg_sb.get("notify_recovery", True))

        if host_online and s.get("singbox_installed", False) and "singbox_status" in enabled_rules:
            last_sb_st = get_state(f"sb_st:{uuid_val}")
            fail_count = int(get_state(f"sb_fail_cnt:{uuid_val}", "0") or "0")
            rec_count = int(get_state(f"sb_rec_cnt:{uuid_val}", "0") or "0")

            if not last_sb_st:
                set_state(f"sb_st:{uuid_val}", "online" if sb_online else "offline")
                set_state(f"sb_fail_cnt:{uuid_val}", "0")
                set_state(f"sb_rec_cnt:{uuid_val}", "0")
            elif last_sb_st == "online":
                if not sb_online:
                    fail_count += 1
                    set_state(f"sb_fail_cnt:{uuid_val}", str(fail_count))
                    # Debounce: Require 2 consecutive failed checks before firing offline alert
                    if fail_count >= 2:
                        set_state(f"sb_st:{uuid_val}", "offline")
                        set_state(f"sb_off_time:{uuid_val}", str(now))
                        set_state(f"sb_fail_cnt:{uuid_val}", "0")
                        dispatch_notification(
                            title="🔴 Sing-box 核心离线告警",
                            message=f"<b>服务器</b>: <code>{s_name}</code> ({ip})\n<b>异常事件</b>: 主机在线但 Sing-box 核心代理已中断连接超过 {sb_timeout} 秒！\n<b>排查建议</b>: 请登录节点后台或执行 <code>systemctl status sing-box</code> 查看日志排查。",
                            level="danger",
                            rule_key="singbox_status"
                        )
                else:
                    if fail_count > 0:
                        set_state(f"sb_fail_cnt:{uuid_val}", "0")
            elif last_sb_st == "offline":
                if sb_online:
                    rec_count += 1
                    set_state(f"sb_rec_cnt:{uuid_val}", str(rec_count))
                    # Debounce: Require 2 consecutive successful checks before firing recovery alert
                    if rec_count >= 2:
                        set_state(f"sb_st:{uuid_val}", "online")
                        set_state(f"sb_rec_cnt:{uuid_val}", "0")
                        if notify_sb_rec:
                            off_time = int(get_state(f"sb_off_time:{uuid_val}", str(now)))
                            dur_s = max(0, now - off_time)
                            dur_txt = f"{dur_s // 60} 分 {dur_s % 60} 秒" if dur_s >= 60 else f"{dur_s} 秒"
                            dispatch_notification(
                                title="🟢 Sing-box 核心已恢复运行",
                                message=f"<b>服务器</b>: <code>{s_name}</code> ({ip})\n<b>事件</b>: Sing-box 核心代理已重新恢复运行，分流节点就绪。\n<b>本次中断时长</b>: {dur_txt}",
                                level="success",
                                rule_key="singbox_status"
                            )
                else:
                    if rec_count > 0:
                        set_state(f"sb_rec_cnt:{uuid_val}", "0")

        # Targeted per-component SSH auto-repair (only for verified SSH servers with switch enabled)
        _maybe_trigger_component_auto_repair(s, in_komari_grace, now, get_state, set_state)

        # Traffic Burst Surge (rule: traffic_surge)
        if "traffic_surge" in enabled_rules:
            in_rate = s.get("in_rate", 0)
            out_rate = s.get("out_rate", 0)
            cur_mbps = (in_rate + out_rate) * 8 / 1_000_000
            cfg_surge = enabled_rules["traffic_surge"] or {}
            burst_limit = float(cfg_surge.get("burst_mbps", 100))
            burst_gb = float(cfg_surge.get("burst_gb", 5))
            window_min = int(cfg_surge.get("window_min", 10))
            cooldown_sec = int(cfg_surge.get("cooldown_sec", 3600))
            last_surge = int(get_state(f"surge_sent:{uuid_val}", "0"))

            # 1. 实时吞吐流速激增判定
            if burst_limit > 0 and cur_mbps >= burst_limit:
                if now - last_surge > cooldown_sec:
                    set_state(f"surge_sent:{uuid_val}", str(now))
                    dispatch_notification(
                        title="⚡ 突发大流量激增告警",
                        message=f"<b>服务器</b>: <code>{s_name}</code> ({ip})\n<b>实时吞吐</b>: ↓ {format_bytes(in_rate)}/s · ↑ {format_bytes(out_rate)}/s\n<b>实时速率</b>: <b>{cur_mbps:.1f} Mbps</b> (突破设定的 {burst_limit:.0f} Mbps 阈值)\n<b>提示</b>: 检测到短时间内吞吐暴涨，请排查是否有异常大文件下载或订阅被盗刷！",
                        level="warning",
                        rule_key="traffic_surge"
                    )

            # 2. 统计时间窗口内突发消耗 (防盗刷/跑量监测) 判定
            if burst_gb > 0:
                cur_raw_traffic = s.get("raw_total") or s.get("traffic_total") or 0
                snap_key = f"surge_snap:{uuid_val}"
                snap_str = get_state(snap_key, "")
                if not snap_str:
                    set_state(snap_key, json.dumps({"ts": now, "raw": cur_raw_traffic}))
                else:
                    try:
                        snap_obj = json.loads(snap_str)
                        snap_ts = snap_obj.get("ts", now)
                        snap_raw = snap_obj.get("raw", cur_raw_traffic)
                        time_passed = max(1, now - snap_ts)
                        traffic_delta = max(0, cur_raw_traffic - snap_raw)

                        if traffic_delta >= burst_gb * (1024 ** 3):
                            if now - last_surge > cooldown_sec:
                                set_state(f"surge_sent:{uuid_val}", str(now))
                                window_desc = f"{int(time_passed // 60)} 分钟" if time_passed >= 60 else f"{time_passed} 秒"
                                dispatch_notification(
                                    title="🚨 突发巨额流量盗刷预警",
                                    message=f"<b>服务器</b>: <code>{s_name}</code> ({ip})\n<b>突发累计消耗</b>: <b>{format_bytes(traffic_delta)}</b> (在 {window_desc} 内消耗超过 {burst_gb} GB)\n<b>提示</b>: 短时间爆发异常巨额流量，极可能出现订阅链接泄露盗刷或高并发爬虫，请尽快检查节点连接！",
                                    level="danger",
                                    rule_key="traffic_surge"
                                )
                            set_state(snap_key, json.dumps({"ts": now, "raw": cur_raw_traffic}))
                        elif time_passed >= window_min * 60:
                            set_state(snap_key, json.dumps({"ts": now, "raw": cur_raw_traffic}))
                    except Exception:
                        set_state(snap_key, json.dumps({"ts": now, "raw": cur_raw_traffic}))

        # Resource Exhaustion (rule: resource_exhaustion)
        if "resource_exhaustion" in enabled_rules:
            cpu_val = s.get("cpu_usage", 0)
            ram_val = s.get("ram_pct", 0)
            disk_val = s.get("disk_pct", 0)
            cfg_res = enabled_rules["resource_exhaustion"] or {}
            c_limit = float(cfg_res.get("cpu_pct", 90))
            m_limit = float(cfg_res.get("mem_pct", 90))
            d_limit = float(cfg_res.get("disk_pct", 90))
            cooldown_sec = int(cfg_res.get("cooldown_sec", 1800))

            res_alerts = []
            if c_limit > 0 and cpu_val >= c_limit: res_alerts.append(f"CPU 使用率已达 {cpu_val:.1f}% (设定阈值: {c_limit}%)")
            if m_limit > 0 and ram_val >= m_limit: res_alerts.append(f"内存使用率已达 {ram_val:.1f}% (设定阈值: {m_limit}%)")
            if d_limit > 0 and disk_val >= d_limit: res_alerts.append(f"磁盘空间占用已达 {disk_val:.1f}% (设定阈值: {d_limit}%)")

            if res_alerts:
                last_res_sent = int(get_state(f"res_sent:{uuid_val}", "0"))
                if now - last_res_sent > cooldown_sec:
                    set_state(f"res_sent:{uuid_val}", str(now))
                    dispatch_notification(
                        title="⚠️ 硬件资源枯竭预警",
                        message=f"<b>服务器</b>: <code>{s_name}</code> ({ip})\n" + "\n".join([f"• {a}" for a in res_alerts]) + "\n<b>建议</b>: 请登录服务器清理临时文件或排查高负载进程。",
                        level="danger",
                        rule_key="resource_exhaustion"
                    )

    # B. Check Server Expiration & Monthly Traffic Limit (from komari.db)
    if "server_expiration" in enabled_rules or "traffic_threshold" in enabled_rules:
        try:
            conn_k = sqlite3.connect(KOMARI_DB)
            ck = conn_k.cursor()
            ck.execute("SELECT uuid, name, ipv4, expired_at, traffic_limit FROM clients")
            client_rows = ck.fetchall()
            conn_k.close()

            for c_uuid, c_name, c_ip, c_exp, c_limit in client_rows:
                # Expiration
                if c_exp and "server_expiration" in enabled_rules:
                    exp_ts = parse_iso_or_ts(c_exp)
                    if exp_ts > 0:
                        exp_dt = datetime.fromtimestamp(exp_ts)
                        days_left = (exp_dt.date() - now_dt.date()).days
                        remind_days = enabled_rules["server_expiration"].get("remind_days", [30, 15, 7, 3, 1])
                        if days_left in remind_days:
                            st_key = f"exp_sent:{c_uuid}:{days_left}:{exp_dt.strftime('%Y%m%d')}"
                            if not get_state(st_key):
                                set_state(st_key, "1")
                                dispatch_notification(
                                    title=f"⏳ 服务器到期续费提醒 (仅剩 {days_left} 天)",
                                    message=f"<b>服务器名称</b>: <code>{c_name}</code>\n<b>IP 地址</b>: <code>{c_ip or '未知'}</code>\n<b>到期时间</b>: <code>{exp_dt.strftime('%Y-%m-%d')}</code>\n<b>剩余天数</b>: <b>{days_left} 天</b>\n<b>提示</b>: 请及时前往服务商平台续费，防止机器被回收释放！",
                                    level="danger" if days_left <= 3 else "warning",
                                    rule_key="server_expiration"
                                )

                # Traffic Limit Threshold (based on proxy node traffic consumed)
                if c_limit and c_limit > 0 and "traffic_threshold" in enabled_rules:
                    match_s = next((x for x in servers if x["uuid"] == c_uuid), None)
                    if match_s:
                        used_bytes = match_s.get("node_traffic_total", 0)
                        pct = (used_bytes / c_limit) * 100
                        cur_ym = now_dt.strftime("%Y-%m")
                        for th in enabled_rules["traffic_threshold"].get("thresholds", [80, 90, 100]):
                            if pct >= th:
                                th_key = f"th_sent:{c_uuid}:{th}:{cur_ym}"
                                if not get_state(th_key):
                                    set_state(th_key, "1")
                                    dispatch_notification(
                                        title=f"📊 节点流量使用已达 {th}% 预警",
                                        message=f"<b>服务器</b>: <code>{c_name}</code>\n<b>经过节点已用流量</b>: {format_bytes(used_bytes)}\n<b>配额上限</b>: {format_bytes(c_limit)}\n<b>消耗比例</b>: <b>{pct:.1f}%</b>\n<b>注意</b>: 请留意节点配额分配！",
                                        level="danger" if th >= 100 else "warning",
                                        rule_key="traffic_threshold"
                                    )
        except Exception:
            pass

    # C. Monthly Cycle Reset Notification (rule: traffic_threshold)
    if "traffic_threshold" in enabled_rules:
        if now_dt.day == 1 and now_dt.hour == 0 and now_dt.minute < 10:
            cur_ym = now_dt.strftime("%Y-%m")
            m_key = f"monthly_reset_notify:{cur_ym}"
            if not get_state(m_key):
                set_state(m_key, "1")
                dispatch_notification(
                    title="📅 月度流量统计周期重置提醒",
                    message=f"<b>通知</b>: 新月份 <b>{cur_ym}</b> 周期已开启！\n各节点当月流量配额重置，监控数据进入新一轮统计周期。",
                    level="info",
                    rule_key="traffic_threshold"
                )

    # D. Check Admin Panel Login Security (rule: admin_login)
    if "admin_login" in enabled_rules:
        try:
            conn_k = sqlite3.connect(KOMARI_DB)
            ck = conn_k.cursor()
            ck.execute("SELECT session, ip, user_agent, created_at FROM sessions ORDER BY created_at DESC LIMIT 1")
            row = ck.fetchone()
            conn_k.close()
            if row:
                s_id, s_ip, s_ua, s_created = row
                last_s_id = get_state("last_known_session")
                if not last_s_id:
                    set_state("last_known_session", s_id)
                elif last_s_id != s_id:
                    set_state("last_known_session", s_id)
                    ua_short = (s_ua[:60] + "...") if s_ua and len(s_ua) > 60 else (s_ua or "未知终端")
                    dispatch_notification(
                        title="🛡️ 管理后台新登录安全提醒",
                        message=f"<b>登录 IP</b>: <code>{s_ip}</code>\n<b>操作时间</b>: <code>{s_created}</code>\n<b>终端信息</b>: <code>{ua_short}</code>\n<i>如非管理员本人操作，请立即登录服务器排查凭据安全！</i>",
                        level="info",
                        rule_key="admin_login"
                    )
        except Exception:
            pass

    # E. Daily Health Report (rule: daily_report)
    if "daily_report" in enabled_rules:
        cfg = enabled_rules["daily_report"]
        rep_time = cfg.get("report_time", "09:00")
        today_str = now_dt.strftime("%Y-%m-%d")
        cur_hhmm = now_dt.strftime("%H:%M")

        if cur_hhmm == rep_time and get_state("last_daily_report_date") != today_str:
            set_state("last_daily_report_date", today_str)
            on_count = sum(1 for s in servers if s.get("singbox_online"))
            tot_s = len(servers)
            tot_traffic = sum(s.get("node_traffic_total", 0) for s in servers)

            panel_brand = get_panel_name()
            dispatch_notification(
                title=f"📊 {panel_brand} 每日运维健康简报",
                message=f"<b>监控服务器总数</b>: {tot_s} 台\n<b>Sing-box 在线</b>: {on_count} / {tot_s} 台\n<b>经过节点累计消耗</b>: {format_bytes(tot_traffic)}\n\n<i>所有节点监控服务运行正常，祝您今天使用愉快！</i>",
                level="report",
                rule_key="daily_report"
            )

    # F. Check Node TCP Connectivity / GFW Block (rule: network_block)
    if "network_block" in enabled_rules:
        rule_cfg = enabled_rules.get("network_block") or {}
        fail_threshold = int(rule_cfg.get("fail_threshold", 2))
        notify_recovery = bool(rule_cfg.get("notify_on_recovery", True))
        try:
            c_n.execute("SELECT id, name, server_name, server_ip, port, protocol, sni, server_uuid FROM nodes WHERE enabled = 1")
            nodes_to_check = c_n.fetchall()
            if nodes_to_check:
                def check_single_node(n_row):
                    nid, nname, sname, ip, port, proto, sni, suuid = n_row
                    # 若归属主机探针当前处于离线状态，节点必然不可用，直接判定不可达，防止误报
                    if suuid and get_state(f"host_st:{suuid}") == "offline":
                        return n_row, {"success": False, "latency_ms": None, "error": "归属主机探针处于离线状态 (服务器掉线/重装未对接)"}
                    res = ping_node_handshake(ip, port, protocol=proto, sni=sni, timeout=3.5)
                    return n_row, res

                with concurrent.futures.ThreadPoolExecutor(max_workers=min(8, len(nodes_to_check))) as pool:
                    results = list(pool.map(check_single_node, nodes_to_check))

                for (nid, nname, sname, ip, port, proto, sni, suuid), res in results:
                    last_tcp_st = get_state(f"node_tcp_st:{nid}")
                    fail_cnt = int(get_state(f"node_tcp_fail:{nid}", "0"))

                    # 若主机处于离线状态，绝对不触发恢复解除通知
                    is_host_offline = bool(suuid and get_state(f"host_st:{suuid}") == "offline")
                    if is_host_offline:
                        set_state(f"node_tcp_st:{nid}", "blocked")
                        continue

                    if not res.get("success"):
                        fail_cnt += 1
                        set_state(f"node_tcp_fail:{nid}", str(fail_cnt))
                        if fail_cnt >= fail_threshold:
                            mark_node_failover_status(nid, True)
                            try:
                                c_n.execute("UPDATE nodes SET is_failover = 1 WHERE id = ?", (nid,))
                                conn_n.commit()
                            except Exception: pass
                        if fail_cnt >= fail_threshold and last_tcp_st != "blocked":
                            set_state(f"node_tcp_st:{nid}", "blocked")
                            set_state(f"node_tcp_block_time:{nid}", str(now))
                            err_msg = res.get("error") or "连接超时 (Connection timed out)"
                            is_refused = any(k in err_msg for k in ["拒绝", "refused", "Refused", "未监听", "未运行"])
                            set_state(f"node_block_type:{nid}", "refused" if is_refused else "timeout")
                            
                            if is_refused:
                                n_title = "⚠️ 节点 Sing-box 核心离线 / 端口未监听告警"
                                n_desc = f"目标端口连接被拒绝 (Connection Refused)，说明宿主服务器上的 Sing-box 代理核心未在运行或端口未监听。"
                            else:
                                n_title = "🚫 节点 TCP 疑似被墙 / 网络丢包告警"
                                n_desc = f"端口连续 {fail_cnt} 次握手超时失败，可能遭遇 GFW 阻断、机房网络波动或防火墙拦截。"

                            dispatch_notification(
                                title=n_title,
                                message=(
                                    f"<b>节点名称</b>: <code>{nname}</code>\n"
                                    f"<b>归属主机</b>: <code>{sname}</code>\n"
                                    f"<b>目标节点</b>: <code>{ip}:{port}</code>\n"
                                    f"<b>节点协议</b>: <code>{(proto or 'TCP').upper()}</code>\n"
                                    f"<b>检测结果</b>: <b>握手失败</b> ({err_msg})\n"
                                    f"<b>判定说明</b>: {n_desc}\n"
                                    f"<i>建议检查服务器运行状态或更换监听端口。</i>"
                                ),
                                level="danger",
                                rule_key="network_block"
                            )
                    else:
                        set_state(f"node_tcp_fail:{nid}", "0")
                        mark_node_failover_status(nid, False)
                        try:
                            c_n.execute("UPDATE nodes SET is_failover = 0 WHERE id = ?", (nid,))
                            conn_n.commit()
                        except Exception: pass
                        if last_tcp_st == "blocked":
                            set_state(f"node_tcp_st:{nid}", "ok")
                            b_type = get_state(f"node_block_type:{nid}", "timeout")
                            rec_title = "🟢 节点 Sing-box 核心服务已恢复运行" if b_type == "refused" else "🟢 节点 TCP 阻断已恢复解除"
                            if notify_recovery:
                                block_start = int(get_state(f"node_tcp_block_time:{nid}", str(now)))
                                dur_s = max(0, now - block_start)
                                dur_txt = f"{dur_s // 60} 分 {dur_s % 60} 秒" if dur_s >= 60 else f"{dur_s} 秒"
                                lat = res.get("latency_ms", 0)
                                dispatch_notification(
                                    title=rec_title,
                                    message=(
                                        f"<b>节点名称</b>: <code>{nname}</code>\n"
                                        f"<b>归属主机</b>: <code>{sname}</code>\n"
                                        f"<b>目标节点</b>: <code>{ip}:{port}</code>\n"
                                        f"<b>节点协议</b>: <code>{(proto or 'TCP').upper()}</code>\n"
                                        f"<b>恢复状态</b>: <b>TCP 握手成功</b> (延时: <code>{lat} ms</code>)\n"
                                        f"<b>阻断持续时长</b>: {dur_txt}\n"
                                        f"<i>该节点已恢复正常访问与转发能力。</i>"
                                    ),
                                    level="success",
                                    rule_key="network_block"
                                )
                        elif not last_tcp_st:
                            set_state(f"node_tcp_st:{nid}", "ok")
        except Exception as e:
            print("Check node TCP block error:", e)

    conn_n.close()
    check_monthly_traffic_auto_reset()
    run_auto_backup_job()

def check_monthly_traffic_auto_reset():
    now_dt = datetime.now()
    cur_ym = now_dt.strftime("%Y-%m")
    if now_dt.day == 1 and now_dt.hour == 0 and now_dt.minute < 30:
        try:
            conn = sqlite3.connect(NODES_DB)
            c = conn.cursor()
            c.execute("CREATE TABLE IF NOT EXISTS notification_states (state_key TEXT PRIMARY KEY, state_val TEXT, updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP)")
            c.execute("SELECT state_val FROM notification_states WHERE state_key = ?", (f"traffic_auto_reset:{cur_ym}",))
            row = c.fetchone()
            if not row:
                c.execute("UPDATE subscriptions SET traffic_used_bytes = 0")
                c.execute("INSERT OR REPLACE INTO notification_states (state_key, state_val, updated_at) VALUES (?, '1', CURRENT_TIMESTAMP)", (f"traffic_auto_reset:{cur_ym}",))
                conn.commit()
                print(f"[TrafficAutoReset] Successfully auto-reset monthly traffic for cycle {cur_ym}")
                dispatch_notification(
                    title=f"📅 月度流量配额自动清零完成 ({cur_ym})",
                    message="新月份已到达，系统已自动重置所有用户的当月流量配额！",
                    level="info",
                    rule_key="traffic_threshold"
                )
            conn.close()
        except Exception as e:
            print(f"[TrafficAutoReset] Error: {e}")

def run_auto_backup_job(force=False):
    now_dt = datetime.now()
    today_str = now_dt.strftime("%Y%m%d")
    ts_str = now_dt.strftime("%Y%m%d_%H%M%S")
    # Run once per day around 03:00 to 04:00 AM unless forced
    if not force and now_dt.hour != 3:
        return {"ok": False, "msg": "Skipped (not scheduled hour)"}
    try:
        conn = sqlite3.connect(NODES_DB)
        c = conn.cursor()
        c.execute("CREATE TABLE IF NOT EXISTS notification_states (state_key TEXT PRIMARY KEY, state_val TEXT, updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP)")
        if not force:
            c.execute("SELECT state_val FROM notification_states WHERE state_key = ?", (f"auto_backup:{today_str}",))
            if c.fetchone():
                conn.close()
                return {"ok": False, "msg": "Already backed up today"}

        backup_dir = os.path.join(BASE_DIR, "backups")
        os.makedirs(backup_dir, exist_ok=True)
        bak_name = f"nodes_manual_{ts_str}.db" if force else f"nodes_{today_str}.db"
        raw_bak = os.path.join(backup_dir, bak_name)
        gz_bak = f"{raw_bak}.gz"

        # Clean non-locking snapshot using SQLite backup API
        src = sqlite3.connect(NODES_DB)
        dst = sqlite3.connect(raw_bak)
        src.backup(dst)
        dst.close()
        src.close()

        with open(raw_bak, 'rb') as f_in, gzip.open(gz_bak, 'wb') as f_out:
            shutil.copyfileobj(f_in, f_out)
        try: os.remove(raw_bak)
        except Exception: pass

        if not force:
            c.execute("INSERT OR REPLACE INTO notification_states (state_key, state_val, updated_at) VALUES (?, '1', CURRENT_TIMESTAMP)", (f"auto_backup:{today_str}",))
            conn.commit()

        # Clean rolling backups older than 7 days
        for f in os.listdir(backup_dir):
            fp = os.path.join(backup_dir, f)
            if os.path.isfile(fp) and (time.time() - os.path.getmtime(fp)) > 7 * 86400:
                try: os.remove(fp)
                except Exception: pass

        # Send to Telegram if configured
        c.execute("SELECT config FROM notification_channels WHERE type = 'telegram' AND enabled = 1 LIMIT 1")
        tg_ch = c.fetchone()
        conn.close()

        tg_sent = False
        if tg_ch:
            try:
                tg_cfg = json.loads(tg_ch[0])
                b_tok = tg_cfg.get("bot_token", "").strip()
                c_id = tg_cfg.get("chat_id", "").strip()
                if b_tok and c_id and os.path.exists(gz_bak):
                    tag_str = "即时手动快照备份" if force else "每日数据库自动快照备份"
                    panel_brand = get_panel_name()
                    tg_sent = send_file_to_telegram(b_tok, c_id, gz_bak, caption=f"📦 {panel_brand} {tag_str} ({now_dt.strftime('%Y-%m-%d %H:%M:%S')})")
            except Exception as e:
                print(f"[AutoBackup] Telegram send failed: {e}")

        file_size = os.path.getsize(gz_bak) if os.path.exists(gz_bak) else 0
        print(f"[AutoBackup] Backup completed: {gz_bak} (size={file_size}, tg_sent={tg_sent})")
        return {"ok": True, "file": os.path.basename(gz_bak), "size": file_size, "tg_sent": tg_sent}
    except Exception as e:
        print(f"[AutoBackup] Error during backup: {e}")
        return {"ok": False, "error": str(e)}

def run_notification_engine():
    time.sleep(15)
    print("Notification Engine started successfully.")
    while True:
        try:
            check_and_notify_events()
        except Exception as e:
            print("Notification Engine tick error:", e)
        time.sleep(30)

