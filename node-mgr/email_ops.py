"""Email verification templates, SMTP delivery, and verification code lifecycle helpers."""

import hashlib
import hmac
import html
import json
import os
import re
import secrets
import smtplib
import threading
import time
from datetime import datetime
from email.header import Header
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from email.utils import formataddr

import config
from config import NODES_DB, _db_conn

_EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}$")
_CODE_RATE_LOCK = threading.Lock()
_IP_SEND_TIMES = {}

EMAIL_TEMPLATES = [
    {
        "id": "aurora",
        "name": "极光渐变 · Aurora",
        "desc": "紫粉蓝现代渐变风格，视觉通透大气，默认推荐",
        "accent": "#7c3aed",
        "bg": "linear-gradient(135deg, #6366f1 0%, #a855f7 52%, #ec4899 100%)",
    },
    {
        "id": "minimal",
        "name": "极简商务 · Minimal",
        "desc": "纯净白底搭配深灰排版，清晰利落、专业克制",
        "accent": "#0f172a",
        "bg": "linear-gradient(135deg, #1e293b 0%, #334155 100%)",
    },
    {
        "id": "sakura",
        "name": "樱花粉彩 · Sakura",
        "desc": "柔和马卡龙粉紫主题，契合 Komari 轻盈美学",
        "accent": "#ec4899",
        "bg": "linear-gradient(135deg, #f472b6 0%, #ec4899 55%, #a855f7 100%)",
    },
    {
        "id": "cyber",
        "name": "暗夜星际 · Cyber Dark",
        "desc": "深空曜石黑底搭配青紫霓虹光效，极具科技感",
        "accent": "#06b6d4",
        "bg": "linear-gradient(135deg, #0f172a 0%, #1e1b4b 55%, #0e7490 100%)",
    },
]

_VALID_TEMPLATE_IDS = {t["id"] for t in EMAIL_TEMPLATES}


def sanitize_email_template_id(raw_id):
    tid = str(raw_id or "").strip().lower()
    return tid if tid in _VALID_TEMPLATE_IDS else "aurora"


def is_valid_email(email):
    s = str(email or "").strip()
    return bool(s and len(s) <= 128 and _EMAIL_RE.match(s))


def parse_email_whitelist(raw_val):
    items = []
    for part in re.split(r"[\s,;，；]+", str(raw_val or "").strip()):
        dom = part.strip().lstrip("@").lower()
        if dom:
            items.append(dom)
    return items


def is_email_domain_allowed(email, whitelist_raw):
    allowed = parse_email_whitelist(whitelist_raw)
    if not allowed:
        return True
    s = str(email or "").strip().lower()
    if "@" not in s:
        return False
    dom = s.rsplit("@", 1)[1]
    return dom in allowed


def _as_bool(val, default=False):
    if val is None:
        return default
    if isinstance(val, bool):
        return val
    if isinstance(val, (int, float)):
        return bool(val)
    s = str(val).strip().lower()
    if s in ("1", "true", "yes", "on"):
        return True
    if s in ("0", "false", "no", "off", ""):
        return False
    return default


def _read_komari_configs_dict():
    out = {}
    kdb = config.KOMARI_DB
    if not kdb or not os.path.exists(kdb):
        return out
    try:
        with _db_conn(kdb) as conn_k:
            rows = conn_k.execute("SELECT key, value FROM configs").fetchall()
            for k, v in rows:
                try:
                    out[str(k)] = json.loads(v)
                except Exception:
                    out[str(k)] = v
    except Exception:
        pass
    return out


def get_registration_configs():
    """Return normalized registration & SMTP settings with safe defaults (disabled by default)."""
    raw = _read_komari_configs_dict()
    try:
        default_traffic_gb = max(0.0, float(raw.get("register_default_traffic_gb", 5) or 0))
    except (TypeError, ValueError):
        default_traffic_gb = 5.0
    try:
        default_expire_days = max(0, int(raw.get("register_default_expire_days", 30) or 0))
    except (TypeError, ValueError):
        default_expire_days = 30
    try:
        default_max_devices = max(0, min(9999, int(raw.get("register_default_max_devices", 2) or 0)))
    except (TypeError, ValueError):
        default_max_devices = 2
    try:
        smtp_port = max(1, min(65535, int(raw.get("smtp_port", 465) or 465)))
    except (TypeError, ValueError):
        smtp_port = 465

    sec = str(raw.get("smtp_security") or "ssl").strip().lower()
    if sec not in ("ssl", "starttls", "none"):
        sec = "ssl"

    try:
        smtp_hourly_limit = max(0, min(10000, int(raw.get("register_smtp_hourly_limit", 50) or 0)))
    except (TypeError, ValueError):
        smtp_hourly_limit = 50
    try:
        lockout_minutes = max(1, min(1440, int(raw.get("auth_lockout_minutes", 15) or 15)))
    except (TypeError, ValueError):
        lockout_minutes = 15

    login_cap_mode = str(raw.get("login_captcha_mode") or "adaptive").strip().lower()
    if login_cap_mode not in ("adaptive", "always", "off"):
        login_cap_mode = "adaptive"

    return {
        "registration_enabled": _as_bool(raw.get("registration_enabled"), False),
        "register_require_email_verify": _as_bool(raw.get("register_require_email_verify"), True),
        "register_captcha_enabled": _as_bool(raw.get("register_captcha_enabled"), True),
        "register_block_disposable_email": _as_bool(raw.get("register_block_disposable_email"), True),
        "register_smtp_hourly_limit": smtp_hourly_limit,
        "login_captcha_mode": login_cap_mode,
        "auth_lockout_minutes": lockout_minutes,
        "register_default_traffic_gb": default_traffic_gb,
        "register_default_expire_days": default_expire_days,
        "register_default_max_devices": default_max_devices,
        "register_email_whitelist": str(raw.get("register_email_whitelist") or "").strip(),
        "register_email_template": sanitize_email_template_id(raw.get("register_email_template")),
        "smtp_host": str(raw.get("smtp_host") or "").strip(),
        "smtp_port": smtp_port,
        "smtp_security": sec,
        "smtp_user": str(raw.get("smtp_user") or "").strip(),
        "smtp_pass": str(raw.get("smtp_pass") or ""),
        "smtp_from_name": str(raw.get("smtp_from_name") or "").strip(),
    }


def is_smtp_configured(cfg=None):
    c = cfg if isinstance(cfg, dict) else get_registration_configs()
    return bool(str(c.get("smtp_host") or "").strip() and str(c.get("smtp_user") or "").strip() and str(c.get("smtp_pass") or ""))


def ensure_email_verify_table(conn):
    conn.execute(
        """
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
        """
    )
    conn.execute("CREATE INDEX IF NOT EXISTS idx_email_verify_lookup ON email_verify_codes(email, used, expires_at)")


def _hash_code(code, salt):
    return hashlib.sha256(f"{salt}:{str(code).strip()}".encode("utf-8")).hexdigest()


def issue_verification_code(email, client_ip="", ttl_seconds=600, cooldown_seconds=60, now_ts=None):
    """Create and persist a 6-digit email verification code with email cooldown and IP rate limit."""
    norm_email = str(email or "").strip().lower()
    if not is_valid_email(norm_email):
        return False, "请输入有效的电子邮箱地址", 0

    ts = int(now_ts if now_ts is not None else time.time())
    ip_key = str(client_ip or "unknown").strip() or "unknown"

    with _CODE_RATE_LOCK:
        recent_ip = [t for t in _IP_SEND_TIMES.get(ip_key, []) if ts - t < 600]
        _IP_SEND_TIMES[ip_key] = recent_ip
        if len(recent_ip) >= 12:
            return False, "当前网络请求验证码过于频繁，请稍后再试", 60

    with _db_conn(NODES_DB) as conn:
        ensure_email_verify_table(conn)
        row = conn.execute(
            "SELECT created_at FROM email_verify_codes WHERE email = ? AND used = 0 ORDER BY id DESC LIMIT 1",
            (norm_email,),
        ).fetchone()
        if row and (ts - int(row[0] or 0)) < cooldown_seconds:
            wait_sec = max(1, cooldown_seconds - (ts - int(row[0] or 0)))
            return False, f"验证码已发送，请 {wait_sec} 秒后再试", wait_sec

        code = f"{secrets.randbelow(1000000):06d}"
        salt = secrets.token_hex(8)
        code_hash = _hash_code(code, salt)
        expires_at = ts + int(ttl_seconds)
        # Invalidate older active codes for this address before issuing a new one
        conn.execute("UPDATE email_verify_codes SET used = 1 WHERE email = ? AND used = 0", (norm_email,))
        conn.execute(
            """
            INSERT INTO email_verify_codes (email, code_hash, salt, client_ip, created_at, expires_at, attempts, used)
            VALUES (?, ?, ?, ?, ?, ?, 0, 0)
            """,
            (norm_email, code_hash, salt, ip_key[:64], ts, expires_at),
        )
        conn.execute("DELETE FROM email_verify_codes WHERE expires_at < ?", (ts - 86400,))
        conn.commit()

    with _CODE_RATE_LOCK:
        recent_ip = [t for t in _IP_SEND_TIMES.get(ip_key, []) if ts - t < 600]
        recent_ip.append(ts)
        _IP_SEND_TIMES[ip_key] = recent_ip

    return True, code, 0


def verify_and_consume_code(email, code, max_attempts=5, now_ts=None):
    """Verify a 6-digit email verification code in constant time and mark it consumed."""
    norm_email = str(email or "").strip().lower()
    raw_code = re.sub(r"\s+", "", str(code or ""))
    if not norm_email or not raw_code:
        return False, "请输入邮箱和验证码"

    ts = int(now_ts if now_ts is not None else time.time())
    with _db_conn(NODES_DB) as conn:
        ensure_email_verify_table(conn)
        row = conn.execute(
            """
            SELECT id, code_hash, salt, expires_at, attempts
            FROM email_verify_codes
            WHERE email = ? AND used = 0
            ORDER BY id DESC LIMIT 1
            """,
            (norm_email,),
        ).fetchone()
        if not row:
            return False, "验证码不存在或已失效，请重新获取"
        rec_id, expected_hash, salt, expires_at, attempts = row
        if ts > int(expires_at or 0):
            conn.execute("UPDATE email_verify_codes SET used = 1 WHERE id = ?", (rec_id,))
            conn.commit()
            return False, "验证码已过期，请重新获取"

        cand_hash = _hash_code(raw_code, salt)
        if not hmac.compare_digest(cand_hash, str(expected_hash or "")):
            new_attempts = int(attempts or 0) + 1
            if new_attempts >= max_attempts:
                conn.execute("UPDATE email_verify_codes SET attempts = ?, used = 1 WHERE id = ?", (new_attempts, rec_id))
                conn.commit()
                return False, "验证码连续错误次数过多，已作废，请重新获取"
            conn.execute("UPDATE email_verify_codes SET attempts = ? WHERE id = ?", (new_attempts, rec_id))
            conn.commit()
            return False, "邮箱验证码不正确"

        conn.execute("UPDATE email_verify_codes SET used = 1 WHERE id = ?", (rec_id,))
        conn.commit()
        return True, ""


def render_verification_email(template_id, code, panel_name="Komari Pro", expire_minutes=10, to_email="", is_test=False):
    """Render one of the styled HTML verification email templates plus plain text fallback."""
    tid = sanitize_email_template_id(template_id)
    safe_panel = html.escape(str(panel_name or "Komari Pro").strip() or "Komari Pro")
    safe_code = html.escape(str(code or "000000").strip())
    safe_email = html.escape(str(to_email or "").strip())
    year_str = str(datetime.now().year)
    exp_min = max(1, int(expire_minutes or 10))
    badge_txt = "测试邮件预览" if is_test else "账号注册验证"
    intro_line = (
        f"您好！管理员正在测试 <strong style=\"color:inherit;\">{safe_panel}</strong> 的发信邮箱服务配置。"
        if is_test
        else f"欢迎注册 <strong style=\"color:inherit;\">{safe_panel}</strong>！您正在进行新账号邮箱所有权验证。"
    )
    subject = f"[{panel_name}] {'测试邮件 · ' if is_test else ''}您的注册验证码：{code}"
    text_body = (
        f"[{panel_name}] {badge_txt}\n\n"
        f"您的 6 位数字验证码为：{code}\n"
        f"有效期：{exp_min} 分钟，请勿泄露给他人。\n"
        f"如非本人操作，请忽略此邮件。\n"
    )

    recipient_row = (
        f"<p style=\"margin:0 0 18px 0;font-size:13px;line-height:1.6;color:#64748b;\">验证邮箱：<span style=\"font-family:monospace;font-weight:600;\">{safe_email}</span></p>"
        if safe_email
        else ""
    )

    if tid == "minimal":
        html_body = f"""<!DOCTYPE html>
<html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"></head>
<body style="margin:0;padding:28px 14px;background-color:#f8fafc;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,'PingFang SC','Microsoft YaHei',sans-serif;color:#0f172a;">
  <table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="max-width:540px;margin:0 auto;background:#ffffff;border:1px solid #e2e8f0;border-radius:16px;overflow:hidden;">
    <tr><td style="height:4px;background:#0f172a;font-size:0;line-height:0;">&nbsp;</td></tr>
    <tr><td style="padding:32px 32px 28px 32px;">
      <table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="margin-bottom:22px;">
        <tr>
          <td style="font-size:18px;font-weight:800;color:#0f172a;letter-spacing:-0.3px;">{safe_panel}</td>
          <td align="right"><span style="display:inline-block;padding:4px 10px;border-radius:999px;background:#f1f5f9;color:#475569;font-size:11px;font-weight:700;">{badge_txt}</span></td>
        </tr>
      </table>
      <p style="margin:0 0 14px 0;font-size:15px;line-height:1.7;color:#334155;">{intro_line}</p>
      {recipient_row}
      <div style="margin:22px 0;padding:22px 16px;background:#f8fafc;border:1px solid #e2e8f0;border-radius:12px;text-align:center;">
        <div style="font-size:11px;font-weight:700;color:#64748b;letter-spacing:1.5px;text-transform:uppercase;margin-bottom:8px;">一次性安全验证码</div>
        <div style="font-family:'SFMono-Regular',Consolas,'Liberation Mono',Menlo,monospace;font-size:34px;font-weight:800;letter-spacing:8px;color:#0f172a;padding-left:8px;">{safe_code}</div>
      </div>
      <p style="margin:0 0 10px 0;font-size:13px;line-height:1.65;color:#475569;">请在 <strong>{exp_min} 分钟</strong> 内返回注册页面输入此验证码。切勿将验证码转发或透露给任何人。</p>
      <hr style="border:none;border-top:1px solid #f1f5f9;margin:22px 0 16px 0;">
      <p style="margin:0;font-size:12px;color:#94a3b8;line-height:1.6;">如果这不是您发起的操作，请直接忽略此邮件。系统自动发送，请勿回复。 · © {year_str} {safe_panel}</p>
    </td></tr>
  </table>
</body></html>"""
    elif tid == "sakura":
        html_body = f"""<!DOCTYPE html>
<html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"></head>
<body style="margin:0;padding:28px 14px;background-color:#fdf2f8;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,'PingFang SC','Microsoft YaHei',sans-serif;color:#1f2937;">
  <table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="max-width:540px;margin:0 auto;background:#ffffff;border:1px solid #fbcfe8;border-radius:24px;overflow:hidden;box-shadow:0 12px 30px rgba(236,72,153,0.10);">
    <tr><td style="padding:28px 30px;background:linear-gradient(135deg,#f472b6 0%,#ec4899 55%,#a855f7 100%);color:#ffffff;">
      <div style="font-size:12px;font-weight:700;letter-spacing:1.2px;opacity:0.9;margin-bottom:6px;">🌸 {badge_txt}</div>
      <div style="font-size:22px;font-weight:900;letter-spacing:-0.3px;">{safe_panel}</div>
    </td></tr>
    <tr><td style="padding:28px 30px;">
      <p style="margin:0 0 14px 0;font-size:15px;line-height:1.7;color:#374151;">{intro_line}</p>
      {recipient_row}
      <div style="margin:20px 0;padding:22px 16px;background:linear-gradient(180deg,#fdf2f8 0%,#faf5ff 100%);border:1.5px dashed #f472b6;border-radius:18px;text-align:center;">
        <div style="font-size:12px;font-weight:700;color:#db2777;margin-bottom:8px;">您的 6 位数字验证码</div>
        <div style="font-family:'SFMono-Regular',Consolas,Menlo,monospace;font-size:36px;font-weight:900;letter-spacing:8px;color:#be185d;padding-left:8px;">{safe_code}</div>
        <div style="margin-top:10px;display:inline-block;padding:4px 12px;border-radius:999px;background:#ffffff;border:1px solid #fbcfe8;font-size:11px;font-weight:700;color:#9d174d;">⏳ {exp_min} 分钟内有效</div>
      </div>
      <p style="margin:0;font-size:12.5px;line-height:1.7;color:#6b7280;">安全提示：验证码仅用于本次账号注册验证，请勿向他人泄露。如非本人申请，忽略此邮件即可。</p>
    </td></tr>
    <tr><td style="padding:14px 30px 22px 30px;background:#fffafc;border-top:1px solid #fce7f3;font-size:11.5px;color:#9ca3af;text-align:center;">
      © {year_str} {safe_panel} · 由系统自动发送，请勿直接回复
    </td></tr>
  </table>
</body></html>"""
    elif tid == "cyber":
        html_body = f"""<!DOCTYPE html>
<html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"></head>
<body style="margin:0;padding:28px 14px;background-color:#090d16;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,'PingFang SC','Microsoft YaHei',sans-serif;color:#e2e8f0;">
  <table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="max-width:540px;margin:0 auto;background:#111827;border:1px solid #1e293b;border-radius:20px;overflow:hidden;box-shadow:0 16px 40px rgba(0,0,0,0.45);">
    <tr><td style="padding:26px 30px;background:linear-gradient(135deg,#0f172a 0%,#1e1b4b 55%,#0e7490 100%);border-bottom:1px solid #1e293b;">
      <table role="presentation" width="100%" cellspacing="0" cellpadding="0">
        <tr>
          <td style="font-size:20px;font-weight:900;color:#f8fafc;letter-spacing:0.3px;">⚡ {safe_panel}</td>
          <td align="right"><span style="display:inline-block;padding:4px 10px;border-radius:8px;background:rgba(6,182,212,0.16);border:1px solid rgba(34,211,238,0.35);color:#67e8f9;font-size:11px;font-weight:700;">{badge_txt}</span></td>
        </tr>
      </table>
    </td></tr>
    <tr><td style="padding:28px 30px;">
      <p style="margin:0 0 14px 0;font-size:14.5px;line-height:1.7;color:#cbd5e1;">{intro_line}</p>
      {f'<p style="margin:0 0 16px 0;font-size:12.5px;color:#94a3b8;">目标邮箱：<span style="font-family:monospace;color:#67e8f9;">{safe_email}</span></p>' if safe_email else ''}
      <div style="margin:22px 0;padding:24px 16px;background:#0b1120;border:1px solid #0891b2;border-radius:14px;text-align:center;">
        <div style="font-size:11px;font-weight:700;color:#38bdf8;letter-spacing:2px;margin-bottom:10px;">VERIFICATION CODE</div>
        <div style="font-family:'SFMono-Regular',Consolas,Menlo,monospace;font-size:36px;font-weight:900;letter-spacing:9px;color:#22d3ee;padding-left:9px;">{safe_code}</div>
        <div style="margin-top:10px;font-size:11.5px;color:#64748b;">有效期 <span style="color:#94a3b8;font-weight:700;">{exp_min} 分钟</span> · 校验后自动失效</div>
      </div>
      <p style="margin:0;font-size:12px;line-height:1.7;color:#64748b;">请妥善保管您的验证码，切勿泄露给第三方。若非本人操作请忽略本邮件。</p>
    </td></tr>
    <tr><td style="padding:14px 30px 20px 30px;background:#0b1120;border-top:1px solid #1e293b;font-size:11px;color:#475569;text-align:center;">
      © {year_str} {safe_panel} · Automated Security Notice
    </td></tr>
  </table>
</body></html>"""
    else:
        # aurora (default)
        html_body = f"""<!DOCTYPE html>
<html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"></head>
<body style="margin:0;padding:28px 14px;background-color:#f3f4f8;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,'PingFang SC','Microsoft YaHei',sans-serif;color:#1e293b;">
  <table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="max-width:540px;margin:0 auto;background:#ffffff;border-radius:22px;overflow:hidden;box-shadow:0 14px 36px rgba(99,102,241,0.12);border:1px solid #e5e7eb;">
    <tr><td style="padding:30px 32px;background:linear-gradient(135deg,#6366f1 0%,#a855f7 52%,#ec4899 100%);color:#ffffff;">
      <div style="display:inline-block;padding:4px 10px;border-radius:999px;background:rgba(255,255,255,0.2);font-size:11px;font-weight:700;letter-spacing:0.6px;margin-bottom:10px;">✨ {badge_txt}</div>
      <div style="font-size:23px;font-weight:900;letter-spacing:-0.4px;">{safe_panel}</div>
    </td></tr>
    <tr><td style="padding:30px 32px 26px 32px;">
      <p style="margin:0 0 14px 0;font-size:15px;line-height:1.7;color:#334155;">{intro_line}</p>
      {recipient_row}
      <div style="margin:22px 0;padding:24px 16px;background:linear-gradient(135deg,#eef2ff 0%,#faf5ff 55%,#fdf2f8 100%);border:1.5px dashed #a78bfa;border-radius:16px;text-align:center;">
        <div style="font-size:12px;font-weight:700;color:#6d28d9;margin-bottom:8px;">请填写以下 6 位邮箱验证码</div>
        <div style="font-family:'SFMono-Regular',Consolas,Menlo,monospace;font-size:36px;font-weight:900;letter-spacing:9px;color:#4f46e5;padding-left:9px;">{safe_code}</div>
        <div style="margin-top:10px;font-size:11.5px;color:#64748b;">验证码将在 <strong style="color:#4f46e5;">{exp_min} 分钟</strong> 后失效</div>
      </div>
      <p style="margin:0;font-size:12.5px;line-height:1.7;color:#64748b;">为保障您的账号安全，请勿将此验证码告知任何人。如您并未发起注册请求，请忽略此邮件。</p>
    </td></tr>
    <tr><td style="padding:14px 32px 20px 32px;background:#f8fafc;border-top:1px solid #f1f5f9;font-size:11.5px;color:#94a3b8;text-align:center;">
      © {year_str} {safe_panel} · 系统自动发送，请勿直接回复
    </td></tr>
  </table>
</body></html>"""

    return {
        "template_id": tid,
        "subject": subject,
        "html": html_body,
        "text": text_body,
    }


def send_smtp_email(smtp_cfg, to_email, subject, html_body, text_body="", timeout=12):
    """Send an HTML+plain-text multipart email via configured SMTP server."""
    host = str(smtp_cfg.get("smtp_host") or "").strip()
    user = str(smtp_cfg.get("smtp_user") or "").strip()
    password = str(smtp_cfg.get("smtp_pass") or "")
    port = int(smtp_cfg.get("smtp_port") or 465)
    sec = str(smtp_cfg.get("smtp_security") or "ssl").strip().lower()
    from_name = str(smtp_cfg.get("smtp_from_name") or "").strip() or "Komari Pro"

    if not host or not user or not password:
        raise ValueError("发信邮箱 SMTP 服务器、账号或授权码未配置完整")

    msg = MIMEMultipart("alternative")
    msg["Subject"] = Header(subject, "utf-8")
    msg["From"] = formataddr((Header(from_name, "utf-8").encode(), user))
    msg["To"] = to_email
    if text_body:
        msg.attach(MIMEText(text_body, "plain", "utf-8"))
    msg.attach(MIMEText(html_body, "html", "utf-8"))

    if sec == "ssl":
        with smtplib.SMTP_SSL(host, port, timeout=timeout) as srv:
            srv.login(user, password)
            srv.sendmail(user, [to_email], msg.as_string())
    else:
        with smtplib.SMTP(host, port, timeout=timeout) as srv:
            srv.ehlo()
            if sec == "starttls":
                srv.starttls()
                srv.ehlo()
            srv.login(user, password)
            srv.sendmail(user, [to_email], msg.as_string())
