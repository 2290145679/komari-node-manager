"""Anti-bruteforce rate limits, persistent lockouts, disposable email guard, and offline SVG captcha."""

import base64
import hashlib
import hmac
import re
import secrets
import time

from config import NODES_DB, _db_conn

_CAPTCHA_ALPHABET = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ"
_CAPTCHA_COLORS = ("#7c3aed", "#db2777", "#2563eb", "#059669", "#d97706", "#4f46e5")

# Built-in throwaway / disposable email domains frequently abused by registration bots
DISPOSABLE_EMAIL_DOMAINS = frozenset({
    "10minutemail.com", "10minutemail.net", "10minutemail.org", "10minmail.com",
    "20minutemail.com", "33mail.com", "anonbox.net", "bccto.me", "binkmail.com",
    "bobmail.info", "burnermail.io", "chacuo.net", "clrmail.com", "crazymailing.com",
    "deadaddress.com", "discard.email", "dispomail.eu", "disposablemail.com",
    "dispostable.com", "dodgeit.com", "dodgit.com", "dropmail.me", "e4ward.com",
    "emailfake.com", "emailondeck.com", "emlhub.com", "fakeinbox.com", "fakemail.fr",
    "fakemailgenerator.com", "fastacura.com", "filzmail.com", "getairmail.com",
    "getnada.com", "guerrillamail.biz", "guerrillamail.com", "guerrillamail.de",
    "guerrillamail.info", "guerrillamail.net", "guerrillamail.org", "harakirimail.com",
    "imgof.com", "inboxbear.com", "incognitomail.org", "instantemailaddress.com",
    "jetable.org", "koszmail.pl", "kurzepost.de", "linshi-email.com", "linshiyouxiang.net",
    "mailcatch.com", "maildrop.cc", "mailexpire.com", "mailforspam.com", "mailhazard.com",
    "mailinator.com", "mailinator.net", "mailinator2.com", "mailnesia.com", "mailnull.com",
    "mailscrap.com", "mailtemp.info", "mailtothis.com", "mintemail.com", "moakt.cc",
    "moakt.co", "moakt.com", "mohmal.com", "mt2015.com", "mytemp.email",
    "nada.email", "nospamfor.us", "nowmymail.com", "objectmail.com", "oneoffmail.com",
    "owlymail.com", "pookmail.com", "proxymail.eu", "rcpt.at", "rmqkr.net",
    "sharklasers.com", "shiftmail.com", "snapmail.cc", "spam4.me", "spambox.us",
    "spamfree24.org", "spamgourmet.com", "spamherelots.com", "spaml.com", "temp-mail.io",
    "temp-mail.org", "tempail.com", "tempalias.com", "tempe-mail.com", "tempemail.co",
    "tempemail.net", "tempinbox.com", "tempmail.cn", "tempmail.com", "tempmail.de",
    "tempmail.dev", "tempmail.net", "tempmail.plus", "tempmailo.com", "tempr.email",
    "throwawayemailaddress.com", "throwawaymail.com", "tmail.ws", "trash-mail.com",
    "trashmail.at", "trashmail.com", "trashmail.de", "trashmail.me", "trashmail.net",
    "wegwerfmail.de", "yopmail.com", "yopmail.fr", "yopmail.net", "027168.com",
})


def is_disposable_email(email):
    """Return True if email belongs to a known disposable/throwaway mail domain."""
    s = str(email or "").strip().lower()
    if "@" not in s:
        return False
    dom = s.rsplit("@", 1)[1].strip(".")
    if not dom:
        return False
    if dom in DISPOSABLE_EMAIL_DOMAINS:
        return True
    parts = dom.split(".")
    for i in range(1, len(parts) - 1):
        parent = ".".join(parts[i:])
        if parent in DISPOSABLE_EMAIL_DOMAINS:
            return True
    return False


def ensure_security_tables(conn):
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS captcha_challenges (
            captcha_id TEXT PRIMARY KEY,
            code_hash TEXT NOT NULL,
            salt TEXT NOT NULL,
            client_ip TEXT DEFAULT '',
            created_at INTEGER NOT NULL,
            expires_at INTEGER NOT NULL,
            used INTEGER DEFAULT 0
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS auth_rate_limits (
            bucket_key TEXT PRIMARY KEY,
            fail_count INTEGER DEFAULT 0,
            first_fail_ts INTEGER DEFAULT 0,
            last_fail_ts INTEGER DEFAULT 0,
            locked_until INTEGER DEFAULT 0
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS email_send_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            email TEXT DEFAULT '',
            client_ip TEXT DEFAULT '',
            sent_at INTEGER NOT NULL
        )
        """
    )
    conn.execute("CREATE INDEX IF NOT EXISTS idx_email_send_events_ts ON email_send_events(sent_at)")


def generate_captcha_code(length=4):
    return "".join(secrets.choice(_CAPTCHA_ALPHABET) for _ in range(max(4, int(length))))


def render_svg_captcha(code):
    """Render an offline, zero-dependency distorted SVG captcha data URI."""
    w, h = 136, 44
    chars = list(str(code or "A2B4"))
    lines = []
    for _ in range(4):
        x1 = secrets.randbelow(28)
        y1 = 6 + secrets.randbelow(h - 12)
        cx = 36 + secrets.randbelow(w - 72)
        cy = 4 + secrets.randbelow(h - 8)
        x2 = w - secrets.randbelow(28)
        y2 = 6 + secrets.randbelow(h - 12)
        col = _CAPTCHA_COLORS[secrets.randbelow(len(_CAPTCHA_COLORS))]
        lines.append(
            f'<path d="M{x1},{y1} Q{cx},{cy} {x2},{y2}" fill="none" stroke="{col}" stroke-width="1.3" stroke-opacity="0.35"/>'
        )
    dots = []
    for _ in range(14):
        dx = 6 + secrets.randbelow(w - 12)
        dy = 6 + secrets.randbelow(h - 12)
        r = 1 + (secrets.randbelow(10) / 10.0)
        col = _CAPTCHA_COLORS[secrets.randbelow(len(_CAPTCHA_COLORS))]
        dots.append(f'<circle cx="{dx}" cy="{dy}" r="{r:.1f}" fill="{col}" fill-opacity="0.35"/>')

    glyphs = []
    step = (w - 22) // max(1, len(chars))
    for i, ch in enumerate(chars):
        gx = 14 + i * step + secrets.randbelow(5)
        gy = 29 + secrets.randbelow(6) - 3
        rot = secrets.randbelow(33) - 16
        col = _CAPTCHA_COLORS[secrets.randbelow(len(_CAPTCHA_COLORS))]
        glyphs.append(
            f'<text x="{gx}" y="{gy}" fill="{col}" font-family="ui-monospace,SFMono-Regular,Menlo,Consolas,monospace" '
            f'font-size="24" font-weight="900" transform="rotate({rot} {gx} {gy})">{ch}</text>'
        )

    svg = (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="{h}" viewBox="0 0 {w} {h}">'
        f'<defs><linearGradient id="cg" x1="0" y1="0" x2="1" y2="1">'
        f'<stop offset="0%" stop-color="#f8fafc"/><stop offset="100%" stop-color="#eef2ff"/></linearGradient></defs>'
        f'<rect width="{w}" height="{h}" rx="10" fill="url(#cg)"/>'
        f'{"".join(lines)}{"".join(dots)}{"".join(glyphs)}</svg>'
    )
    b64 = base64.b64encode(svg.encode("utf-8")).decode("ascii")
    return f"data:image/svg+xml;base64,{b64}"


def _hash_captcha(code, salt):
    clean = re.sub(r"\s+", "", str(code or "")).upper()
    return hashlib.sha256(f"{salt}:{clean}".encode("utf-8")).hexdigest()


def issue_svg_captcha(client_ip="", ttl_seconds=300, now_ts=None):
    ts = int(now_ts if now_ts is not None else time.time())
    code = generate_captcha_code(4)
    cid = secrets.token_hex(12)
    salt = secrets.token_hex(8)
    code_hash = _hash_captcha(code, salt)
    ip_str = str(client_ip or "")[:64]

    with _db_conn(NODES_DB) as conn:
        ensure_security_tables(conn)
        conn.execute("DELETE FROM captcha_challenges WHERE expires_at < ? OR used = 1", (ts - 60,))
        conn.execute(
            """
            INSERT INTO captcha_challenges (captcha_id, code_hash, salt, client_ip, created_at, expires_at, used)
            VALUES (?, ?, ?, ?, ?, ?, 0)
            """,
            (cid, code_hash, salt, ip_str, ts, ts + int(ttl_seconds)),
        )
        conn.commit()

    return {
        "captcha_id": cid,
        "image_data": render_svg_captcha(code),
        "expires_in": int(ttl_seconds),
    }


def verify_and_consume_captcha(captcha_id, captcha_code, now_ts=None):
    """Single-use SVG captcha verification (always consumes challenge on lookup)."""
    cid = str(captcha_id or "").strip()
    raw_code = re.sub(r"\s+", "", str(captcha_code or "")).upper()
    if not cid or not raw_code:
        return False, "请输入图形验证码"

    ts = int(now_ts if now_ts is not None else time.time())
    with _db_conn(NODES_DB) as conn:
        ensure_security_tables(conn)
        row = conn.execute(
            "SELECT code_hash, salt, expires_at, used FROM captcha_challenges WHERE captcha_id = ?",
            (cid,),
        ).fetchone()
        if not row:
            return False, "图形验证码无效或已过期，请点击图片刷新"
        expected_hash, salt, expires_at, used = row
        # Always mark consumed immediately to prevent replay or brute-force against one image
        conn.execute("UPDATE captcha_challenges SET used = 1 WHERE captcha_id = ?", (cid,))
        conn.commit()
        if used or ts > int(expires_at or 0):
            return False, "图形验证码已过期，请刷新后重试"
        if not hmac.compare_digest(_hash_captcha(raw_code, salt), str(expected_hash or "")):
            return False, "图形验证码不正确，请刷新后重试"
        return True, ""


def _bucket_keys(scope_prefix, client_ip, username=""):
    keys = []
    ip = str(client_ip or "").strip()
    if ip and ip != "unknown":
        keys.append(f"{scope_prefix}_ip:{ip[:64]}")
    u = str(username or "").strip().lower()
    if u:
        keys.append(f"{scope_prefix}_acct:{u[:64]}")
    return keys


def check_login_rate_state(scope_prefix, client_ip, username="", window_seconds=900, max_attempts=10, captcha_threshold=2, now_ts=None):
    """Inspect persistent IP + account rate-limit buckets.
    Returns (blocked: bool, retry_after: int, require_captcha: bool, max_fails: int).
    """
    keys = _bucket_keys(scope_prefix, client_ip, username=username)
    if not keys:
        return False, 0, False, 0

    ts = int(now_ts if now_ts is not None else time.time())
    blocked = False
    retry_after = 0
    max_fails = 0

    with _db_conn(NODES_DB) as conn:
        ensure_security_tables(conn)
        placeholders = ",".join("?" for _ in keys)
        rows = conn.execute(
            f"SELECT bucket_key, fail_count, first_fail_ts, locked_until FROM auth_rate_limits WHERE bucket_key IN ({placeholders})",
            tuple(keys),
        ).fetchall()
        for bkey, fcnt, fts, luntil in rows:
            fcnt = int(fcnt or 0)
            fts = int(fts or 0)
            luntil = int(luntil or 0)
            if luntil > ts:
                blocked = True
                retry_after = max(retry_after, luntil - ts)
            if ts - fts <= window_seconds:
                max_fails = max(max_fails, fcnt)
                if fcnt >= max_attempts:
                    blocked = True
                    retry_after = max(retry_after, max(1, (fts + window_seconds) - ts))

    return blocked, retry_after, (max_fails >= captcha_threshold), max_fails


def record_login_failure(scope_prefix, client_ip, username="", window_seconds=900, max_attempts=10, lockout_seconds=900, now_ts=None):
    """Persist failed login attempt for BOTH source IP and target username."""
    keys = _bucket_keys(scope_prefix, client_ip, username=username)
    if not keys:
        return 0, False
    ts = int(now_ts if now_ts is not None else time.time())
    highest_fails = 0
    triggered_lock = False

    with _db_conn(NODES_DB) as conn:
        ensure_security_tables(conn)
        for bkey in keys:
            row = conn.execute(
                "SELECT fail_count, first_fail_ts, locked_until FROM auth_rate_limits WHERE bucket_key = ?",
                (bkey,),
            ).fetchone()
            if not row or (ts - int(row[1] or 0) > window_seconds and ts >= int(row[2] or 0)):
                new_fails = 1
                first_ts = ts
                locked_until = 0
            else:
                new_fails = int(row[0] or 0) + 1
                first_ts = int(row[1] or ts)
                locked_until = int(row[2] or 0)
                if new_fails >= max_attempts:
                    # Progressive escalation if repeated after initial lock
                    mult = 1 if new_fails < max_attempts * 2 else 2
                    locked_until = max(locked_until, ts + int(lockout_seconds) * mult)
                    triggered_lock = True
            highest_fails = max(highest_fails, new_fails)
            conn.execute(
                """
                INSERT OR REPLACE INTO auth_rate_limits (bucket_key, fail_count, first_fail_ts, last_fail_ts, locked_until)
                VALUES (?, ?, ?, ?, ?)
                """,
                (bkey, new_fails, first_ts, ts, locked_until),
            )
        conn.commit()

    return highest_fails, triggered_lock


def clear_login_failures(scope_prefix, client_ip, username=""):
    keys = _bucket_keys(scope_prefix, client_ip, username=username)
    if not keys:
        return
    with _db_conn(NODES_DB) as conn:
        ensure_security_tables(conn)
        placeholders = ",".join("?" for _ in keys)
        conn.execute(f"DELETE FROM auth_rate_limits WHERE bucket_key IN ({placeholders})", tuple(keys))
        conn.commit()


def is_smtp_hourly_quota_exceeded(hourly_limit=50, now_ts=None):
    lim = max(0, int(hourly_limit or 0))
    if lim <= 0:
        return False, 0
    ts = int(now_ts if now_ts is not None else time.time())
    with _db_conn(NODES_DB) as conn:
        ensure_security_tables(conn)
        row = conn.execute(
            "SELECT COUNT(*) FROM email_send_events WHERE sent_at > ?",
            (ts - 3600,),
        ).fetchone()
        cnt = int(row[0] or 0) if row else 0
        return (cnt >= lim), cnt


def record_smtp_send_event(email="", client_ip="", now_ts=None):
    ts = int(now_ts if now_ts is not None else time.time())
    with _db_conn(NODES_DB) as conn:
        ensure_security_tables(conn)
        conn.execute(
            "INSERT INTO email_send_events (email, client_ip, sent_at) VALUES (?, ?, ?)",
            (str(email or "")[:128], str(client_ip or "")[:64], ts),
        )
        conn.execute("DELETE FROM email_send_events WHERE sent_at < ?", (ts - 172800,))
        conn.commit()
