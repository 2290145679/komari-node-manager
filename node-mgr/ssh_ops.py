"""Encrypted SSH credential store, remote probe/deploy runner, and RFC 6455 WebSocket PTY bridge."""

import base64
import fcntl
import hashlib
import hmac
import ipaddress
import json
import os
import pty
import re
import select
import secrets
import shlex
import shutil
import signal
import sqlite3
import struct
import subprocess
import tempfile
import termios
import threading
import time

import config
from config import NODES_DB, _db_conn, invalidate_stats_cache

try:
    from cryptography.fernet import Fernet, InvalidToken
    _HAS_FERNET = True
except Exception:
    Fernet = None
    InvalidToken = Exception
    _HAS_FERNET = False

_MASTER_KEY_LOCK = threading.Lock()
_SSH_TABLE_LOCK = threading.Lock()
_DEPLOY_LOCK = threading.Lock()
_WS_TICKET_LOCK = threading.Lock()
_VERIFIED_FP_LOCK = threading.Lock()

_DEPLOY_TASKS = {}
_WS_TICKETS = {}
_VERIFIED_SSH_FPS = {}  # {fp_hex: expires_monotonic}

_SAFE_HOST_RE = re.compile(r"^[a-zA-Z0-9.\-:\[\]]{1,253}$")
_SAFE_USER_RE = re.compile(r"^[a-zA-Z0-9._\-]{1,64}$")
_SAFE_TOKEN_RE = re.compile(r"^[a-zA-Z0-9_\-]{4,128}$")
_BLOCKED_METADATA_HOSTS = {
    "169.254.169.254",
    "metadata.google.internal",
    "100.100.100.200",
    "fd00:ec2::254",
}

_WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
_MAX_WS_FRAME_BYTES = 1024 * 1024  # 1 MiB safety limit per frame
_MAX_DEPLOY_TASKS = 100
_MAX_DEPLOY_LINES = 600


def ensure_ssh_table():
    """Ensure SSH credentials table and verified/auto_repair columns exist in NODES_DB."""
    with _SSH_TABLE_LOCK:
        with _db_conn(NODES_DB) as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS server_ssh_credentials (
                    server_uuid TEXT PRIMARY KEY,
                    host TEXT NOT NULL DEFAULT '',
                    port INTEGER NOT NULL DEFAULT 22,
                    username TEXT NOT NULL DEFAULT 'root',
                    auth_type TEXT NOT NULL DEFAULT 'password',
                    secret_enc TEXT NOT NULL DEFAULT '',
                    verified INTEGER NOT NULL DEFAULT 0,
                    auto_repair INTEGER NOT NULL DEFAULT 0,
                    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
                """
            )
            for col_def in ("verified INTEGER NOT NULL DEFAULT 0", "auto_repair INTEGER NOT NULL DEFAULT 0"):
                try:
                    conn.execute(f"ALTER TABLE server_ssh_credentials ADD COLUMN {col_def}")
                except Exception:
                    pass
            conn.commit()


def _ssh_fingerprint(host, port, username, auth_type, secret):
    payload = json.dumps(
        [str(host), int(port), str(username), str(auth_type), str(secret)],
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def _record_verified_fp(fp):
    now = time.monotonic()
    with _VERIFIED_FP_LOCK:
        expired = [k for k, exp in _VERIFIED_SSH_FPS.items() if exp <= now]
        for k in expired:
            _VERIFIED_SSH_FPS.pop(k, None)
        _VERIFIED_SSH_FPS[fp] = now + 1800.0


def _is_fp_verified(fp):
    now = time.monotonic()
    with _VERIFIED_FP_LOCK:
        exp = _VERIFIED_SSH_FPS.get(fp)
        if exp and exp > now:
            return True
        if fp in _VERIFIED_SSH_FPS:
            _VERIFIED_SSH_FPS.pop(fp, None)
    return False


def _get_master_key_path():
    return os.path.join(config.DATA_DIR, ".ssh_master.key")


def _get_tmp_key_dir():
    d = os.path.join(config.DATA_DIR, ".ssh_tmp")
    os.makedirs(d, mode=0o700, exist_ok=True)
    try:
        os.chmod(d, 0o700)
    except OSError:
        pass
    return d


def cleanup_stale_temp_keys():
    """Remove any leftover ephemeral SSH key files from previous abnormal exits."""
    tmp_dir = os.path.join(config.DATA_DIR, ".ssh_tmp")
    if not os.path.isdir(tmp_dir):
        return
    try:
        for fname in os.listdir(tmp_dir):
            fpath = os.path.join(tmp_dir, fname)
            if os.path.isfile(fpath):
                try:
                    os.unlink(fpath)
                except OSError:
                    pass
    except OSError:
        pass


def get_or_create_ssh_master_key():
    """Load or atomically create the 256-bit SSH encryption key outside SQLite (0o600)."""
    key_path = _get_master_key_path()
    with _MASTER_KEY_LOCK:
        os.makedirs(config.DATA_DIR, exist_ok=True)
        if os.path.exists(key_path):
            try:
                os.chmod(key_path, 0o600)
            except OSError:
                pass
            with open(key_path, "rb") as f:
                raw = f.read().strip()
            if len(raw) >= 32:
                return raw

        raw_key = base64.urlsafe_b64encode(secrets.token_bytes(32))
        try:
            fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as f:
                f.write(raw_key)
        except FileExistsError:
            with open(key_path, "rb") as f:
                raw_key = f.read().strip()
        try:
            os.chmod(key_path, 0o600)
        except OSError:
            pass
        return raw_key


def _derive_subkeys(master_b64):
    """Derive independent encryption and MAC keys from the stored master key."""
    raw = hashlib.sha256(b"komari-ssh-master:" + master_b64).digest()
    enc_key = hashlib.sha256(b"enc:" + raw).digest()
    mac_key = hashlib.sha256(b"mac:" + raw).digest()
    return enc_key, mac_key


def _xor_keystream(enc_key, nonce, length):
    out = bytearray()
    counter = 0
    while len(out) < length:
        block = hmac.new(enc_key, nonce + counter.to_bytes(4, "big"), hashlib.sha256).digest()
        out.extend(block)
        counter += 1
    return bytes(out[:length])


def encrypt_secret(plaintext):
    """Encrypt an SSH password or private key using Fernet (or authenticated SHA-256 fallback)."""
    if plaintext is None:
        return ""
    raw_bytes = str(plaintext).encode("utf-8")
    if not raw_bytes:
        return ""
    master_b64 = get_or_create_ssh_master_key()
    if _HAS_FERNET and Fernet is not None:
        token = Fernet(master_b64).encrypt(raw_bytes).decode("ascii")
        return "f1:" + token

    enc_key, mac_key = _derive_subkeys(master_b64)
    nonce = secrets.token_bytes(16)
    stream = _xor_keystream(enc_key, nonce, len(raw_bytes))
    ciphertext = bytes(a ^ b for a, b in zip(raw_bytes, stream))
    tag = hmac.new(mac_key, b"s1:" + nonce + ciphertext, hashlib.sha256).digest()
    return "s1:" + base64.urlsafe_b64encode(nonce + ciphertext + tag).decode("ascii")


def decrypt_secret(secret_enc):
    """Decrypt a stored SSH secret; returns empty string on missing or tampered payload."""
    if not secret_enc:
        return ""
    s = str(secret_enc).strip()
    master_b64 = get_or_create_ssh_master_key()
    if s.startswith("f1:"):
        if not (_HAS_FERNET and Fernet is not None):
            raise ValueError("cryptography library required to decrypt f1 secret")
        token_bytes = s[3:].encode("ascii")
        try:
            return Fernet(master_b64).decrypt(token_bytes).decode("utf-8")
        except InvalidToken as e:
            raise ValueError("SSH 凭据解密失败，主密钥不匹配或密文已损坏") from e

    if s.startswith("s1:"):
        blob = base64.urlsafe_b64decode(s[3:].encode("ascii"))
        if len(blob) < 48:
            raise ValueError("SSH 密文长度无效")
        nonce = blob[:16]
        ciphertext = blob[16:-32]
        tag = blob[-32:]
        enc_key, mac_key = _derive_subkeys(master_b64)
        expected_tag = hmac.new(mac_key, b"s1:" + nonce + ciphertext, hashlib.sha256).digest()
        if not hmac.compare_digest(tag, expected_tag):
            raise ValueError("SSH 凭据校验失败，主密钥不匹配或密文已被篡改")
        stream = _xor_keystream(enc_key, nonce, len(ciphertext))
        plain = bytes(a ^ b for a, b in zip(ciphertext, stream))
        return plain.decode("utf-8")

    raise ValueError("不支持的 SSH 凭据密文格式")


def validate_ssh_params(host, port, username, auth_type):
    """Strictly validate SSH target parameters against option/command injection and SSRF."""
    h = str(host or "").strip()
    if not h:
        return None, "请输入服务器 SSH IP 或域名"
    if h.startswith("-") or not _SAFE_HOST_RE.match(h):
        return None, "SSH 主机地址格式非法（禁止空格、特殊符号或以 - 开头）"
    h_bare = h.strip("[]").lower()
    if h_bare in _BLOCKED_METADATA_HOSTS:
        return None, "安全策略拒绝连接云元数据保留地址"
    try:
        ip_obj = ipaddress.ip_address(h_bare)
        if ip_obj.is_link_local:
            return None, "安全策略拒绝连接链路本地 (169.254.0.0/16) 地址"
    except ValueError:
        pass

    try:
        p = int(port if port not in (None, "") else 22)
    except (TypeError, ValueError):
        return None, "SSH 端口号必须为整数"
    if p < 1 or p > 65535:
        return None, "SSH 端口号范围必须为 1 - 65535"

    u = str(username or "root").strip() or "root"
    if u.startswith("-") or not _SAFE_USER_RE.match(u):
        return None, "SSH 用户名格式非法"

    atype = str(auth_type or "password").strip().lower()
    if atype not in ("password", "key"):
        return None, "认证方式仅支持 password 或 key"

    return {"host": h_bare if "[" in h and "]" in h else h, "port": p, "username": u, "auth_type": atype}, None


def _sanitize_output(text, secret=""):
    """Redact any accidental occurrences of secrets (including key + passphrase) from terminal/error output."""
    if not text:
        return ""
    res = str(text)
    if secret:
        frags = [str(secret)]
        key_part, pass_part = _unpack_ssh_secret("key", secret)
        if key_part and key_part != secret:
            frags.append(key_part)
        if pass_part:
            frags.append(pass_part)
        for base_sec in list(frags):
            for line in str(base_sec).splitlines():
                if len(line.strip()) >= 4:
                    frags.append(line)
        for frag in frags:
            if frag and frag in res:
                res = res.replace(frag, "***")
    return res


def _unpack_ssh_secret(auth_type, secret):
    """Return (primary_secret, optional_passphrase) for password or key credentials."""
    raw = "" if secret is None else str(secret)
    if str(auth_type or "password").lower() != "key":
        return raw, ""
    stripped = raw.strip()
    if stripped.startswith("{"):
        try:
            obj = json.loads(stripped)
            if isinstance(obj, dict) and "key" in obj:
                return str(obj.get("key") or ""), str(obj.get("passphrase") or "")
        except Exception:
            pass
    return raw, ""


def _pack_key_secret(normalized_key, passphrase=""):
    """Pack private key and optional passphrase into encrypted storage string."""
    kp = "" if passphrase is None else str(passphrase)
    if kp:
        return json.dumps({"key": normalized_key, "passphrase": kp}, ensure_ascii=False)
    return normalized_key


def normalize_ssh_private_key(raw_key):
    """Normalize and validate pasted or uploaded SSH private key content."""
    s = "" if raw_key is None else str(raw_key)
    s = s.lstrip("\ufeff").strip()
    if len(s) >= 2 and ((s[0] == '"' and s[-1] == '"') or (s[0] == "'" and s[-1] == "'")):
        s = s[1:-1].lstrip("\ufeff").strip()
    if not s:
        return None, "请粘贴或导入 SSH 私钥内容"

    if "\\n" in s and "\n" not in s and "-----BEGIN" in s:
        s = s.replace("\\r\\n", "\n").replace("\\n", "\n")

    s = s.replace("\r\n", "\n").replace("\r", "\n")
    lines = [ln.strip() for ln in s.splitlines() if ln.strip()]
    norm = "\n".join(lines) + "\n"

    low = norm.lower()
    if re.match(r"^(ssh-(rsa|ed25519|dss)|ecdsa-sha2-|sk-(ssh|ecdsa)-)", low):
        return None, "检测到您填写的是 SSH 公钥 (.pub)，请导入或粘贴私钥（以 -----BEGIN ... PRIVATE KEY----- 开头）"
    if norm.startswith("PuTTY-User-Key-File-"):
        return None, "暂不直接支持 PuTTY .ppk 格式，请在 PuTTYgen 中选择 Conversions → Export OpenSSH key 后再导入或粘贴"

    if "-----BEGIN " not in norm or "PRIVATE KEY-----" not in norm or "-----END " not in norm:
        return None, "SSH 私钥格式不正确：应包含完整的 -----BEGIN ... PRIVATE KEY----- 与 -----END ... PRIVATE KEY----- 内容"

    return norm, None


def get_ssh_metadata_map():
    """Return non-secret SSH metadata keyed by server_uuid (never includes secrets)."""
    ensure_ssh_table()
    result = {}
    with _db_conn(NODES_DB) as conn:
        c = conn.cursor()
        c.execute(
            """
            SELECT server_uuid, host, port, username, auth_type,
                   secret_enc,
                   COALESCE(verified, 0), COALESCE(auto_repair, 0)
            FROM server_ssh_credentials
            """
        )
        for suuid, host, port, username, auth_type, sec_enc, verified, auto_repair in c.fetchall():
            if not suuid:
                continue
            h = str(host or "").strip()
            atype = str(auth_type or "password")
            has_sec = bool(sec_enc)
            has_pass = False
            if has_sec and atype == "key":
                try:
                    _, kp = _unpack_ssh_secret("key", decrypt_secret(sec_enc))
                    has_pass = bool(kp)
                except Exception:
                    has_pass = False
            configured = bool(h and has_sec)
            ver = bool(configured and verified)
            result[suuid] = {
                "ssh_configured": configured,
                "ssh_host": h,
                "ssh_port": int(port or 22),
                "ssh_username": str(username or "root"),
                "ssh_auth_type": atype,
                "ssh_has_secret": has_sec,
                "ssh_has_passphrase": has_pass,
                "ssh_verified": ver,
                "ssh_auto_repair": bool(ver and auto_repair),
            }
    return result


def get_ssh_credentials_internal(server_uuid):
    """Internal-only decryption of SSH credentials for backend SSH commands/PTY sessions."""
    ensure_ssh_table()
    with _db_conn(NODES_DB) as conn:
        c = conn.cursor()
        c.execute(
            "SELECT host, port, username, auth_type, secret_enc, COALESCE(verified, 0), COALESCE(auto_repair, 0) FROM server_ssh_credentials WHERE server_uuid = ?",
            (server_uuid,),
        )
        row = c.fetchone()
    if not row or not row[0] or not row[4]:
        return None
    secret = decrypt_secret(row[4])
    atype = str(row[3] or "password")
    _, kp = _unpack_ssh_secret(atype, secret)
    return {
        "server_uuid": server_uuid,
        "host": str(row[0]),
        "port": int(row[1] or 22),
        "username": str(row[2] or "root"),
        "auth_type": atype,
        "secret": secret,
        "has_passphrase": bool(kp),
        "verified": bool(row[5]),
        "auto_repair": bool(row[5] and row[6]),
    }


def save_ssh_credentials(server_uuid, host, port=22, username="root", auth_type="password", secret=None, auto_repair=None, passphrase=None):
    """Validate and store encrypted SSH credentials; tracks verification & auto_repair safely."""
    if not server_uuid:
        return False, None, "缺少服务器 UUID"
    params, err = validate_ssh_params(host, port, username, auth_type)
    if err:
        return False, None, err

    ensure_ssh_table()
    sec_str = "" if secret is None else str(secret)
    pass_str = None if passphrase is None else str(passphrase)
    with _db_conn(NODES_DB) as conn:
        c = conn.cursor()
        c.execute(
            "SELECT host, port, username, auth_type, secret_enc, COALESCE(verified, 0), COALESCE(auto_repair, 0) FROM server_ssh_credentials WHERE server_uuid = ?",
            (server_uuid,),
        )
        existing = c.fetchone()

        eff_plain = ""
        secret_updated = False
        if sec_str:
            if params["auth_type"] == "key":
                existing_key, existing_pass = _unpack_ssh_secret("key", sec_str)
                norm_key, kerr = normalize_ssh_private_key(existing_key)
                if kerr:
                    return False, None, kerr
                eff_pass = pass_str if pass_str is not None else existing_pass
                eff_plain = _pack_key_secret(norm_key, eff_pass)
            else:
                eff_plain = sec_str
            secret_enc = encrypt_secret(eff_plain)
            secret_updated = True
        elif existing and existing[4]:
            if existing[3] != params["auth_type"]:
                return False, None, "切换认证方式后请重新填写密码或私钥"
            try:
                old_plain = decrypt_secret(existing[4])
            except Exception:
                old_plain = ""
            if params["auth_type"] == "key" and pass_str not in (None, "") and old_plain:
                old_key, _old_kp = _unpack_ssh_secret("key", old_plain)
                eff_plain = _pack_key_secret(old_key, pass_str)
                secret_enc = encrypt_secret(eff_plain)
                secret_updated = True
            else:
                secret_enc = existing[4]
                eff_plain = old_plain
        else:
            return False, None, "请填写 SSH 登录密码或私钥内容"

        fp = _ssh_fingerprint(params["host"], params["port"], params["username"], params["auth_type"], eff_plain) if eff_plain else ""
        unchanged_verified = bool(
            existing
            and existing[5]
            and str(existing[0] or "") == params["host"]
            and int(existing[1] or 22) == params["port"]
            and str(existing[2] or "root") == params["username"]
            and str(existing[3] or "password") == params["auth_type"]
            and not secret_updated
        )
        is_verified = 1 if (unchanged_verified or (fp and _is_fp_verified(fp))) else 0

        if is_verified:
            if auto_repair is not None:
                is_auto_repair = 1 if auto_repair else 0
            elif existing:
                is_auto_repair = 1 if existing[6] else 0
            else:
                is_auto_repair = 0
        else:
            is_auto_repair = 0

        c.execute(
            """
            INSERT OR REPLACE INTO server_ssh_credentials
                (server_uuid, host, port, username, auth_type, secret_enc, verified, auto_repair, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
            """,
            (server_uuid, params["host"], params["port"], params["username"], params["auth_type"], secret_enc, is_verified, is_auto_repair),
        )
        conn.commit()

    invalidate_stats_cache()
    _, saved_kp = _unpack_ssh_secret(params["auth_type"], eff_plain)
    meta = {
        "ssh_configured": True,
        "ssh_host": params["host"],
        "ssh_port": params["port"],
        "ssh_username": params["username"],
        "ssh_auth_type": params["auth_type"],
        "ssh_has_secret": True,
        "ssh_has_passphrase": bool(params["auth_type"] == "key" and saved_kp),
        "ssh_verified": bool(is_verified),
        "ssh_auto_repair": bool(is_verified and is_auto_repair),
    }
    return True, meta, None


def set_ssh_auto_repair(server_uuid, enabled):
    """Enable or disable automatic component repair for a verified SSH server."""
    if not server_uuid:
        return False, None, "缺少服务器 UUID"
    ensure_ssh_table()
    with _db_conn(NODES_DB) as conn:
        c = conn.cursor()
        c.execute(
            "SELECT host, port, username, auth_type, secret_enc, COALESCE(verified, 0) FROM server_ssh_credentials WHERE server_uuid = ?",
            (server_uuid,),
        )
        row = c.fetchone()
        if not row or not row[0] or not row[4]:
            return False, None, "该服务器尚未配置 SSH 连接信息"
        if not row[5]:
            return False, None, "请先点击「测试连接」验证 SSH 可连通后再开启自动修复开关"
        val = 1 if enabled else 0
        c.execute(
            "UPDATE server_ssh_credentials SET auto_repair = ?, updated_at = CURRENT_TIMESTAMP WHERE server_uuid = ?",
            (val, server_uuid),
        )
        conn.commit()

    invalidate_stats_cache()
    meta = get_ssh_metadata_map().get(server_uuid)
    return True, meta, None


def clear_ssh_credentials(server_uuid):
    """Permanently delete saved SSH credentials for a server."""
    if not server_uuid:
        return False
    ensure_ssh_table()
    with _db_conn(NODES_DB) as conn:
        conn.execute("DELETE FROM server_ssh_credentials WHERE server_uuid = ?", (server_uuid,))
        conn.commit()
    invalidate_stats_cache()
    return True


def _write_temp_key_file(private_key_secret):
    """Write unpacked private key to a mode-0600 file inside DATA_DIR/.ssh_tmp."""
    tmp_dir = _get_tmp_key_dir()
    key_text, _kp = _unpack_ssh_secret("key", private_key_secret)
    norm = str(key_text or "").replace("\r\n", "\n").strip() + "\n"
    fd, path = tempfile.mkstemp(prefix="k_", suffix=".key", dir=tmp_dir)
    try:
        os.chmod(path, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(norm)
    except Exception:
        try:
            os.unlink(path)
        except OSError:
            pass
        raise
    return path


def _build_ssh_argv(host, port, username, auth_type, key_path=None, tty=False, connect_timeout=10, has_passphrase=False):
    argv = [
        "ssh",
        "-tt" if tty else "-T",
        "-p",
        str(port),
        "-l",
        username,
        "-o",
        "StrictHostKeyChecking=no",
        "-o",
        "UserKnownHostsFile=/dev/null",
        "-o",
        "GlobalKnownHostsFile=/dev/null",
        "-o",
        "LogLevel=ERROR",
        "-o",
        "GSSAPIAuthentication=no",
        "-o",
        f"ConnectTimeout={int(connect_timeout)}",
        "-o",
        "ServerAliveInterval=30",
        "-o",
        "ServerAliveCountMax=3",
        "-o",
        "NumberOfPasswordPrompts=1",
    ]
    if auth_type == "key" and key_path:
        if not has_passphrase:
            argv.extend(["-o", "BatchMode=yes"])
        argv.extend([
            "-o", "IdentitiesOnly=yes",
            "-o", "PubkeyAuthentication=yes",
            "-o", "PasswordAuthentication=no",
            "-o", "KbdInteractiveAuthentication=no",
            "-o", "PubkeyAcceptedAlgorithms=+ssh-rsa",
            "-o", "HostKeyAlgorithms=+ssh-rsa",
            "-i", key_path,
        ])
    else:
        argv.extend([
            "-o", "PubkeyAuthentication=no",
            "-o", "PreferredAuthentications=password,keyboard-interactive",
        ])
    argv.extend(["--", host])
    return argv


def _diagnose_key_failure(key_path, has_passphrase=False):
    """Use ssh-keygen -y when available to pinpoint passphrase or malformed-key errors."""
    if has_passphrase or not key_path or not os.path.exists(key_path):
        return ""
    if not shutil.which("ssh-keygen"):
        return ""
    try:
        res = subprocess.run(
            ["ssh-keygen", "-y", "-P", "", "-f", key_path],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            timeout=3,
        )
        out_low = (res.stdout or "").lower()
        if res.returncode != 0:
            if "passphrase" in out_low or "incorrect" in out_low:
                return "该 SSH 私钥设有保护口令 (Passphrase)，请在下方「私钥口令」栏填写口令后重试"
            if "invalid format" in out_low or "error in libcrypto" in out_low or "load key" in out_low:
                return "SSH 私钥格式无效或损坏，请检查是否完整复制（暂不支持 PuTTY .ppk）"
    except Exception:
        pass
    return ""


def _humanize_ssh_error(output, exit_code):
    low = (output or "").lower()
    if "bad passphrase" in low or "incorrect passphrase" in low:
        return "SSH 私钥口令 (Passphrase) 错误，请核对后重试"
    if "enter passphrase" in low:
        return "该 SSH 私钥设有保护口令 (Passphrase)，请在「私钥口令」栏填写口令后重试"
    if "permission denied" in low or "authentication failed" in low or exit_code == 5:
        return "SSH 认证失败：用户名、密码或私钥未在目标服务器授权"
    if "timed out" in low or "operation timed out" in low:
        return "SSH 连接超时：请检查服务器 IP、端口及防火墙安全组放行状态"
    if "connection refused" in low:
        return "SSH 连接被拒绝：目标端口未监听或防火墙拦截"
    if "could not resolve hostname" in low or "name or service not known" in low:
        return "无法解析 SSH 主机域名"
    if "no route to host" in low or "network is unreachable" in low:
        return "目标主机网络不可达"
    if "invalid format" in low or "error in libcrypto" in low or "load key" in low:
        return "SSH 私钥格式无效、损坏或受口令保护（如为加密私钥请在下方填写 Passphrase）"
    return f"SSH 执行失败 (退出码 {exit_code})"


def _run_ssh_command_pty(ssh_argv, remote_cmd, auth_type, secret, line_callback=None, timeout=600):
    """
    Execute an SSH command using sshpass -d <pipe> when available, or a pure-Python PTY
    password feeder fallback if sshpass is absent. Never places secrets into process argv/env.
    """
    full_argv = list(ssh_argv) + [remote_cmd]
    use_sshpass = (auth_type == "password") and bool(shutil.which("sshpass"))

    if use_sshpass:
        r_fd, w_fd = os.pipe()
        cmd_argv = ["sshpass", "-d", str(r_fd)] + full_argv
        env = dict(os.environ)
        env["LANG"] = "C.UTF-8"
        env["TERM"] = "xterm"
        proc = subprocess.Popen(
            cmd_argv,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            pass_fds=(r_fd,),
            close_fds=True,
            env=env,
        )
        try:
            os.write(w_fd, (str(secret) + "\n").encode("utf-8"))
        finally:
            try:
                os.close(w_fd)
            except OSError:
                pass
            try:
                os.close(r_fd)
            except OSError:
                pass

        collected = []
        buf = b""
        deadline = time.monotonic() + timeout
        stdout_fd = proc.stdout.fileno()
        try:
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    proc.kill()
                    raise TimeoutError("SSH 执行超时")
                rlist, _, _ = select.select([stdout_fd], [], [], min(1.0, remaining))
                if stdout_fd in rlist:
                    chunk = os.read(stdout_fd, 4096)
                    if not chunk:
                        break
                    buf += chunk
                    while b"\n" in buf:
                        raw_line, buf = buf.split(b"\n", 1)
                        line = _sanitize_output(raw_line.decode("utf-8", errors="replace").rstrip("\r"), secret)
                        collected.append(line)
                        if line_callback and line:
                            line_callback(line)
                elif proc.poll() is not None:
                    break
            if buf:
                line = _sanitize_output(buf.decode("utf-8", errors="replace").rstrip("\r"), secret)
                collected.append(line)
                if line_callback and line:
                    line_callback(line)
            rc = proc.wait(timeout=5)
            return rc, "\n".join(collected)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
            try:
                proc.stdout.close()
            except OSError:
                pass

    # Fallback: direct PTY (for key auth or password auth without sshpass)
    master_fd, slave_fd = pty.openpty()
    env = dict(os.environ)
    env["LANG"] = "C.UTF-8"
    env["TERM"] = "xterm"
    env.pop("SSH_AUTH_SOCK", None)
    env.pop("DISPLAY", None)
    env["SSH_ASKPASS_REQUIRE"] = "never"

    proc = subprocess.Popen(
        full_argv,
        stdin=slave_fd,
        stdout=slave_fd,
        stderr=slave_fd,
        start_new_session=True,
        close_fds=True,
        env=env,
    )
    os.close(slave_fd)

    _prim_secret, key_passphrase = _unpack_ssh_secret(auth_type, secret)
    pty_auth_secret = key_passphrase if auth_type == "key" else _prim_secret
    collected = []
    buf = b""
    sent_password = not (auth_type == "password" or (auth_type == "key" and bool(key_passphrase)))
    deadline = time.monotonic() + timeout
    try:
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                proc.kill()
                raise TimeoutError("SSH 执行超时")
            rlist, _, _ = select.select([master_fd], [], [], min(1.0, remaining))
            if master_fd in rlist:
                try:
                    chunk = os.read(master_fd, 4096)
                except OSError:
                    break
                if not chunk:
                    break
                buf += chunk
                if not sent_password:
                    tail_lower = buf[-128:].lower()
                    if b"password:" in tail_lower or b"passphrase" in tail_lower:
                        os.write(master_fd, (str(pty_auth_secret) + "\n").encode("utf-8"))
                        sent_password = True
                        buf = b""
                        continue
                while b"\n" in buf:
                    raw_line, buf = buf.split(b"\n", 1)
                    line = _sanitize_output(raw_line.decode("utf-8", errors="replace").rstrip("\r"), secret)
                    if not sent_password or (line and not line.lower().endswith("password:") and "enter passphrase" not in line.lower()):
                        collected.append(line)
                        if line_callback and line:
                            line_callback(line)
            elif proc.poll() is not None:
                # Drain any remaining bytes
                while select.select([master_fd], [], [], 0.05)[0]:
                    try:
                        more = os.read(master_fd, 4096)
                        if not more:
                            break
                        buf += more
                    except OSError:
                        break
                break

        if buf:
            line = _sanitize_output(buf.decode("utf-8", errors="replace").rstrip("\r"), secret)
            if line and not line.lower().endswith("password:"):
                collected.append(line)
                if line_callback and line:
                    line_callback(line)
        rc = proc.wait(timeout=5)
        return rc, "\n".join(collected)
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()
        try:
            os.close(master_fd)
        except OSError:
            pass


def resolve_ssh_target(server_uuid=None, host=None, port=22, username="root", auth_type="password", secret=None, passphrase=None):
    """
    Resolve effective SSH credentials from inline inputs, falling back to stored secret
    for the given server_uuid when secret is omitted/empty.
    """
    stored = get_ssh_credentials_internal(server_uuid) if server_uuid else None
    eff_host = (host if host not in (None, "") else (stored["host"] if stored else ""))
    eff_port = (port if port not in (None, "") else (stored["port"] if stored else 22))
    eff_user = (username if username not in (None, "") else (stored["username"] if stored else "root"))
    eff_atype = (auth_type if auth_type not in (None, "") else (stored["auth_type"] if stored else "password"))

    params, err = validate_ssh_params(eff_host, eff_port, eff_user, eff_atype)
    if err:
        return None, err

    sec_str = "" if secret is None else str(secret)
    pass_str = None if passphrase is None else str(passphrase)
    if sec_str:
        if params["auth_type"] == "key":
            raw_k, inner_kp = _unpack_ssh_secret("key", sec_str)
            norm_k, kerr = normalize_ssh_private_key(raw_k)
            if kerr:
                return None, kerr
            eff_kp = pass_str if pass_str not in (None, "") else inner_kp
            eff_secret = _pack_key_secret(norm_k, eff_kp)
        else:
            eff_secret = sec_str
    elif stored and stored["secret"]:
        if stored["auth_type"] != params["auth_type"]:
            return None, "切换认证方式后请重新填写密码或私钥"
        if params["auth_type"] == "key" and pass_str not in (None, ""):
            old_k, _old_kp = _unpack_ssh_secret("key", stored["secret"])
            eff_secret = _pack_key_secret(old_k, pass_str)
        else:
            eff_secret = stored["secret"]
    else:
        return None, "请提供 SSH 登录密码或私钥"

    _, final_kp = _unpack_ssh_secret(params["auth_type"], eff_secret)
    return {
        "host": params["host"],
        "port": params["port"],
        "username": params["username"],
        "auth_type": params["auth_type"],
        "secret": eff_secret,
        "has_passphrase": bool(final_kp),
    }, None


def test_ssh_connection(server_uuid=None, host=None, port=22, username="root", auth_type="password", secret=None, passphrase=None):
    """Probe SSH reachability & credentials and return OS/sudo summary without exposing secrets."""
    if not shutil.which("ssh"):
        return {"ok": False, "error": "主控机未安装 OpenSSH 客户端 (ssh)，请运行 apt install -y openssh-client"}

    creds, err = resolve_ssh_target(server_uuid, host, port, username, auth_type, secret, passphrase=passphrase)
    if err:
        return {"ok": False, "error": err}

    probe_cmd = (
        'echo "__KOMARI_SSH_OK__"; '
        'uname -sm; '
        '(grep -E "^(PRETTY_NAME|ID)=" /etc/os-release 2>/dev/null | head -n 2); '
        'echo "UID=$(id -u)"; '
        'if [ "$(id -u)" = "0" ] || sudo -n true >/dev/null 2>&1; then echo "SUDO_OK=1"; else echo "SUDO_OK=0"; fi'
    )

    key_path = None
    key_diag_error = ""
    t0 = time.monotonic()
    try:
        if creds["auth_type"] == "key":
            key_path = _write_temp_key_file(creds["secret"])
        argv = _build_ssh_argv(
            creds["host"], creds["port"], creds["username"], creds["auth_type"],
            key_path=key_path, tty=False, connect_timeout=10,
            has_passphrase=creds.get("has_passphrase", False),
        )
        rc, output = _run_ssh_command_pty(
            argv, probe_cmd, creds["auth_type"], creds["secret"], timeout=20,
        )
        if "__KOMARI_SSH_OK__" not in output and creds["auth_type"] == "key" and key_path:
            low_out = (output or "").lower()
            if any(k in low_out for k in ("passphrase", "invalid format", "error in libcrypto", "load key")):
                key_diag_error = _diagnose_key_failure(key_path, creds.get("has_passphrase", False))
    except TimeoutError:
        return {"ok": False, "error": "SSH 连接超时，请检查主机 IP、端口与防火墙设置"}
    except Exception as e:
        return {"ok": False, "error": _sanitize_output(str(e), creds["secret"])}
    finally:
        if key_path and os.path.exists(key_path):
            try:
                os.unlink(key_path)
            except OSError:
                pass

    latency_ms = int((time.monotonic() - t0) * 1000)
    if "__KOMARI_SSH_OK__" not in output:
        detail = key_diag_error or _humanize_ssh_error(output, rc)
        clean_tail = _sanitize_output(output.strip()[-240:], creds["secret"])
        return {"ok": False, "error": detail, "detail": clean_tail, "latency_ms": latency_ms}

    os_name = ""
    arch = ""
    uid = -1
    sudo_ok = False
    after_marker = output.split("__KOMARI_SSH_OK__", 1)[1].strip().splitlines()
    for line in after_marker:
        s = line.strip()
        if s.startswith("PRETTY_NAME="):
            os_name = s.split("=", 1)[1].strip().strip('"')
        elif s.startswith("UID="):
            try:
                uid = int(s.split("=", 1)[1].strip())
            except ValueError:
                pass
        elif s.startswith("SUDO_OK="):
            sudo_ok = s.endswith("1")
        elif s and not os_name and not s.startswith("ID="):
            arch = s

    fp = _ssh_fingerprint(creds["host"], creds["port"], creds["username"], creds["auth_type"], creds["secret"])
    _record_verified_fp(fp)
    if server_uuid:
        try:
            stored = get_ssh_credentials_internal(server_uuid)
            if stored and _ssh_fingerprint(stored["host"], stored["port"], stored["username"], stored["auth_type"], stored["secret"]) == fp:
                with _db_conn(NODES_DB) as conn:
                    conn.execute("UPDATE server_ssh_credentials SET verified = 1 WHERE server_uuid = ?", (server_uuid,))
                    conn.commit()
                invalidate_stats_cache()
        except Exception:
            pass

    return {
        "ok": True,
        "latency_ms": latency_ms,
        "os": os_name or arch or "Linux",
        "arch": arch,
        "is_root": uid == 0,
        "sudo_ok": sudo_ok,
        "ssh_verified": True,
        "message": f"SSH 连通成功 ({os_name or 'Linux'}, {latency_ms}ms)",
    }


def build_remote_deploy_command(
    endpoint,
    token,
    custom_ip="",
    custom_ipv6="",
    skip_probe=False,
    skip_singbox=False,
    with_realm=False,
    use_sudo=True,
):
    """
    Construct the node installation script invocation exclusively on the backend using strict
    token/flag validation so clients cannot inject arbitrary remote shell commands.
    """
    ep = str(endpoint or "").strip().rstrip("/")
    if not (ep.startswith("https://") or ep.startswith("http://")):
        raise ValueError("无效的对接面板地址")
    tok = str(token or "").strip()
    if not _SAFE_TOKEN_RE.match(tok):
        raise ValueError("无效的服务器对接 Token")

    script_url = f"{ep}/install-node.sh"
    args = ["-e", ep, "-t", tok]
    if skip_probe:
        args.append("--skip-probe")
    if skip_singbox:
        args.append("--skip-singbox")
    if with_realm:
        args.append("--with-realm")

    cip = str(custom_ip or "").strip()
    if cip:
        if not _SAFE_HOST_RE.match(cip) or cip.startswith("-"):
            raise ValueError("自定义 IP 格式非法")
        args.extend(["--ip", cip])

    cip6 = str(custom_ipv6 or "").strip()
    if cip6:
        if not _SAFE_HOST_RE.match(cip6) or cip6.startswith("-"):
            raise ValueError("自定义 IPv6 格式非法")
        args.extend(["--ipv6", cip6])

    quoted_args = " ".join(shlex.quote(a) for a in args)
    quoted_url = shlex.quote(script_url)
    sudo_branch = (
        'if [ "$(id -u)" = "0" ]; then BASH_CMD="bash"; '
        'elif command -v sudo >/dev/null 2>&1; then BASH_CMD="sudo -n bash"; '
        'else echo "ERROR: 当前非 root 用户且未安装 sudo" >&2; exit 1; fi'
        if use_sudo
        else 'BASH_CMD="bash"'
    )
    return (
        "set -e; "
        f"{sudo_branch}; "
        f"URL={quoted_url}; "
        'if command -v curl >/dev/null 2>&1; then curl -fsSL "$URL"; '
        'elif command -v wget >/dev/null 2>&1; then wget -qO- "$URL"; '
        'else echo "ERROR: 目标服务器缺少 curl 和 wget" >&2; exit 127; fi | '
        f"$BASH_CMD -s -- {quoted_args}"
    )


def _prune_deploy_tasks_locked():
    now = time.time()
    expired = [k for k, v in _DEPLOY_TASKS.items() if v.get("status") != "running" and now - v.get("updated_at", now) > 1800]
    for k in expired:
        _DEPLOY_TASKS.pop(k, None)
    if len(_DEPLOY_TASKS) > _MAX_DEPLOY_TASKS:
        oldest = sorted(_DEPLOY_TASKS.items(), key=lambda kv: kv[1].get("started_at", 0))
        for k, v in oldest[: len(_DEPLOY_TASKS) - _MAX_DEPLOY_TASKS]:
            if v.get("status") != "running":
                _DEPLOY_TASKS.pop(k, None)


def is_deploy_running(server_uuid):
    """Return True if an async remote deploy is currently executing for server_uuid."""
    if not server_uuid:
        return False
    with _DEPLOY_LOCK:
        for t in _DEPLOY_TASKS.values():
            if t.get("server_uuid") == server_uuid and t.get("status") == "running":
                return True
    return False


def start_remote_deploy(
    server_uuid,
    endpoint,
    token,
    custom_ip="",
    custom_ipv6="",
    skip_probe=False,
    skip_singbox=False,
    with_realm=False,
    use_sudo=True,
    on_complete=None,
):
    """Launch an async SSH node deployment using stored encrypted credentials for server_uuid."""
    if not shutil.which("ssh"):
        return False, None, "主控机未安装 OpenSSH 客户端 (ssh)"

    creds = get_ssh_credentials_internal(server_uuid)
    if not creds:
        return False, None, "该服务器尚未配置 SSH 凭据，请先填写并保存 SSH 信息"

    remote_cmd = build_remote_deploy_command(
        endpoint=endpoint,
        token=token,
        custom_ip=custom_ip,
        custom_ipv6=custom_ipv6,
        skip_probe=skip_probe,
        skip_singbox=skip_singbox,
        with_realm=with_realm,
        use_sudo=use_sudo,
    )

    deploy_id = secrets.token_hex(12)
    now = time.time()
    task = {
        "id": deploy_id,
        "server_uuid": server_uuid,
        "status": "running",
        "exit_code": None,
        "error": "",
        "lines": [f"[*] 正在通过 SSH 连接 {creds['username']}@{creds['host']}:{creds['port']} ..."],
        "started_at": now,
        "updated_at": now,
        "finished_at": None,
    }
    with _DEPLOY_LOCK:
        _prune_deploy_tasks_locked()
        _DEPLOY_TASKS[deploy_id] = task

    def _append_line(line):
        clean = _ANSI_ESCAPE_RE.sub("", line).rstrip()
        if not clean:
            return
        with _DEPLOY_LOCK:
            t = _DEPLOY_TASKS.get(deploy_id)
            if not t:
                return
            t["lines"].append(clean)
            if len(t["lines"]) > _MAX_DEPLOY_LINES:
                t["lines"] = t["lines"][-_MAX_DEPLOY_LINES:]
            t["updated_at"] = time.time()

    def _worker():
        key_path = None
        try:
            if creds["auth_type"] == "key":
                key_path = _write_temp_key_file(creds["secret"])
            argv = _build_ssh_argv(
                creds["host"], creds["port"], creds["username"], creds["auth_type"],
                key_path=key_path, tty=False, connect_timeout=12,
                has_passphrase=creds.get("has_passphrase", False),
            )
            rc, out = _run_ssh_command_pty(
                argv, remote_cmd, creds["auth_type"], creds["secret"],
                line_callback=_append_line, timeout=420,
            )
            with _DEPLOY_LOCK:
                t = _DEPLOY_TASKS.get(deploy_id)
                if t:
                    t["exit_code"] = rc
                    t["finished_at"] = time.time()
                    t["updated_at"] = t["finished_at"]
                    if rc == 0:
                        t["status"] = "success"
                        t["lines"].append("[✓] 一键远程对接部署完成！探针与组件服务已启动。")
                        invalidate_stats_cache()
                    else:
                        t["status"] = "failed"
                        t["error"] = _humanize_ssh_error(out, rc)
                        t["lines"].append(f"[!] 部署中断 (exit={rc}): {t['error']}")
        except Exception as e:
            err_msg = _sanitize_output(str(e), creds["secret"])
            with _DEPLOY_LOCK:
                t = _DEPLOY_TASKS.get(deploy_id)
                if t:
                    t["status"] = "failed"
                    t["exit_code"] = -1
                    t["error"] = err_msg
                    t["finished_at"] = time.time()
                    t["updated_at"] = t["finished_at"]
                    t["lines"].append(f"[!] 异常: {err_msg}")
        finally:
            if key_path and os.path.exists(key_path):
                try:
                    os.unlink(key_path)
                except OSError:
                    pass
            if callable(on_complete):
                try:
                    snap = get_deploy_status(deploy_id)
                    if snap:
                        on_complete(snap)
                except Exception:
                    pass

    threading.Thread(target=_worker, daemon=True).start()
    return True, deploy_id, None


_ANSI_ESCAPE_RE = re.compile(r"\x1B\[[0-?]*[ -/]*[@-~]")


def get_deploy_status(deploy_id):
    """Return a copy of remote deploy status/log lines."""
    with _DEPLOY_LOCK:
        t = _DEPLOY_TASKS.get(deploy_id)
        if not t:
            return None
        return {
            "ok": True,
            "id": t["id"],
            "server_uuid": t["server_uuid"],
            "status": t["status"],
            "exit_code": t["exit_code"],
            "error": t["error"],
            "lines": list(t["lines"]),
            "started_at": t["started_at"],
            "finished_at": t["finished_at"],
        }


def open_ws_ssh_ticket(server_uuid, cols=80, rows=24):
    """Issue a single-use, 30-second WebSocket SSH ticket for a configured server."""
    if not server_uuid:
        return None, "缺少服务器 UUID"
    creds = get_ssh_credentials_internal(server_uuid)
    if not creds:
        return None, "该服务器尚未配置 SSH 连接信息"

    try:
        c_val = max(20, min(400, int(cols or 80)))
        r_val = max(10, min(200, int(rows or 24)))
    except (TypeError, ValueError):
        c_val, r_val = 80, 24

    ticket = secrets.token_urlsafe(32)
    now = time.time()
    with _WS_TICKET_LOCK:
        expired = [k for k, v in _WS_TICKETS.items() if v["expires"] <= now]
        for k in expired:
            _WS_TICKETS.pop(k, None)
        if len(_WS_TICKETS) > 100:
            oldest = sorted(_WS_TICKETS.items(), key=lambda kv: kv[1]["expires"])[: len(_WS_TICKETS) - 100]
            for k, _ in oldest:
                _WS_TICKETS.pop(k, None)
        _WS_TICKETS[ticket] = {
            "server_uuid": server_uuid,
            "cols": c_val,
            "rows": r_val,
            "expires": now + 30.0,
        }
    return ticket, None


def consume_ws_ssh_ticket(ticket):
    """Consume and return ticket payload once, or None if invalid/expired."""
    if not ticket:
        return None
    now = time.time()
    with _WS_TICKET_LOCK:
        item = _WS_TICKETS.pop(str(ticket).strip(), None)
    if not item or item["expires"] <= now:
        return None
    return item


def _ws_build_frame(opcode, payload_bytes=b""):
    """Encode an unmasked server-to-client RFC 6455 WebSocket frame."""
    header = bytearray([0x80 | (opcode & 0x0F)])
    n = len(payload_bytes)
    if n < 126:
        header.append(n)
    elif n < 65536:
        header.append(126)
        header.extend(struct.pack("!H", n))
    else:
        header.append(127)
        header.extend(struct.pack("!Q", n))
    return bytes(header) + payload_bytes


def _ws_recv_exact(sock, n):
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            return None
        buf.extend(chunk)
    return bytes(buf)


def _ws_read_frame(sock):
    """Read one RFC 6455 frame from client socket. Enforces client masking and max payload size."""
    hdr = _ws_recv_exact(sock, 2)
    if not hdr:
        return None
    b1, b2 = hdr[0], hdr[1]
    fin = bool(b1 & 0x80)
    opcode = b1 & 0x0F
    masked = bool(b2 & 0x80)
    length = b2 & 0x7F
    if length == 126:
        ext = _ws_recv_exact(sock, 2)
        if not ext:
            return None
        length = struct.unpack("!H", ext)[0]
    elif length == 127:
        ext = _ws_recv_exact(sock, 8)
        if not ext:
            return None
        length = struct.unpack("!Q", ext)[0]

    if length > _MAX_WS_FRAME_BYTES:
        raise ValueError("WebSocket frame too large")

    mask_key = _ws_recv_exact(sock, 4) if masked else None
    if masked and not mask_key:
        return None
    payload = _ws_recv_exact(sock, length) if length else b""
    if payload is None:
        return None
    if masked and payload:
        payload = bytes(payload[i] ^ mask_key[i % 4] for i in range(len(payload)))
    return fin, opcode, payload


def _set_pty_winsize(fd, rows, cols):
    try:
        rows = max(10, min(200, int(rows)))
        cols = max(20, min(400, int(cols)))
        winsize = struct.pack("HHHH", rows, cols, 0, 0)
        fcntl.ioctl(fd, termios.TIOCSWINSZ, winsize)
    except Exception:
        pass


def handle_ssh_websocket(request_handler, server_uuid, cols=80, rows=24):
    """Upgrade an HTTP/1.1 connection to RFC 6455 WebSocket and bridge to an interactive SSH PTY."""
    ws_key = (request_handler.headers.get("Sec-WebSocket-Key") or "").strip()
    if not ws_key:
        request_handler._send_json({"ok": False, "error": "缺少 Sec-WebSocket-Key"}, 400)
        return

    creds = get_ssh_credentials_internal(server_uuid)
    if not creds:
        request_handler._send_json({"ok": False, "error": "服务器尚未配置 SSH 凭据"}, 404)
        return

    if not shutil.which("ssh"):
        request_handler._send_json({"ok": False, "error": "主控机未安装 openssh-client"}, 500)
        return

    accept_val = base64.b64encode(hashlib.sha1((ws_key + _WS_GUID).encode("ascii")).digest()).decode("ascii")
    sock = request_handler.connection
    sock.settimeout(None)
    handshake_resp = (
        "HTTP/1.1 101 Switching Protocols\r\n"
        "Upgrade: websocket\r\n"
        "Connection: Upgrade\r\n"
        f"Sec-WebSocket-Accept: {accept_val}\r\n"
        "\r\n"
    ).encode("ascii")
    sock.sendall(handshake_resp)
    request_handler.close_connection = True

    key_path = None
    master_fd = None
    proc = None
    child_pid = None
    pipe_r = None
    pipe_w = None

    try:
        if creds["auth_type"] == "key":
            key_path = _write_temp_key_file(creds["secret"])

        ssh_argv = _build_ssh_argv(
            creds["host"], creds["port"], creds["username"], creds["auth_type"],
            key_path=key_path, tty=True, connect_timeout=12,
            has_passphrase=creds.get("has_passphrase", False),
        )

        use_sshpass = (creds["auth_type"] == "password") and bool(shutil.which("sshpass"))
        if use_sshpass:
            pipe_r, pipe_w = os.pipe()
            os.write(pipe_w, (creds["secret"] + "\n").encode("utf-8"))
            os.close(pipe_w)
            pipe_w = None
            exec_argv = ["sshpass", "-d", str(pipe_r)] + ssh_argv
        else:
            exec_argv = ssh_argv

        env = dict(os.environ)
        env["TERM"] = "xterm-256color"
        env["LANG"] = "C.UTF-8"
        env.pop("SSH_AUTH_SOCK", None)
        env.pop("DISPLAY", None)
        env["SSH_ASKPASS_REQUIRE"] = "never"

        master_fd, slave_fd = pty.openpty()
        _set_pty_winsize(slave_fd, rows, cols)
        pass_fds = (pipe_r,) if pipe_r is not None else ()

        def _setup_ctty():
            try:
                fcntl.ioctl(slave_fd, termios.TIOCSCTTY, 0)
            except Exception:
                pass

        proc = subprocess.Popen(
            exec_argv,
            stdin=slave_fd,
            stdout=slave_fd,
            stderr=slave_fd,
            start_new_session=True,
            preexec_fn=_setup_ctty,
            pass_fds=pass_fds,
            close_fds=True,
            env=env,
        )
        os.close(slave_fd)
        child_pid = proc.pid

        if pipe_r is not None:
            try:
                os.close(pipe_r)
            except OSError:
                pass
            pipe_r = None

        _set_pty_winsize(master_fd, rows, cols)
        flags = fcntl.fcntl(master_fd, fcntl.F_GETFL)
        fcntl.fcntl(master_fd, fcntl.F_SETFL, flags | os.O_NONBLOCK)

        # If sshpass wasn't installed or key has passphrase, handle one-shot prompt transparently
        _ws_prim_sec, _ws_kp = _unpack_ssh_secret(creds["auth_type"], creds["secret"])
        _ws_pty_secret = _ws_kp if creds["auth_type"] == "key" else _ws_prim_sec
        password_pending = (
            (creds["auth_type"] == "password" and not use_sshpass)
            or (creds["auth_type"] == "key" and bool(_ws_kp))
        )
        prompt_buf = b""
        last_ping = time.monotonic()
        frag_buf = bytearray()
        frag_opcode = None
        sock_fd = sock.fileno()

        while True:
            rlist, _, _ = select.select([master_fd, sock_fd], [], [], 10.0)
            now = time.monotonic()

            if master_fd in rlist:
                try:
                    data = os.read(master_fd, 8192)
                except OSError:
                    data = b""
                if not data:
                    sock.sendall(_ws_build_frame(0x01, "\r\n[SSH 连接已关闭]\r\n".encode("utf-8")))
                    sock.sendall(_ws_build_frame(0x08, struct.pack("!H", 1000)))
                    break

                if password_pending:
                    prompt_buf += data
                    if b"password:" in prompt_buf.lower() or b"passphrase" in prompt_buf.lower():
                        os.write(master_fd, (str(_ws_pty_secret) + "\n").encode("utf-8"))
                        password_pending = False
                        prompt_buf = b""
                        continue
                    if len(prompt_buf) > 512:
                        password_pending = False
                        sock.sendall(_ws_build_frame(0x01, _sanitize_output(prompt_buf.decode("utf-8", errors="replace"), creds["secret"]).encode("utf-8")))
                        prompt_buf = b""
                else:
                    sock.sendall(_ws_build_frame(0x01, data.decode("utf-8", errors="replace").encode("utf-8")))

            if sock_fd in rlist:
                frame = _ws_read_frame(sock)
                if not frame:
                    break
                fin, opcode, payload = frame
                if opcode == 0x08:  # Close
                    try:
                        sock.sendall(_ws_build_frame(0x08, struct.pack("!H", 1000)))
                    except OSError:
                        pass
                    break
                elif opcode == 0x09:  # Ping
                    sock.sendall(_ws_build_frame(0x0A, payload))
                    continue
                elif opcode == 0x0A:  # Pong
                    continue
                elif opcode in (0x01, 0x02):
                    if not fin:
                        frag_opcode = opcode
                        frag_buf = bytearray(payload)
                        continue
                elif opcode == 0x00 and frag_opcode is not None:
                    frag_buf.extend(payload)
                    if not fin:
                        continue
                    payload = bytes(frag_buf)
                    frag_buf = bytearray()
                    frag_opcode = None
                else:
                    continue

                text = payload.decode("utf-8", errors="replace")
                handled_ctrl = False
                if text.startswith("{") and text.endswith("}"):
                    try:
                        msg = json.loads(text)
                        mtype = msg.get("type")
                        if mtype == "resize":
                            _set_pty_winsize(master_fd, msg.get("rows", 24), msg.get("cols", 80))
                            if child_pid:
                                try:
                                    os.kill(child_pid, signal.SIGWINCH)
                                except OSError:
                                    pass
                            handled_ctrl = True
                        elif mtype == "input":
                            inp = str(msg.get("data", ""))
                            if inp:
                                os.write(master_fd, inp.encode("utf-8"))
                            handled_ctrl = True
                        elif mtype == "ping":
                            sock.sendall(_ws_build_frame(0x01, b'{"type":"pong"}'))
                            handled_ctrl = True
                    except Exception:
                        pass
                if not handled_ctrl and text:
                    os.write(master_fd, payload)

            if now - last_ping >= 25.0:
                try:
                    sock.sendall(_ws_build_frame(0x09, b"keepalive"))
                except OSError:
                    break
                last_ping = now

    except (BrokenPipeError, ConnectionResetError, OSError):
        pass
    finally:
        if pipe_w is not None:
            try:
                os.close(pipe_w)
            except OSError:
                pass
        if pipe_r is not None:
            try:
                os.close(pipe_r)
            except OSError:
                pass
        if master_fd is not None:
            try:
                os.close(master_fd)
            except OSError:
                pass
        if proc is not None:
            if proc.poll() is None:
                try:
                    os.kill(proc.pid, signal.SIGHUP)
                except OSError:
                    pass
                try:
                    proc.wait(timeout=0.1)
                except Exception:
                    try:
                        proc.kill()
                    except OSError:
                        pass
                    try:
                        proc.wait(timeout=1.0)
                    except Exception:
                        pass
        if key_path and os.path.exists(key_path):
            try:
                os.unlink(key_path)
            except OSError:
                pass
