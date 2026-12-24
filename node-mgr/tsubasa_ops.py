"""Tsubasa UDP tunnel (tsubasa-tun / Yamabiko) configuration, peer isolation, and URI builder."""

import urllib.parse


TSUBASA_VERSION = "310.34"
TSUBASA_ARCH_TARBALLS = {
    "amd64": f"tsubasa-{TSUBASA_VERSION}-linux-amd64.tar.gz",
    "arm64": f"tsubasa-{TSUBASA_VERSION}-linux-arm64.tar.gz",
}
VALID_TSUBASA_TRANSPORTS = ("udp", "faketcp-auto", "faketcp", "tcp")
VALID_TSUBASA_CAMOUFLAGES = ("obfs", "quic", "none")


def _toml_str(val):
    s = str(val or "").replace("\\", "\\\\").replace('"', '\\"').replace("\r", "").replace("\n", "")
    return f'"{s}"'


def _node_subnet_octet(node_id):
    try:
        nid = abs(int(node_id or 1))
    except (TypeError, ValueError):
        nid = 1
    return 10 + (nid % 240)


def _normalize_transport(raw):
    val = str(raw or "").strip().lower()
    return val if val in VALID_TSUBASA_TRANSPORTS else "udp"


def _normalize_camouflage(raw):
    val = str(raw or "").strip().lower()
    if val in VALID_TSUBASA_CAMOUFLAGES:
        return val
    return "obfs"


def _compute_peer_assignments(node, active_users=None):
    """Assign deterministic per-user tunnel IPs (up to 64 peers per tsubasa-tun instance)."""
    octet = _node_subnet_octet(node.get("id"))
    if active_users is not None:
        users = active_users
    else:
        import db_ops
        users = db_ops.get_active_users()
    users_sorted = sorted(users, key=lambda u: int(u.get("id") or 0))
    peers = []
    used_pw = set()
    for idx, u in enumerate(users_sorted[:63]):
        uid = int(u["id"])
        pw = str(u.get("uuid") or "").strip()
        if not pw:
            continue
        used_pw.add(pw)
        peers.append({
            "peer_name": f"sub_{uid}",
            "sub_id": uid,
            "password": pw,
            "ip_cidr": f"10.9.{octet}.{2 + idx}/24",
            "ip_host": f"10.9.{octet}.{2 + idx}",
        })

    default_pw = str(node.get("uuid_or_passwd") or "").strip()
    if default_pw and default_pw not in used_pw and len(peers) < 64:
        idx = len(peers)
        peers.append({
            "peer_name": "default",
            "sub_id": None,
            "password": default_pw,
            "ip_cidr": f"10.9.{octet}.{2 + idx}/24",
            "ip_host": f"10.9.{octet}.{2 + idx}",
        })
    return octet, peers


def build_tsubasa_share_link(node, sub_id=None, active_users=None):
    """Build a standard tsubasa:// share URI compatible with AFK-in-RL/tsubasa & Yamabiko."""
    if node.get("raw_link") and str(node["raw_link"]).startswith("tsubasa://") and not sub_id:
        return node["raw_link"]

    is_relay = bool(node.get("is_relay"))
    if is_relay and node.get("relay_server_ip"):
        ip = str(node["relay_server_ip"]).strip()
        port = node.get("relay_port") or node.get("port")
    else:
        ip = str(node.get("server_ip") or "").strip()
        port = node.get("port")

    if not ip or not port:
        return ""

    url_ip = f"[{ip}]" if (":" in ip and not ip.startswith("[")) else ip
    name = str(node.get("name") or "Tsubasa Node").strip()
    quoted_name = urllib.parse.quote(name)

    transport = _normalize_transport(node.get("flow"))
    camo = _normalize_camouflage(node.get("ws_path"))
    sni = str(node.get("sni") or "addons.mozilla.org").strip()

    octet, peers = _compute_peer_assignments(node, active_users=active_users)
    pw = str(node.get("uuid_or_passwd") or "").strip()
    tunnel_ip = f"10.9.{octet}.0/24"
    if sub_id is not None:
        matched = next((p for p in peers if p.get("sub_id") is not None and int(p["sub_id"]) == int(sub_id)), None)
        if matched:
            pw = matched["password"]
            tunnel_ip = matched["ip_cidr"]
    else:
        matched = next((p for p in peers if p.get("peer_name") == "default" or (pw and p.get("password") == pw)), None)
        if matched:
            tunnel_ip = matched["ip_cidr"]

    if not pw:
        return ""

    quoted_pw = urllib.parse.quote(pw, safe="")
    params = []
    if transport != "udp":
        params.append(("transport", transport))
    if camo == "quic":
        look_mode = "tls" if transport in ("tcp", "faketcp") else "quic"
        params.append(("look", look_mode))
        params.append(("sni", sni))
    elif camo == "obfs":
        params.append(("obfs", "tls"))
    if tunnel_ip:
        params.append(("ip", tunnel_ip))

    query_str = urllib.parse.urlencode(params)
    return f"tsubasa://{quoted_pw}@{url_ip}:{port}?{query_str}#{quoted_name}"


def build_tsubasa_server_bundle(nodes_for_server):
    """Build per-instance exit.toml & peers.toml configs for all enabled Tsubasa nodes on one VPS."""
    import db_ops
    active_users = db_ops.get_active_users()
    instances = []
    seen_ports = set()

    for n in nodes_for_server:
        if not n.get("enabled"):
            continue
        if n.get("is_external") or n.get("server_uuid") == "external" or n.get("is_relay"):
            continue
        if (n.get("protocol") or "").strip().lower() != "tsubasa":
            continue
        try:
            nid = int(n["id"])
            port = int(n["port"])
        except (KeyError, TypeError, ValueError):
            continue
        if port in seen_ports or port <= 0 or port > 65535:
            continue
        seen_ports.add(port)

        octet, peers = _compute_peer_assignments(n, active_users=active_users)
        transport = _normalize_transport(n.get("flow"))
        camo = _normalize_camouflage(n.get("ws_path"))
        sni = str(n.get("sni") or "addons.mozilla.org").strip()
        default_pw = str(n.get("uuid_or_passwd") or "").strip()

        exit_lines = [
            f"# Komari Managed Tsubasa Exit Node #{nid}: {n.get('name') or ''}",
            'mode = "server"',
            f'listen = ":{port}"',
            f'tun = "tsb{nid}"',
            f'tun-addr = "10.9.{octet}.1/24"',
            "gateway = true",
            "streams = true",
            "fec = true",
            "multi = true",
            f'control = "unix:/run/komari-tsubasa-{nid}.sock"',
        ]
        if peers:
            exit_lines.append(f'peers = "/etc/tsubasa/peers-{nid}.toml"')
        elif default_pw:
            # Shared password is only emitted when no peers file exists; tsubasa-tun rejects peers matching shared key
            exit_lines.append(f"password = {_toml_str(default_pw)}")

        if transport == "faketcp-auto":
            exit_lines.append('transport = "auto"')
        elif transport == "faketcp":
            exit_lines.append('transport = "faketcp"')
        elif transport == "tcp":
            exit_lines.append(f'tcp-listen = ":{port}"')

        if camo == "quic":
            exit_lines.append("obfs = false")
            exit_lines.append('look = "quic"')
            look_site = sni if ":" in sni else f"{sni}:443"
            exit_lines.append(f"look-site = {_toml_str(look_site)}")
        elif camo == "none":
            exit_lines.append("obfs = false")
        else:
            exit_lines.append("obfs = true")

        peers_lines = [f"# Auto-synced multi-user peers for Tsubasa node #{nid}"]
        for p in peers:
            peers_lines.append(f"[{p['peer_name']}]")
            peers_lines.append(f"password = {_toml_str(p['password'])}")
            peers_lines.append(f'ips = ["{p["ip_host"]}"]')
            peers_lines.append("")

        instances.append({
            "id": nid,
            "name": n.get("name") or f"tsubasa-{nid}",
            "port": port,
            "transport": transport,
            "camouflage": camo,
            "tun_addr": f"10.9.{octet}.1/24",
            "control_sock": f"/run/komari-tsubasa-{nid}.sock",
            "exit_toml": "\n".join(exit_lines) + "\n",
            "peers_toml": "\n".join(peers_lines) + "\n",
        })

    return {
        "ok": True,
        "enabled": len(instances) > 0,
        "version": TSUBASA_VERSION,
        "instances": instances,
    }
