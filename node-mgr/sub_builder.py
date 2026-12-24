"""Subscription YAML (Clash Meta) and Sing-box client profile builders."""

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
from config import is_node_in_failover, sanitize_node_field
import tsubasa_ops

_SAFE_DOMAIN_RULE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,252}$")


def _extract_custom_direct_domains(custom_rules):
    """Extract sanitized exact & suffix domains from custom DIRECT/直连 routing rules."""
    exact_domains = []
    suffix_domains = []
    seen_exact = set()
    seen_suffix = set()
    for raw_line in str(custom_rules or "").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        parts = [p.strip() for p in line.lstrip("- ").split(",")]
        if len(parts) < 3:
            continue
        rtype = parts[0].upper()
        val = parts[1].lower().lstrip("*.")
        tgt = parts[2].upper()
        if tgt not in ("DIRECT", "直连"):
            continue
        if not val or not _SAFE_DOMAIN_RULE_RE.match(val):
            continue
        if rtype == "DOMAIN" and val not in seen_exact:
            seen_exact.add(val)
            exact_domains.append(val)
        elif rtype == "DOMAIN-SUFFIX" and val not in seen_suffix:
            seen_suffix.add(val)
            suffix_domains.append(val)
    return exact_domains, suffix_domains


def _parse_intranet_dns_servers(rules_cfg):
    """Return configured corporate/intranet DNS list, defaulting to ['system']."""
    raw = str((rules_cfg or {}).get("intranet_dns") or "").strip()
    servers = []
    for part in re.split(r"[\s,;]+", raw):
        clean = re.sub(r"[\r\n\"'<>\\`]", "", part.strip())
        if clean and clean not in servers:
            servers.append(clean)
    return servers or ["system"]

DEFAULT_MYCLASH_ENABLE_GROUPS = {
    "手动选择": True,
    "自动选择": True,
    "负载均衡": True,
    "FCM": True,
    "YouTube": True,
    "Google": True,
    "AI": True,
    "GitHub": True,
    "Microsoft": True,
    "Apple": True,
    "Telegram": True,
    "Steam": True,
    "TikTok": True,
    "Twitter": True,
    "Meta": True,
    "Line": True,
    "Netflix": True,
    "Emby": True,
    "PikPak": True,
    "Spotify": True,
    "Crypto": True,
    "PayPal": True,
    "Patreon": True,
    "EHentai": True,
    "AdBlock": True
}

def parse_myclash_options(raw_val):
    opts = {
        "minimal_mode": False,
        "region_auto": True,
        "hide_region_manual": False,
        "rate_home_groups": True,
        "add_all_nodes": False,
        "filter_low_rate": False,
        "filter_high_rate": False,
        "filter_non_region": True,
        "block_quic": False,
        "ip_prefer": "default",
        "enable_groups": dict(DEFAULT_MYCLASH_ENABLE_GROUPS)
    }
    parsed = {}
    if isinstance(raw_val, dict):
        parsed = raw_val
    elif isinstance(raw_val, str) and raw_val.strip():
        try:
            parsed = json.loads(raw_val)
        except Exception:
            parsed = {}
    if isinstance(parsed, dict):
        for k in ["minimal_mode", "region_auto", "hide_region_manual", "rate_home_groups",
                  "add_all_nodes", "filter_low_rate", "filter_high_rate", "filter_non_region", "block_quic"]:
            if k in parsed:
                opts[k] = bool(parsed[k])
        if parsed.get("ip_prefer") in ["default", "ipv4-prefer", "ipv6-prefer"]:
            opts["ip_prefer"] = parsed["ip_prefer"]
        if isinstance(parsed.get("enable_groups"), dict):
            for gk, gv in parsed["enable_groups"].items():
                if gk in opts["enable_groups"]:
                    opts["enable_groups"][gk] = bool(gv)
    return opts


def build_node_share_link(node, sub_id=None):
    if node.get("raw_link"):
        return node["raw_link"]

    proto = node.get("protocol")
    if proto == "tsubasa":
        return tsubasa_ops.build_tsubasa_share_link(node, sub_id=sub_id)
    is_relay = node.get("is_relay")
    if is_relay and node.get("relay_server_ip"):
        ip = node["relay_server_ip"]
        port = node.get("relay_port") or node.get("port")
    else:
        ip = node.get("server_ip") or config.DOMAIN
        port = node.get("port")
    name = node.get("name") or "Node"
    quoted_name = urllib.parse.quote(name)
    u = node.get("uuid_or_passwd")
    sni = node.get("sni") or "bing.com"
    url_ip = f"[{ip}]" if (":" in ip and not ip.startswith("[")) else ip
    
    if proto == "vless_reality":
        pbk = node.get("public_key")
        sid = node.get("short_id") or ""
        flow = node.get("flow") or "xtls-rprx-vision"
        return f"vless://{u}@{url_ip}:{port}?encryption=none&flow={flow}&security=reality&sni={sni}&fp=chrome&pbk={pbk}&sid={sid}&type=tcp#{quoted_name}"
    elif proto == "hysteria2":
        return f"hysteria2://{u}@{url_ip}:{port}/?insecure=1&sni={sni}#{quoted_name}"
    elif proto == "tuic":
        return f"tuic://{u}:{u}@{url_ip}:{port}?congestion_control=bbr&alpn=h3&sni={sni}&allow_insecure=1#{quoted_name}"
    elif proto == "trojan":
        return f"trojan://{u}@{url_ip}:{port}?security=tls&sni={sni}&allowInsecure=1#{quoted_name}"
    elif proto == "vmess_ws":
        ws_path = node.get("ws_path") or "/vmess"
        vj = {
            "v": "2",
            "ps": name,
            "add": ip,
            "port": port,
            "id": u,
            "aid": "0",
            "scy": "auto",
            "net": "ws",
            "type": "none",
            "host": "",
            "path": ws_path,
            "tls": ""
        }
        b64 = base64.b64encode(json.dumps(vj).encode()).decode()
        return f"vmess://{b64}"
    return ""


def build_tsubasa_subscription(nodes, sub_id=None):
    """Build newline-separated tsubasa:// URIs for Yamabiko subscription imports."""
    links = []
    for n in nodes:
        if (n.get("protocol") or "").lower() != "tsubasa":
            continue
        uri = build_node_share_link(n, sub_id=sub_id)
        if uri and uri.startswith("tsubasa://"):
            links.append(uri)
    return "\n".join(links)

def is_hk_node(node_name):
    if not node_name:
        return False
    name_lower = node_name.lower()
    if "香港" in node_name or "🇭🇰" in node_name:
        return True
    hk_keywords = ["hk", "hongkong", "hong kong", "hkl", "hkt", "hkbn", "hk-", "hk_"]
    for kw in hk_keywords:
        if kw in name_lower:
            return True
    return False

def _format_clash_proxies(target_nodes, ip_prefer=None):
    proxies = []
    names = []
    ip_ver_line = f"\n    ip-version: {ip_prefer}" if ip_prefer in ("ipv4-prefer", "ipv6-prefer") else ""
    for n in target_nodes:
        proto = n.get("protocol")
        name = sanitize_node_field(n.get("name") or "Node")
        is_relay = n.get("is_relay")
        if is_relay and n.get("relay_server_ip"):
            ip = sanitize_node_field(n["relay_server_ip"])
            port = n.get("relay_port") or n.get("port")
        else:
            ip = sanitize_node_field(n.get("server_ip"))
            port = n.get("port")
        u = sanitize_node_field(n.get("uuid_or_passwd"))
        sni = sanitize_node_field(n.get("sni") or "addons.mozilla.org")
        flow = sanitize_node_field(n.get("flow") or "xtls-rprx-vision")
        pub_key = sanitize_node_field(n.get("public_key") or "")
        short_id = sanitize_node_field(n.get("short_id") or "")
        ws_path = sanitize_node_field(n.get("ws_path") or "/vmess")

        if not ip or not port:
            continue

        # Ensure unique proxy name across nodes
        base_name = name
        idx = 1
        while name in names:
            name = f"{base_name} ({idx})"
            idx += 1
        names.append(name)

        if proto == "vless_reality" or (proto == "vless" and pub_key):
            proxies.append(f"""  - name: "{name}"
    type: vless
    server: "{ip}"
    port: {port}
    uuid: "{u}"
    network: tcp
    tls: true
    udp: true
    flow: "{flow}"
    servername: "{sni}"
    reality-opts:
      public-key: "{pub_key}"
      short-id: "{short_id}"
    client-fingerprint: chrome{ip_ver_line}""")
        elif proto == "hysteria2":
            proxies.append(f"""  - name: "{name}"
    type: hysteria2
    server: "{ip}"
    port: {port}
    password: "{u}"
    sni: {sni}
    skip-cert-verify: true
    alpn:
      - h3{ip_ver_line}""")
        elif proto == "tuic":
            proxies.append(f"""  - name: "{name}"
    type: tuic
    server: "{ip}"
    port: {port}
    uuid: {u}
    password: {u}
    sni: {sni}
    skip-cert-verify: true
    congestion-controller: bbr
    alpn: [h3]{ip_ver_line}""")
        elif proto == "trojan":
            proxies.append(f"""  - name: "{name}"
    type: trojan
    server: "{ip}"
    port: {port}
    password: "{u}"
    sni: {sni}
    skip-cert-verify: true
    udp: true{ip_ver_line}""")
        elif proto in ["vmess", "vmess_ws"]:
            proxies.append(f"""  - name: "{name}"
    type: vmess
    server: "{ip}"
    port: {port}
    uuid: {u}
    alterId: 0
    cipher: auto
    network: ws
    ws-opts:
      path: "{ws_path}"{ip_ver_line}""")
    return proxies, names

_MYCLASH_ICON_BASE = "https://fastly.jsdelivr.net/gh/AIsouler/MyClash@main/Icons/svg/"
_MYCLASH_RULESET_BASE = "https://fastly.jsdelivr.net/gh/appshubcc/bett-rules@meta/geo/"
_MYCLASH_INVISIBLE_RE = re.compile(r"[\u00AD\u180E\u200B\u200E\u200F\u202A-\u202E\u2060-\u206F\uFEFF\u115F\u1160\u3164\uFFA0]")
_MYCLASH_EXCLUDE_RE = re.compile(
    r"(群|返利|循环|官网|客服|网站|网址|获取|订阅|流量|到期|机场|下次|版本|官址|备用|过期|已用|联系|邮箱|工单|贩卖|通知|倒卖|防止|国内|地址|频道|电报|无法|说明|提示|访问|支持|教程|关注|更新|作者|加入|超时|收藏|优惠|福利|邀请|好友|失联|选择|剩余|公益|发布|DIZTNA|通路|登录|禁止|定时|渠道|牢记|永久|余额|阁下|本站|刷新|导航|建议|重置|以下|过滤|⚠️|@|t\.me/\+|\bexpire\b|\bhttps?://|\.com|\btraffic\b)",
    re.IGNORECASE
)

_MYCLASH_REGIONS = [
    ("香港", "HongKong.svg", re.compile(r"(🇭🇰|香港|(?<![A-Za-z])HKG?(?![A-Za-z])|hong\s*kong)", re.IGNORECASE)),
    ("日本", "Japan.svg", re.compile(r"(🇯🇵|日本|东京|大阪|京都|(?<![A-Za-z])JPN?(?![A-Za-z])|japan)", re.IGNORECASE)),
    ("美国", "America.svg", re.compile(r"(🇺🇸|美国|纽约|洛杉矶|旧金山|芝加哥|休斯顿|迈阿密|西雅图|波士顿|华盛顿|拉斯维加斯|圣何塞|(?<![A-Za-z])USA?(?![A-Za-z])|america|united\s*states)", re.IGNORECASE)),
    ("新加坡", "Singapore.svg", re.compile(r"(🇸🇬|新加坡|狮城|(?<![A-Za-z])SGP?(?![A-Za-z])|singapore)", re.IGNORECASE)),
    ("台湾", "Taiwan.svg", re.compile(r"(🇹🇼|台湾|台北|高雄|(?<![A-Za-z])TWN?(?![A-Za-z])|taiwan)", re.IGNORECASE)),
]

_MYCLASH_RATE_HOME_GROUPS = [
    ("低倍率节点", "Available.svg", "rate", re.compile(r"(^(?!.*(?:剩|期)).*(?:(?<![\d.])0(\.[0-5]|[*×✕✖⨯⨉x倍]))|(?:[*×✕✖⨯⨉x]0)|^(?!.*(?:客户端|软件)).*下载|低倍|免费|(?<![A-Za-z])free(?![A-Za-z]))", re.IGNORECASE)),
    ("高倍率节点", "Airport.svg", "rate", re.compile(r"(?:[*×✕✖⨯⨉x](?:[2-9]\d*|[1-9]\d+)(?:\.\d+)?)|(?:(?<![\d.])(?:[2-9]\d*|[1-9]\d+)(?:\.\d+)?(?:倍|[*×✕✖⨯⨉x]))", re.IGNORECASE)),
    ("家宽节点", "Home.svg", "home", re.compile(r"(家宽|住宅|原生\s*IP|家庭宽带|\bISP\b|\bRES\b|residential)", re.IGNORECASE)),
]

_MYCLASH_BASE_RULE_PROVIDERS = [
    ("private", "domain", "geosite/private.mrs", "./ruleset/private.mrs"),
    ("private_ip", "ipcidr", "geoip/private.mrs", "./ruleset/private_ip.mrs"),
    ("games_cn", "domain", "geosite/category-games@cn.mrs", "./ruleset/category-games@cn.mrs"),
    ("games_download_cn", "domain", "geosite/category-game-platforms-download@cn.mrs", "./ruleset/category-game-platforms-download@cn.mrs"),
    ("synology", "domain", "geosite/synology.mrs", "./ruleset/synology.mrs"),
    ("nvidia_cn", "domain", "geosite/nvidia@cn.mrs", "./ruleset/nvidia@cn.mrs"),
    ("apple_cn", "domain", "geosite/apple@cn.mrs", "./ruleset/apple@cn.mrs"),
    ("microsoft_cn", "domain", "geosite/microsoft@cn.mrs", "./ruleset/microsoft@cn.mrs"),
    ("geolocation-cn", "domain", "geosite/geolocation-cn.mrs", "./ruleset/geolocation-cn.mrs"),
    ("cn_ip", "ipcidr", "geoip/cn.mrs", "./ruleset/cn_ip.mrs"),
    ("geolocation-!cn", "domain", "geosite/geolocation-!cn.mrs", "./ruleset/geolocation-!cn.mrs"),
    ("fakeip_filter", "domain", "geosite/fakeip-filter.mrs", "./ruleset/fakeip-filter.mrs"),
    ("cn", "domain", "geosite/cn.mrs", "./ruleset/cn.mrs"),
    ("douyin", "domain", "geosite/douyin.mrs", "./ruleset/douyin.mrs"),
]

# (name, icon_file, in_lite, allow_direct, default_selected, priority, providers, domain_rules, ip_rules)
_MYCLASH_SERVICES = [
    ("FCM", "Fcm.svg", False, True, "直连", False,
     [("googlefcm", "domain", "geosite/googlefcm.mrs", "./ruleset/googlefcm.mrs")],
     ["RULE-SET,googlefcm,FCM"], []),
    ("YouTube", "YouTube.svg", False, False, None, False,
     [("youtube", "domain", "geosite/youtube.mrs", "./ruleset/youtube.mrs")],
     ["RULE-SET,youtube,YouTube"], []),
    ("Google", "Google.svg", True, False, None, False,
     [("google", "domain", "geosite/google.mrs", "./ruleset/google.mrs"),
      ("google_ip", "ipcidr", "geoip/google.mrs", "./ruleset/google_ip.mrs")],
     ["RULE-SET,google,Google"], ["RULE-SET,google_ip,Google"]),
    ("AI", "OpenAI.svg", True, False, "美国", False,
     [("ai", "domain", "geosite/category-ai-!cn.mrs", "./ruleset/ai.mrs")],
     ["RULE-SET,ai,AI", "DOMAIN,cdn.usefathom.com,AI", "DOMAIN-SUFFIX,intercom.io,AI", "DOMAIN-SUFFIX,intercomcdn.com,AI"], []),
    ("GitHub", "GitHub.svg", False, False, None, False,
     [("github", "domain", "geosite/github.mrs", "./ruleset/github.mrs")],
     ["RULE-SET,github,GitHub"], []),
    ("Microsoft", "Microsoft.svg", False, True, None, False,
     [("microsoft", "domain", "geosite/microsoft.mrs", "./ruleset/microsoft.mrs"),
      ("microsoft_ip", "ipcidr", "geoip/microsoft.mrs", "./ruleset/microsoft_ip.mrs")],
     ["RULE-SET,microsoft,Microsoft"], ["RULE-SET,microsoft_ip,Microsoft"]),
    ("Apple", "Apple.svg", False, True, None, False,
     [("apple", "domain", "geosite/apple.mrs", "./ruleset/apple.mrs"),
      ("apple_ip", "ipcidr", "geoip/apple.mrs", "./ruleset/apple_ip.mrs")],
     ["RULE-SET,apple,Apple"], ["RULE-SET,apple_ip,Apple"]),
    ("Telegram", "Telegram.svg", True, False, None, False,
     [("telegram", "domain", "geosite/telegram.mrs", "./ruleset/telegram.mrs"),
      ("telegram_ip", "ipcidr", "geoip/telegram.mrs", "./ruleset/telegram_ip.mrs")],
     ["RULE-SET,telegram,Telegram"], ["RULE-SET,telegram_ip,Telegram"]),
    ("Steam", "Steam.svg", True, True, None, False,
     [("steam", "domain", "geosite/steam.mrs", "./ruleset/steam.mrs"),
      ("steam_ip", "ipcidr", "geoip/steam.mrs", "./ruleset/steam_ip.mrs")],
     ["RULE-SET,steam,Steam"], ["RULE-SET,steam_ip,Steam"]),
    ("TikTok", "TikTok.svg", False, False, "日本", False,
     [("tiktok", "domain", "geosite/tiktok.mrs", "./ruleset/tiktok.mrs"),
      ("tiktok_ip", "ipcidr", "geoip/tiktok.mrs", "./ruleset/tiktok_ip.mrs")],
     ["RULE-SET,tiktok,TikTok"], ["RULE-SET,tiktok_ip,TikTok"]),
    ("Twitter", "Twitter.svg", False, False, None, False,
     [("twitter", "domain", "geosite/twitter.mrs", "./ruleset/twitter.mrs"),
      ("twitter_ip", "ipcidr", "geoip/twitter.mrs", "./ruleset/twitter_ip.mrs")],
     ["RULE-SET,twitter,Twitter"], ["RULE-SET,twitter_ip,Twitter"]),
    ("Meta", "Meta.svg", False, False, None, False,
     [("meta", "domain", "geosite/meta.mrs", "./ruleset/meta.mrs"),
      ("facebook_ip", "ipcidr", "geoip/facebook.mrs", "./ruleset/facebook_ip.mrs")],
     ["RULE-SET,meta,Meta"], ["RULE-SET,facebook_ip,Meta"]),
    ("Line", "Line.svg", False, False, None, False,
     [("line", "domain", "geosite/line.mrs", "./ruleset/line.mrs")],
     ["RULE-SET,line,Line"], []),
    ("Netflix", "Netflix.svg", False, False, None, False,
     [("netflix", "domain", "geosite/netflix.mrs", "./ruleset/netflix.mrs"),
      ("netflix_ip", "ipcidr", "geoip/netflix.mrs", "./ruleset/netflix_ip.mrs")],
     ["RULE-SET,netflix,Netflix"], ["RULE-SET,netflix_ip,Netflix"]),
    ("Emby", "Emby.svg", False, True, None, False,
     [("emby", "domain", "geosite/category-emby.mrs", "./ruleset/emby.mrs")],
     ["RULE-SET,emby,Emby"], []),
    ("PikPak", "PikPak.svg", False, True, None, False,
     [("pikpak", "domain", "geosite/pikpak.mrs", "./ruleset/pikpak.mrs")],
     ["RULE-SET,pikpak,PikPak"], []),
    ("Spotify", "Spotify.svg", False, True, None, False,
     [("spotify", "domain", "geosite/spotify.mrs", "./ruleset/spotify.mrs"),
      ("spotify_ip", "ipcidr", "geoip/spotify.mrs", "./ruleset/spotify_ip.mrs")],
     ["RULE-SET,spotify,Spotify"], ["RULE-SET,spotify_ip,Spotify"]),
    ("Crypto", "Bitcoin.svg", False, False, "日本", False,
     [("cryptocurrency", "domain", "geosite/category-cryptocurrency.mrs", "./ruleset/cryptocurrency.mrs")],
     ["RULE-SET,cryptocurrency,Crypto"], []),
    ("PayPal", "PayPal.svg", False, False, "美国", False,
     [("paypal", "domain", "geosite/paypal.mrs", "./ruleset/paypal.mrs")],
     ["RULE-SET,paypal,PayPal"], []),
    ("Patreon", "Patreon.svg", False, False, "香港", False,
     [("patreon", "domain", "geosite/patreon.mrs", "./ruleset/patreon.mrs")],
     ["RULE-SET,patreon,Patreon"], []),
    ("EHentai", "EHentai.svg", False, True, "美国", False,
     [("ehentai", "domain", "geosite/ehentai.mrs", "./ruleset/ehentai.mrs")],
     ["RULE-SET,ehentai,EHentai"], []),
    ("AdBlock", "AdBlock.svg", True, False, None, True,
     [("category-ads", "domain", "geosite/category-ads.mrs", "./ruleset/category-ads.mrs")],
     ["RULE-SET,category-ads,AdBlock"], []),
]

def _myclash_classify_nodes(names, rate_home_enabled=True):
    region_nodes = {r[0]: [] for r in _MYCLASH_REGIONS}
    extra_nodes = {r[0]: [] for r in _MYCLASH_RATE_HOME_GROUPS}
    other_nodes = []
    for name in names:
        clean = _MYCLASH_INVISIBLE_RE.sub("", name)
        matched_region = False
        for rname, _, r_re in _MYCLASH_REGIONS:
            if r_re.search(clean):
                region_nodes[rname].append(name)
                matched_region = True
        if rate_home_enabled:
            for ename, _, _, e_re in _MYCLASH_RATE_HOME_GROUPS:
                if e_re.search(clean):
                    extra_nodes[ename].append(name)
        if not matched_region:
            other_nodes.append(name)
    return region_nodes, extra_nodes, other_nodes

def _myclash_filter_nodes(target_nodes, opts):
    f_low = opts.get("filter_low_rate", False)
    f_high = opts.get("filter_high_rate", False)
    f_non = opts.get("filter_non_region", True)
    low_re = _MYCLASH_RATE_HOME_GROUPS[0][3]
    high_re = _MYCLASH_RATE_HOME_GROUPS[1][3]
    kept = []
    for n in target_nodes:
        clean = _MYCLASH_INVISIBLE_RE.sub("", sanitize_node_field(n.get("name") or ""))
        if f_low and low_re.search(clean):
            continue
        if f_high and high_re.search(clean):
            continue
        if f_non:
            is_reg = any(r_re.search(clean) for _, _, r_re in _MYCLASH_REGIONS)
            if not is_reg and _MYCLASH_EXCLUDE_RE.search(clean):
                continue
        kept.append(n)
    return kept if kept else target_nodes

def _yaml_list_block(items, indent="      "):
    if not items:
        return f"{indent}- DIRECT"
    return "\n".join(f'{indent}- "{x}"' for x in items)

def build_clash_meta_yaml_myclash(nodes, rules_cfg, sub_title, is_lite=False):
    opts = rules_cfg.get("myclash_options") or parse_myclash_options(None)
    enable_groups = opts.get("enable_groups") or {}
    minimal_mode = bool(opts.get("minimal_mode", False))
    region_auto = bool(opts.get("region_auto", True))
    hide_region_manual = bool(opts.get("hide_region_manual", False))
    rate_home_groups = bool(opts.get("rate_home_groups", True))
    add_all_nodes = bool(opts.get("add_all_nodes", False))
    block_quic = bool(opts.get("block_quic", False))
    ip_prefer = opts.get("ip_prefer") or "default"

    active_nodes = [n for n in nodes if not is_node_in_failover(n.get("id"))]
    base_target_nodes = active_nodes if active_nodes else nodes
    filtered_nodes = _myclash_filter_nodes(base_target_nodes, opts)
    proxies, names = _format_clash_proxies(filtered_nodes, ip_prefer=ip_prefer)

    # Direct nodes (matching MyClash directProxies)
    direct_entries = [
        '  - { name: "🇨🇳 直连 | 双栈", type: direct }',
        '  - { name: "🇨🇳 直连 | IPv4优先", type: direct, ip-version: ipv4-prefer }',
        '  - { name: "🇨🇳 直连 | IPv6优先", type: direct, ip-version: ipv6-prefer }',
        '  - { name: "🇨🇳 直连 | 仅IPv4", type: direct, ip-version: ipv4 }',
        '  - { name: "🇨🇳 直连 | 仅IPv6", type: direct, ip-version: ipv6 }',
    ]
    direct_names = ["🇨🇳 直连 | 双栈", "🇨🇳 直连 | IPv4优先", "🇨🇳 直连 | IPv6优先", "🇨🇳 直连 | 仅IPv4", "🇨🇳 直连 | 仅IPv6"]
    proxies_text = "\n".join(proxies + direct_entries)

    region_nodes, extra_nodes, other_nodes = _myclash_classify_nodes(names, rate_home_enabled=rate_home_groups)

    # Build region groups
    region_groups_blocks = []
    region_select_names = []
    all_region_group_names = []
    if not minimal_mode:
        region_defs = [(rn, icon, region_nodes[rn]) for rn, icon, _ in _MYCLASH_REGIONS]
        if rate_home_groups:
            region_defs.extend([(en, icon, extra_nodes[en]) for en, icon, _, _ in _MYCLASH_RATE_HOME_GROUPS])
        if other_nodes:
            region_defs.append(("其他节点", "WorldMap.svg", other_nodes))

        for gname, gicon, gnodes in region_defs:
            if not gnodes:
                continue
            region_select_names.append(gname)
            all_region_group_names.append(gname)
            hidden_line = "\n    hidden: true" if hide_region_manual else ""
            if region_auto:
                auto_name = f"{gname}-自动选择"
                all_region_group_names.append(auto_name)
                g_proxies = list(gnodes) + [auto_name]
                region_groups_blocks.append(f"""  - name: "{gname}"
    type: select
    timeout: 5000
    url: "https://www.apple.com/library/test/success.html"
    icon: "{_MYCLASH_ICON_BASE}{gicon}"{hidden_line}
    proxies:
{_yaml_list_block(g_proxies)}
  - name: "{auto_name}"
    type: url-test
    interval: 600
    timeout: 5000
    url: "https://www.apple.com/library/test/success.html"
    lazy: true
    tolerance: 50
    hidden: true
    icon: "{_MYCLASH_ICON_BASE}Auto.svg"
    proxies:
{_yaml_list_block(gnodes)}""")
            else:
                region_groups_blocks.append(f"""  - name: "{gname}"
    type: select
    timeout: 5000
    url: "https://www.apple.com/library/test/success.html"
    icon: "{_MYCLASH_ICON_BASE}{gicon}"{hidden_line}
    proxies:
{_yaml_list_block(gnodes)}""")

    # Base groups
    base_group_names = []
    base_groups_blocks = []
    safe_nodes = names if names else ["DIRECT"]
    if minimal_mode:
        auto_en = enable_groups.get("自动选择", True)
        default_proxies = list(names) + (["自动选择"] if (auto_en and names) else [])
        if not default_proxies:
            default_proxies = ["DIRECT"]
        base_groups_blocks.append(f"""  - name: "默认代理"
    type: select
    timeout: 5000
    url: "https://www.apple.com/library/test/success.html"
    icon: "{_MYCLASH_ICON_BASE}Proxy.svg"
    proxies:
{_yaml_list_block(default_proxies)}""")
        if auto_en and names:
            base_groups_blocks.append(f"""  - name: "自动选择"
    type: url-test
    interval: 600
    timeout: 5000
    url: "https://www.apple.com/library/test/success.html"
    lazy: true
    tolerance: 50
    hidden: true
    icon: "{_MYCLASH_ICON_BASE}Auto.svg"
    proxies:
{_yaml_list_block(safe_nodes)}""")
    else:
        if enable_groups.get("手动选择", True):
            base_group_names.append("手动选择")
            base_groups_blocks.append(f"""  - name: "手动选择"
    type: select
    timeout: 5000
    url: "https://www.apple.com/library/test/success.html"
    icon: "{_MYCLASH_ICON_BASE}Static.svg"
    proxies:
{_yaml_list_block(safe_nodes)}""")
        if enable_groups.get("自动选择", True):
            base_group_names.append("自动选择")
            base_groups_blocks.append(f"""  - name: "自动选择"
    type: url-test
    interval: 600
    timeout: 5000
    url: "https://www.apple.com/library/test/success.html"
    lazy: true
    tolerance: 50
    hidden: true
    icon: "{_MYCLASH_ICON_BASE}Auto.svg"
    proxies:
{_yaml_list_block(safe_nodes)}""")
        if (not is_lite) and enable_groups.get("负载均衡", True):
            base_group_names.append("负载均衡")
            base_groups_blocks.append(f"""  - name: "负载均衡"
    type: load-balance
    interval: 600
    timeout: 5000
    url: "https://www.apple.com/library/test/success.html"
    lazy: true
    strategy: sticky-sessions
    hidden: true
    icon: "{_MYCLASH_ICON_BASE}RoundRobin.svg"
    proxies:
{_yaml_list_block(safe_nodes)}""")

    # Functional service groups & rule providers
    provider_defs = list(_MYCLASH_BASE_RULE_PROVIDERS)
    seen_providers = set(p[0] for p in provider_defs)
    functional_groups_blocks = []
    priority_rules = []
    functional_rules = []
    functional_ip_rules = []
    active_service_names = []
    fcm_enabled = False

    if not minimal_mode:
        default_proxies = list(region_select_names) + list(base_group_names)
        if not default_proxies:
            default_proxies = safe_nodes
        functional_groups_blocks.append(f"""  - name: "默认代理"
    type: select
    timeout: 5000
    url: "https://www.apple.com/library/test/success.html"
    icon: "{_MYCLASH_ICON_BASE}Proxy.svg"
    proxies:
{_yaml_list_block(default_proxies)}""")
        functional_groups_blocks.extend(base_groups_blocks)

        for svc_name, svc_icon, in_lite, allow_dir, def_sel, is_prio, svc_provs, d_rules, ip_rules in _MYCLASH_SERVICES:
            if is_lite and not in_lite:
                continue
            if not enable_groups.get(svc_name, True):
                continue
            if svc_name == "FCM":
                fcm_enabled = True
            active_service_names.append(svc_name)
            for p_item in svc_provs:
                if p_item[0] not in seen_providers:
                    provider_defs.append(p_item)
                    seen_providers.add(p_item[0])
            if is_prio:
                priority_rules.extend(d_rules)
            else:
                functional_rules.extend(d_rules)
            functional_ip_rules.extend(ip_rules)

            if svc_name == "AdBlock":
                g_proxies = ["REJECT", "REJECT-DROP", "PASS"]
            else:
                g_proxies = ["默认代理"] + list(base_group_names) + list(region_select_names)
                if add_all_nodes:
                    for nx in names:
                        if nx not in g_proxies:
                            g_proxies.append(nx)
                if allow_dir:
                    g_proxies.append("直连")

            # Fallback default-selected safely if the target region exists, else smart fallback for AI
            ds_line = ""
            if def_sel and def_sel in g_proxies:
                ds_line = f'\n    default-selected: "{def_sel}"'
            elif svc_name == "AI":
                for pref in ["新加坡", "日本", "美国", "台湾"]:
                    if pref in g_proxies:
                        ds_line = f'\n    default-selected: "{pref}"'
                        break

            functional_groups_blocks.append(f"""  - name: "{svc_name}"
    type: select
    timeout: 5000
    url: "https://www.apple.com/library/test/success.html"
    icon: "{_MYCLASH_ICON_BASE}{svc_icon}"{ds_line}
    proxies:
{_yaml_list_block(g_proxies)}""")

        leak_proxies = ["默认代理", "直连"] + list(region_select_names)
        functional_groups_blocks.append(f"""  - name: "漏网之鱼"
    type: select
    timeout: 5000
    url: "https://www.apple.com/library/test/success.html"
    icon: "{_MYCLASH_ICON_BASE}Stack.svg"
    proxies:
{_yaml_list_block(leak_proxies)}""")
    else:
        functional_groups_blocks.extend(base_groups_blocks)

    direct_hidden_line = "\n    hidden: true" if (minimal_mode or hide_region_manual) else ""
    direct_group_block = f"""  - name: "直连"
    type: select
    timeout: 5000
    url: "https://www.apple.com/library/test/success.html"
    icon: "{_MYCLASH_ICON_BASE}China.svg"{direct_hidden_line}
    proxies:
{_yaml_list_block(direct_names)}"""

    global_proxies = ["默认代理"] + [g for g in base_group_names] + active_service_names + ([] if minimal_mode else ["漏网之鱼"]) + ["直连"] + all_region_group_names
    # Deduplicate preserving order
    seen_gp = set()
    global_proxies_dedup = []
    for gp in global_proxies:
        if gp not in seen_gp:
            seen_gp.add(gp)
            global_proxies_dedup.append(gp)

    global_group_block = f"""  - name: "GLOBAL"
    type: select
    timeout: 5000
    url: "https://www.apple.com/library/test/success.html"
    icon: "{_MYCLASH_ICON_BASE}Global.svg"
    proxies:
{_yaml_list_block(global_proxies_dedup)}"""

    groups_text = "\n".join([global_group_block] + functional_groups_blocks + [direct_group_block] + region_groups_blocks)

    # Rule providers YAML
    rp_blocks = []
    for p_name, p_beh, p_suburl, p_path in provider_defs:
        rp_blocks.append(f"""  {p_name}:
    type: http
    format: mrs
    interval: 86400
    behavior: {p_beh}
    url: "{_MYCLASH_RULESET_BASE}{p_suburl}"
    path: "{p_path}" """)
    rp_text = "\n".join(rp_blocks)

    # Valid targets whitelist for custom rules
    valid_targets = set(names) | set(global_proxies_dedup) | {"PROXY", "DIRECT", "REJECT", "REJECT-DROP", "PASS"}
    rules_list = []
    custom = rules_cfg.get("custom_rules", "").strip()
    if custom:
        rules_list.append("  # === 自定义分流规则 ===")
        for line in custom.splitlines():
            line = line.strip()
            if line:
                if not line.startswith("-") and not line.startswith("#"):
                    line = f"- {line}"
                parts = [p.strip() for p in line.lstrip("- ").split(",")]
                if len(parts) >= 3:
                    tgt = parts[2]
                    if tgt == "PROXY":
                        parts[2] = "默认代理"
                    elif tgt == "DIRECT":
                        parts[2] = "直连"
                    elif tgt == "自动优选":
                        parts[2] = "自动选择" if "自动选择" in valid_targets else "默认代理"
                    elif tgt not in valid_targets:
                        parts[2] = "默认代理"
                    line = f"- {','.join(parts)}"
                rules_list.append(f"  {line}")

    if priority_rules:
        rules_list.append("  # === 广告拦截 ===")
        for pr in priority_rules:
            rules_list.append(f"  - {pr}")

    rules_list.extend([
        "  # === 私有网络与国内直连 (MyClash 精准规则) ===",
        "  - RULE-SET,private,直连",
        "  - RULE-SET,private_ip,直连,no-resolve",
        "  - RULE-SET,geolocation-cn,直连",
        "  - RULE-SET,games_cn,直连",
        "  - RULE-SET,games_download_cn,直连",
        "  - RULE-SET,synology,直连",
        "  - RULE-SET,nvidia_cn,直连",
        "  - RULE-SET,apple_cn,直连",
        "  - RULE-SET,microsoft_cn,直连",
        "  - DOMAIN,fsend.cn,直连",
        "  - DOMAIN,international-gfe.download.nvidia.com,直连",
        "  - DOMAIN-SUFFIX,ctaiot.com,直连",
    ])

    if block_quic:
        rules_list.append("  # === 屏蔽海外 QUIC 流量 ===")
        rules_list.append("  - AND,((NETWORK,UDP),(DST-PORT,443),(NOT,((OR,((RULE-SET,cn),(RULE-SET,cn_ip,no-resolve)))))),REJECT")

    if functional_rules:
        rules_list.append("  # === 精细服务分流规则 ===")
        for fr in functional_rules:
            rules_list.append(f"  - {fr}")

    rules_list.extend([
        "  - RULE-SET,geolocation-!cn,默认代理",
        "  # === IP 兜底规则 ===",
        "  - RULE-SET,cn_ip,直连",
        "  - RULE-SET,private_ip,直连",
    ])

    for ipr in functional_ip_rules:
        rules_list.append(f"  - {ipr}")

    final_group = "默认代理" if minimal_mode else "漏网之鱼"
    rules_list.append(f"  - MATCH,{final_group}")

    rules_yaml = "\n".join(rules_list)
    fake_ip_extras = ", 'rule-set:googlefcm'" if (not minimal_mode and fcm_enabled) else ""
    exact_direct, suffix_direct = _extract_custom_direct_domains(rules_cfg.get("custom_rules", ""))
    custom_fake_ip_tokens = [d for d in exact_direct] + [f"+.{s}" for s in suffix_direct]
    for tok in custom_fake_ip_tokens:
        fake_ip_extras += f", '{tok}'"

    intranet_mode = bool(rules_cfg.get("intranet_mode", False))
    intranet_servers = _parse_intranet_dns_servers(rules_cfg)
    intranet_yaml_list = "[" + ", ".join(f"'{s}'" for s in intranet_servers) + "]"
    private_ns_val = intranet_servers[0] if len(intranet_servers) == 1 else intranet_yaml_list
    custom_policy_line = ""
    if custom_fake_ip_tokens:
        custom_policy_line = f'\n    "{",".join(custom_fake_ip_tokens)}": {private_ns_val}'
    cn_ns_val = intranet_yaml_list if intranet_mode else "['223.5.5.5#DIRECT', '119.29.29.29#DIRECT']"
    direct_ns_val = intranet_yaml_list if intranet_mode else "['223.5.5.5#DIRECT', '119.29.29.29#DIRECT']"

    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    edition_label = "MyClash 精简版 (Lite)" if is_lite else "MyClash 全量版"

    safe_title = sanitize_node_field(sub_title or "Komari Pro 优质节点")
    return f"""# ========================================================
# 🚀 订阅名称: {safe_title}
# 🧩 规则方案: {edition_label} (基于 AIsouler/MyClash)
# ⏰ 更新时间: {now_str}
# ========================================================

mixed-port: 7890
allow-lan: true
ipv6: true
mode: rule
log-level: info
bind-address: "*"
unified-delay: true
tcp-concurrent: true
keep-alive-interval: 60
find-process-mode: strict

profile:
  store-selected: true
  store-fake-ip: true

dns:
  enable: true
  ipv6: true
  use-hosts: true
  cache-algorithm: arc
  use-system-hosts: true
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.1/15
  fake-ip-range6: 2001:2::1/48
  fake-ip-filter: ['rule-set:private', 'rule-set:fakeip_filter', 'rule-set:cn'{fake_ip_extras}]
  default-nameserver: ['114.114.114.114#DIRECT', 'tls://223.5.5.5#DIRECT', 'https://1.12.12.12/dns-query#DIRECT']
  proxy-server-nameserver: ['114.114.114.114#DIRECT', 'tls://223.5.5.5#DIRECT', 'https://doh.pub/dns-query#DIRECT']
  nameserver: ['https://cloudflare-dns.com/dns-query#默认代理', 'https://dns.google/dns-query#默认代理']
  nameserver-policy:
    "rule-set:private": {private_ns_val}{custom_policy_line}
    "rule-set:douyin": ['180.184.1.1#DIRECT', '180.184.2.2#DIRECT']
    "rule-set:cn": {cn_ns_val}
  direct-nameserver: {direct_ns_val}
  direct-nameserver-follow-policy: true

hosts:
  "doh.pub": ['1.12.12.12', '120.53.53.53']
  "cloudflare-dns.com": ['1.1.1.1', '1.0.0.1']
  "dns.google": ['8.8.8.8', '8.8.4.4']
  "services.googleapis.cn": services.googleapis.com
  "+.mcdn.bilivideo.com": ['0.0.0.0']
  "+.mcdn.bilivideo.cn": ['0.0.0.0']
  "+.edge.mountaintoys.cn": ['0.0.0.0']
  "+.h2.smtcdns.net": ['0.0.0.0']

rule-providers:
{rp_text}

proxies:
{proxies_text}

proxy-groups:
{groups_text}

rules:
{rules_yaml}
"""

def build_clash_meta_yaml(nodes, rules_cfg=None, sub_title=None):
    if rules_cfg is None:
        import db_ops
        rules_cfg = db_ops.get_subscription_rules()
    if not sub_title:
        sub_title = rules_cfg.get("sub_title") or "Komari Pro 优质节点"
    sub_title = sanitize_node_field(sub_title)

    rule_profile = rules_cfg.get("rule_profile") or "classic"
    if rule_profile in ("myclash_full", "myclash_lite"):
        return build_clash_meta_yaml_myclash(nodes, rules_cfg, sub_title, is_lite=(rule_profile == "myclash_lite"))

    # If failover filtering leaves zero nodes, fallback to including all enabled nodes
    active_nodes = [n for n in nodes if not is_node_in_failover(n.get("id"))]
    target_nodes = active_nodes if active_nodes else nodes
    proxies, names = _format_clash_proxies(target_nodes)

    proxies_text = "\n".join(proxies) if proxies else "  - name: DIRECT\n    type: direct"
    proxy_names = "\n".join([f'      - "{x}"' for x in names]) if names else '      - DIRECT'

    proxy_groups = []
    # 1. Main Proxy selection group
    auto_tag = "      - 自动优选\n" if rules_cfg.get("enable_auto_group") and names else ""
    proxy_groups.append(f"""  - name: PROXY
    type: select
    proxies:
{auto_tag}{proxy_names}
      - DIRECT""")

    # 2. Auto group
    if rules_cfg.get("enable_auto_group") and names:
        proxy_groups.append(f"""  - name: 自动优选
    type: url-test
    url: http://www.gstatic.com/generate_204
    interval: 300
    tolerance: 50
    proxies:
{proxy_names}""")

    # 3. AI Dedicated Group (Excluding Hong Kong nodes)
    non_hk_names = [name for name in names if not is_hk_node(name)]
    ai_candidates = non_hk_names if non_hk_names else names
    ai_proxy_names = "\n".join([f'      - "{x}"' for x in ai_candidates]) if ai_candidates else '      - PROXY'

    if rules_cfg.get("enable_auto_group") and non_hk_names:
        proxy_groups.append(f"""  - name: 🤖 AI自动优选 (非香港)
    type: url-test
    url: https://api.openai.com/v1/models
    interval: 300
    tolerance: 50
    proxies:
{ai_proxy_names}""")

    ai_auto_tag = "      - 🤖 AI自动优选 (非香港)\n" if rules_cfg.get("enable_auto_group") and non_hk_names else ""
    proxy_groups.append(f"""  - name: 🤖 AI服务
    type: select
    proxies:
{ai_auto_tag}{ai_proxy_names}
      - PROXY""")

    groups_text = "\n".join(proxy_groups)

    # Valid targets whitelist for safe fallback
    valid_targets = set(names) | {"PROXY", "DIRECT", "REJECT", "🤖 AI服务", "🤖 AI服务 (排除香港)"}
    if rules_cfg.get("enable_auto_group") and names:
        valid_targets.add("自动优选")
    if rules_cfg.get("enable_auto_group") and non_hk_names:
        valid_targets.add("🤖 AI自动优选 (非香港)")

    def safe_target(t, default="PROXY"):
        if not t or t not in valid_targets:
            return default
        return t

    # Build rules list
    rules_list = []

    # 1. User custom rules
    custom = rules_cfg.get("custom_rules", "").strip()
    if custom:
        rules_list.append("  # === 自定义分流规则 ===")
        for line in custom.splitlines():
            line = line.strip()
            if line:
                if not line.startswith("-") and not line.startswith("#"):
                    line = f"- {line}"
                parts = [p.strip() for p in line.lstrip("- ").split(",")]
                if len(parts) >= 3:
                    tgt = parts[2]
                    if tgt not in valid_targets:
                        parts[2] = "PROXY"
                        line = f"- {','.join(parts)}"
                rules_list.append(f"  {line}")

    # 2. AI services (OpenAI / Claude / Gemini / Perplexity etc. -> 智能排除香港节点)
    if rules_cfg.get("proxy_ai", True):
        raw_target_ai = rules_cfg.get("target_ai")
        if not raw_target_ai or raw_target_ai in ["PROXY", "🤖 AI服务", "🤖 AI服务 (排除香港)"]:
            t_ai = "🤖 AI服务"
        else:
            t_ai = safe_target(raw_target_ai, "🤖 AI服务")
        rules_list.append(f"  # === 🤖 AI 大模型服务 (ChatGPT / Claude / Gemini) -> {t_ai} (智能排除香港节点) ===")
        rules_list.append(f"  - GEOSITE,openai,{t_ai}")
        rules_list.append(f"  - GEOSITE,anthropic,{t_ai}")
        rules_list.append(f"  - GEOSITE,google-gemini,{t_ai}")
        rules_list.append(f"  - DOMAIN-SUFFIX,chatgpt.com,{t_ai}")
        rules_list.append(f"  - DOMAIN-SUFFIX,openai.com,{t_ai}")
        rules_list.append(f"  - DOMAIN-SUFFIX,oaistatic.com,{t_ai}")
        rules_list.append(f"  - DOMAIN-SUFFIX,oaiusercontent.com,{t_ai}")
        rules_list.append(f"  - DOMAIN-SUFFIX,auth0.openai.com,{t_ai}")
        rules_list.append(f"  - DOMAIN-SUFFIX,cdn.openai.com,{t_ai}")
        rules_list.append(f"  - DOMAIN-SUFFIX,challenges.cloudflare.com,{t_ai}")
        rules_list.append(f"  - DOMAIN-SUFFIX,ai.com,{t_ai}")
        rules_list.append(f"  - DOMAIN-SUFFIX,sora.com,{t_ai}")
        rules_list.append(f"  - DOMAIN-SUFFIX,anthropic.com,{t_ai}")
        rules_list.append(f"  - DOMAIN-SUFFIX,claude.ai,{t_ai}")
        rules_list.append(f"  - DOMAIN-SUFFIX,gemini.google.com,{t_ai}")
        rules_list.append(f"  - DOMAIN-SUFFIX,proactivebackend-pa.googleapis.com,{t_ai}")
        rules_list.append(f"  - DOMAIN-SUFFIX,copilot.microsoft.com,{t_ai}")
        rules_list.append(f"  - DOMAIN-SUFFIX,groq.com,{t_ai}")
        rules_list.append(f"  - DOMAIN-SUFFIX,cohere.ai,{t_ai}")
        rules_list.append(f"  - DOMAIN-SUFFIX,cohere.com,{t_ai}")
        rules_list.append(f"  - DOMAIN-SUFFIX,mistral.ai,{t_ai}")
        rules_list.append(f"  - DOMAIN-SUFFIX,perplexity.ai,{t_ai}")
        rules_list.append(f"  - DOMAIN-SUFFIX,perplex.ai,{t_ai}")
        rules_list.append(f"  - DOMAIN-SUFFIX,poe.com,{t_ai}")
        rules_list.append(f"  - DOMAIN-KEYWORD,openai,{t_ai}")
        rules_list.append(f"  - DOMAIN-KEYWORD,anthropic,{t_ai}")
        rules_list.append(f"  - DOMAIN-KEYWORD,claude,{t_ai}")

    # 3. Telegram
    if rules_cfg.get("proxy_tg"):
        t_tg = safe_target(rules_cfg.get("target_tg"), "PROXY")
        rules_list.append(f"  # === ✈️ Telegram 社交专线 -> {t_tg} ===")
        rules_list.append(f"  - GEOSITE,telegram,{t_tg}")
        rules_list.append(f"  - IP-CIDR,91.108.4.0/22,{t_tg},no-resolve")
        rules_list.append(f"  - IP-CIDR,91.108.8.0/22,{t_tg},no-resolve")
        rules_list.append(f"  - IP-CIDR,91.108.12.0/22,{t_tg},no-resolve")
        rules_list.append(f"  - IP-CIDR,91.108.16.0/22,{t_tg},no-resolve")
        rules_list.append(f"  - IP-CIDR,91.108.56.0/22,{t_tg},no-resolve")
        rules_list.append(f"  - IP-CIDR,149.154.160.0/20,{t_tg},no-resolve")
        rules_list.append(f"  - IP-CIDR,149.154.164.0/22,{t_tg},no-resolve")
        rules_list.append(f"  - IP-CIDR,149.154.168.0/22,{t_tg},no-resolve")
        rules_list.append(f"  - IP-CIDR,149.154.172.0/22,{t_tg},no-resolve")

    # 4. Overseas Streaming Media
    if rules_cfg.get("proxy_media"):
        t_media = safe_target(rules_cfg.get("target_media"), "PROXY")
        rules_list.append(f"  # === 🎬 海外主流流媒体 (YouTube / Netflix / Spotify) -> {t_media} ===")
        rules_list.append(f"  - GEOSITE,youtube,{t_media}")
        rules_list.append(f"  - GEOSITE,netflix,{t_media}")
        rules_list.append(f"  - GEOSITE,disney,{t_media}")
        rules_list.append(f"  - GEOSITE,spotify,{t_media}")
        rules_list.append(f"  - DOMAIN-SUFFIX,youtube.com,{t_media}")
        rules_list.append(f"  - DOMAIN-SUFFIX,googlevideo.com,{t_media}")
        rules_list.append(f"  - DOMAIN-SUFFIX,netflix.com,{t_media}")
        rules_list.append(f"  - DOMAIN-SUFFIX,nflxvideo.net,{t_media}")
        rules_list.append(f"  - DOMAIN-SUFFIX,spotify.com,{t_media}")

    # 5. Developer Services
    if rules_cfg.get("proxy_dev"):
        t_dev = safe_target(rules_cfg.get("target_dev"), "PROXY")
        rules_list.append(f"  # === 💻 开发者服务加速 (GitHub / Docker / Hugging Face) -> {t_dev} ===")
        rules_list.append(f"  - GEOSITE,github,{t_dev}")
        rules_list.append(f"  - DOMAIN-SUFFIX,github.com,{t_dev}")
        rules_list.append(f"  - DOMAIN-SUFFIX,githubusercontent.com,{t_dev}")
        rules_list.append(f"  - DOMAIN-SUFFIX,docker.com,{t_dev}")
        rules_list.append(f"  - DOMAIN-SUFFIX,docker.io,{t_dev}")
        rules_list.append(f"  - DOMAIN-SUFFIX,huggingface.co,{t_dev}")

    # 6. Game Platforms Direct
    if rules_cfg.get("direct_games"):
        t_games = safe_target(rules_cfg.get("target_games"), "DIRECT")
        rules_list.append(f"  # === 🎮 主流游戏平台直连 (Steam / Epic / 暴雪) -> {t_games} ===")
        rules_list.append(f"  - GEOSITE,steam@cn,{t_games}")
        rules_list.append(f"  - GEOSITE,epicgames,{t_games}")
        rules_list.append(f"  - GEOSITE,blizzard,{t_games}")
        rules_list.append(f"  - DOMAIN-SUFFIX,steamserver.net,{t_games}")
        rules_list.append(f"  - DOMAIN-SUFFIX,steamcontent.com,{t_games}")
        rules_list.append(f"  - DOMAIN-SUFFIX,epicgames.com,{t_games}")

    # 7. BT / PT Direct rule
    if rules_cfg.get("direct_bt", True):
        rules_list.append("  # === BT / PT 下载直连防封与防跑流量 ===")
        rules_list.append("  - PROCESS-NAME,qbittorrent,DIRECT")
        rules_list.append("  - PROCESS-NAME,qbittorrent-nox,DIRECT")
        rules_list.append("  - PROCESS-NAME,Transmission,DIRECT")
        rules_list.append("  - PROCESS-NAME,transmission-daemon,DIRECT")
        rules_list.append("  - PROCESS-NAME,aria2c,DIRECT")
        rules_list.append("  - PROCESS-NAME,fdm,DIRECT")
        rules_list.append("  - GEOSITE,category-pt,DIRECT")
        rules_list.append("  - DOMAIN-KEYWORD,tracker,DIRECT")
        rules_list.append("  - DOMAIN-KEYWORD,torrent,DIRECT")
        rules_list.append("  - DOMAIN-KEYWORD,peer,DIRECT")

    # 7.5 Microsoft & Apple System Update Direct (防偷跑节点珍贵流量)
    rules_list.append("  # === 🍎 微软/苹果国内大流量系统更新直连 (防跑量) ===")
    rules_list.append("  - DOMAIN-SUFFIX,windowsupdate.com,DIRECT")
    rules_list.append("  - DOMAIN-SUFFIX,update.microsoft.com,DIRECT")
    rules_list.append("  - DOMAIN-SUFFIX,msftconnecttest.com,DIRECT")
    rules_list.append("  - DOMAIN-SUFFIX,apple.com,DIRECT")
    rules_list.append("  - DOMAIN-SUFFIX,aaplimg.com,DIRECT")
    rules_list.append("  - DOMAIN-SUFFIX,mzstatic.com,DIRECT")
    rules_list.append("  - DOMAIN-SUFFIX,icloud-content.com,DIRECT")
    rules_list.append("  - GEOSITE,apple@cn,DIRECT")
    rules_list.append("  - GEOSITE,microsoft@cn,DIRECT")

    # 8. LAN Direct rule
    if rules_cfg.get("direct_lan", True):
        rules_list.append("  # === 🏠 本地局域网与私有 IP 直连 ===")
        rules_list.append("  - GEOIP,LAN,DIRECT,no-resolve")
        rules_list.append("  - IP-CIDR,127.0.0.0/8,DIRECT,no-resolve")
        rules_list.append("  - IP-CIDR,172.16.0.0/12,DIRECT,no-resolve")
        rules_list.append("  - IP-CIDR,192.168.0.0/16,DIRECT,no-resolve")
        rules_list.append("  - IP-CIDR,10.0.0.0/8,DIRECT,no-resolve")
        rules_list.append("  - IP-CIDR6,::1/128,DIRECT,no-resolve")
        rules_list.append("  - IP-CIDR6,fc00::/7,DIRECT,no-resolve")
        rules_list.append("  - IP-CIDR6,fe80::/10,DIRECT,no-resolve")

    # 9. Ad blocking
    if rules_cfg.get("block_ads", False):
        rules_list.append("  # === 🚫 广告拦截 ===")
        rules_list.append("  - GEOSITE,category-ads-all,REJECT")

    # 10. China Direct rule (国内域名规则集 + GeoIP CN 强制直连)
    if rules_cfg.get("direct_cn", True):
        rules_list.append("  # === 🇨🇳 中国大陆域名规则集 (Geosite:cn) 与 IP (GeoIP:CN) 强制直连 ===")
        rules_list.append("  - GEOSITE,cn,DIRECT")
        rules_list.append("  - DOMAIN-SUFFIX,cn,DIRECT")
        rules_list.append("  - GEOIP,CN,DIRECT,no-resolve")

    # 11. Final match (除此以外全部走代理)
    final = rules_cfg.get("final_match") or "PROXY"
    rules_list.append("  # === 🌐 其它国外与未匹配流量全部走代理 ===")
    rules_list.append(f"  - MATCH,{final}")

    rules_yaml = "\n".join(rules_list)
    now_str = datetime.now().strftime('%Y-%m-%d %H:%M:%S')

    split_dns_enabled = rules_cfg.get("split_dns", True)
    dns_block = ""
    if split_dns_enabled:
        exact_direct, suffix_direct = _extract_custom_direct_domains(rules_cfg.get("custom_rules", ""))
        custom_fake_tokens = [d for d in exact_direct] + [f"+.{s}" for s in suffix_direct]
        extra_fake_yaml = "".join(f'\n    - "{tok}"' for tok in custom_fake_tokens)

        intranet_mode = bool(rules_cfg.get("intranet_mode", False))
        intranet_servers = _parse_intranet_dns_servers(rules_cfg)
        intranet_yaml = "".join(f"\n      - {s}" for s in intranet_servers)
        custom_policy_yaml = ""
        if custom_fake_tokens:
            custom_policy_yaml = f'\n    "{",".join(custom_fake_tokens)}":{intranet_yaml}'
        cn_policy_yaml = intranet_yaml if intranet_mode else "\n      - 223.5.5.5\n      - 119.29.29.29"
        direct_ns_yaml = "".join(
            f"\n    - {s}" for s in (intranet_servers + ["223.5.5.5", "119.29.29.29"] if intranet_mode else ["223.5.5.5", "119.29.29.29"])
        )
        proxy_ns_yaml = direct_ns_yaml if intranet_mode else "\n    - 223.5.5.5\n    - 119.29.29.29"

        dns_block = f"""
dns:
  enable: true
  listen: 0.0.0.0:1053
  ipv6: false
  use-hosts: true
  use-system-hosts: true
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.1/16
  fake-ip-filter:
    - "*.lan"
    - "*.local"
    - "+.internal"
    - "+.corp"
    - "+.home.arpa"
    - localhost.ptlogin2.qq.com
    - "*.msftconnecttest.com"
    - "*.msftncsi.com"
    - "stun.*"
    - "*.srv.nintendo.net"
    - "geosite:private"
    - "geosite:cn"
    - "+.cn"{extra_fake_yaml}
  default-nameserver:
    - 223.5.5.5
    - 119.29.29.29
  proxy-server-nameserver:{proxy_ns_yaml}
  nameserver:
    - 223.5.5.5
    - 119.29.29.29
  fallback:
    - https://1.1.1.1/dns-query#PROXY
    - https://dns.google/dns-query#PROXY
  fallback-filter:
    geoip: true
    geoip-code: CN
    geosite:
      - gfw
    ipcidr:
      - 240.0.0.0/4
  direct-nameserver:{direct_ns_yaml}
  direct-nameserver-follow-policy: true
  nameserver-policy:
    "geosite:private":{intranet_yaml}
    "*.lan,*.local,+.internal,+.corp,+.home.arpa":{intranet_yaml}{custom_policy_yaml}
    "geosite:cn":{cn_policy_yaml}
"""

    safe_title = sanitize_node_field(sub_title or "Komari Pro 优质节点")
    return f"""# ========================================================
# 🚀 订阅名称: {safe_title}
# ⏰ 更新时间: {now_str}
# ========================================================

port: 7890
socks-port: 7891
allow-lan: true
mode: rule
log-level: info
ipv6: false
geodata-mode: false
geox-url:
  geoip: "https://testingcf.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@release/geoip.dat"
  geosite: "https://testingcf.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@release/geosite.dat"
  mmdb: "https://testingcf.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@release/country.mmdb"
{dns_block}
proxies:
{proxies_text}

proxy-groups:
{groups_text}

rules:
{rules_yaml}
"""

def _build_sing_box_proxy_outbounds(target_nodes):
    outbounds = []
    node_tags = []
    for n in target_nodes:
        proto = n.get("protocol")
        name = sanitize_node_field(n.get("name") or f"Node-{n.get('id')}")
        is_relay = n.get("is_relay")
        if is_relay and n.get("relay_server_ip"):
            ip = sanitize_node_field(n["relay_server_ip"])
            port = n.get("relay_port") or n.get("port")
        else:
            ip = sanitize_node_field(n.get("server_ip"))
            port = n.get("port")
        u = sanitize_node_field(n.get("uuid_or_passwd"))
        sni = sanitize_node_field(n.get("sni") or "addons.mozilla.org")

        if not ip or not port:
            continue
        try:
            port = int(port)
        except Exception:
            continue

        tag = name
        base_tag = tag
        c_idx = 1
        while tag in node_tags or tag in ["PROXY", "默认代理", "手动选择", "自动优选", "自动选择", "漏网之鱼", "直连", "direct", "block", "dns-out"]:
            tag = f"{base_tag} ({c_idx})"
            c_idx += 1
        node_tags.append(tag)

        if proto == "vless_reality" or (proto == "vless" and n.get("public_key")):
            outbounds.append({
                "type": "vless",
                "tag": tag,
                "server": ip,
                "server_port": port,
                "uuid": u,
                "flow": n.get("flow") or "xtls-rprx-vision",
                "tls": {
                    "enabled": True,
                    "server_name": sni,
                    "reality": {
                        "enabled": True,
                        "public_key": n.get("public_key") or "",
                        "short_id": n.get("short_id") or ""
                    },
                    "utls": {
                        "enabled": True,
                        "fingerprint": "chrome"
                    }
                },
                "packet_encoding": "xudp"
            })
        elif proto == "hysteria2":
            outbounds.append({
                "type": "hysteria2",
                "tag": tag,
                "server": ip,
                "server_port": port,
                "password": u,
                "tls": {
                    "enabled": True,
                    "server_name": sni,
                    "insecure": True,
                    "alpn": ["h3"]
                }
            })
        elif proto == "tuic":
            outbounds.append({
                "type": "tuic",
                "tag": tag,
                "server": ip,
                "server_port": port,
                "uuid": u,
                "password": u,
                "congestion_control": "bbr",
                "tls": {
                    "enabled": True,
                    "server_name": sni,
                    "insecure": True,
                    "alpn": ["h3"]
                }
            })
        elif proto == "trojan":
            outbounds.append({
                "type": "trojan",
                "tag": tag,
                "server": ip,
                "server_port": port,
                "password": u,
                "tls": {
                    "enabled": True,
                    "server_name": sni,
                    "insecure": True
                }
            })
        elif proto in ["vmess", "vmess_ws"]:
            outbounds.append({
                "type": "vmess",
                "tag": tag,
                "server": ip,
                "server_port": port,
                "uuid": u,
                "security": "auto",
                "transport": {
                    "type": "ws",
                    "path": n.get("ws_path") or "/vmess"
                }
            })
    return outbounds, node_tags

def _build_sing_box_myclash_profile(nodes, rules_cfg, sub_title=None, is_lite=False):
    opts = rules_cfg.get("myclash_options") or parse_myclash_options(None)
    enable_groups = opts.get("enable_groups") or {}
    minimal_mode = bool(opts.get("minimal_mode", False))
    region_auto = bool(opts.get("region_auto", True))
    rate_home_groups = bool(opts.get("rate_home_groups", True))
    add_all_nodes = bool(opts.get("add_all_nodes", False))
    block_quic = bool(opts.get("block_quic", False))

    active_nodes = [n for n in nodes if not is_node_in_failover(n.get("id"))]
    base_target_nodes = active_nodes if active_nodes else nodes
    filtered_nodes = _myclash_filter_nodes(base_target_nodes, opts)
    outbounds, node_tags = _build_sing_box_proxy_outbounds(filtered_nodes)
    safe_nodes = node_tags if node_tags else ["direct"]

    region_nodes, extra_nodes, other_nodes = _myclash_classify_nodes(node_tags, rate_home_enabled=rate_home_groups)

    group_outbounds = []
    region_select_names = []
    if not minimal_mode:
        region_defs = [(rn, region_nodes[rn]) for rn, _, _ in _MYCLASH_REGIONS]
        if rate_home_groups:
            region_defs.extend([(en, extra_nodes[en]) for en, _, _, _ in _MYCLASH_RATE_HOME_GROUPS])
        if other_nodes:
            region_defs.append(("其他节点", other_nodes))

        for gname, gnodes in region_defs:
            if not gnodes:
                continue
            region_select_names.append(gname)
            if region_auto:
                auto_tag = f"{gname}-自动选择"
                group_outbounds.append({
                    "type": "selector",
                    "tag": gname,
                    "outbounds": list(gnodes) + [auto_tag],
                    "default": auto_tag
                })
                group_outbounds.append({
                    "type": "urltest",
                    "tag": auto_tag,
                    "outbounds": list(gnodes),
                    "url": "https://www.apple.com/library/test/success.html",
                    "interval": "10m",
                    "tolerance": 50
                })
            else:
                group_outbounds.append({
                    "type": "selector",
                    "tag": gname,
                    "outbounds": list(gnodes)
                })

    base_group_names = []
    if (not minimal_mode) and enable_groups.get("手动选择", True):
        base_group_names.append("手动选择")
        group_outbounds.append({"type": "selector", "tag": "手动选择", "outbounds": list(safe_nodes)})
    if enable_groups.get("自动选择", True) and node_tags:
        base_group_names.append("自动选择")
        group_outbounds.append({
            "type": "urltest",
            "tag": "自动选择",
            "outbounds": list(node_tags),
            "url": "https://www.apple.com/library/test/success.html",
            "interval": "10m",
            "tolerance": 50
        })

    default_outbounds = (list(node_tags) + (["自动选择"] if "自动选择" in base_group_names else [])) if minimal_mode else (list(region_select_names) + list(base_group_names))
    if not default_outbounds:
        default_outbounds = list(safe_nodes)
    group_outbounds.insert(0, {
        "type": "selector",
        "tag": "默认代理",
        "outbounds": default_outbounds,
        "default": default_outbounds[0]
    })

    # Service routing specs for Sing-box equivalent of MyClash
    sb_services = [
        ("FCM", False, True, {"domain_suffix": ["mtalk.google.com", "alt1-mtalk.google.com", "alt2-mtalk.google.com"]}),
        ("YouTube", False, False, {"geosite": ["youtube"], "domain_suffix": ["youtube.com", "youtu.be", "googlevideo.com", "ytimg.com"]}),
        ("Google", True, False, {"geosite": ["google"], "domain_suffix": ["google.com", "googleapis.com", "gstatic.com", "googleusercontent.com"]}),
        ("AI", True, False, {"geosite": ["openai", "anthropic", "google-gemini"], "domain_suffix": ["chatgpt.com", "openai.com", "oaistatic.com", "oaiusercontent.com", "claude.ai", "anthropic.com", "gemini.google.com", "cdn.usefathom.com", "intercom.io", "intercomcdn.com"]}),
        ("GitHub", False, False, {"geosite": ["github"], "domain_suffix": ["github.com", "githubusercontent.com", "github.io"]}),
        ("Microsoft", False, True, {"geosite": ["microsoft"], "domain_suffix": ["microsoft.com", "live.com", "outlook.com", "bing.com"]}),
        ("Apple", False, True, {"geosite": ["apple"], "domain_suffix": ["apple.com", "icloud.com"]}),
        ("Telegram", True, False, {"geosite": ["telegram"], "ip_cidr": ["91.108.4.0/22", "91.108.8.0/22", "91.108.12.0/22", "91.108.16.0/22", "91.108.56.0/22", "149.154.160.0/20"]}),
        ("Steam", True, True, {"geosite": ["steam"], "domain_suffix": ["steampowered.com", "steamcommunity.com", "steamstatic.com"]}),
        ("TikTok", False, False, {"geosite": ["tiktok"], "domain_suffix": ["tiktok.com", "tiktokv.com", "tiktokcdn.com"]}),
        ("Twitter", False, False, {"geosite": ["twitter"], "domain_suffix": ["twitter.com", "x.com", "twimg.com"]}),
        ("Meta", False, False, {"geosite": ["meta", "facebook"], "domain_suffix": ["facebook.com", "instagram.com", "whatsapp.com"]}),
        ("Line", False, False, {"geosite": ["line"], "domain_suffix": ["line.me", "line-apps.com"]}),
        ("Netflix", False, False, {"geosite": ["netflix"], "domain_suffix": ["netflix.com", "nflxvideo.net", "nflximg.net"]}),
        ("Emby", False, True, {"domain_keyword": ["emby"]}),
        ("PikPak", False, True, {"domain_suffix": ["mypikpak.com", "pikpak.me"]}),
        ("Spotify", False, True, {"geosite": ["spotify"], "domain_suffix": ["spotify.com", "scdn.co"]}),
        ("Crypto", False, False, {"domain_suffix": ["binance.com", "okx.com", "bybit.com", "coinbase.com"]}),
        ("PayPal", False, False, {"geosite": ["paypal"], "domain_suffix": ["paypal.com", "paypalobjects.com"]}),
        ("Patreon", False, False, {"domain_suffix": ["patreon.com"]}),
        ("EHentai", False, True, {"domain_suffix": ["e-hentai.org", "exhentai.org"]}),
    ]

    route_rules = [
        {"action": "sniff"},
        {"protocol": "dns", "action": "hijack-dns"},
        {"clash_mode": "Direct", "outbound": "direct"},
        {"clash_mode": "Global", "outbound": "默认代理"},
    ]

    valid_sb_tags = set(node_tags) | set(region_select_names) | set(base_group_names) | {"默认代理", "direct", "block"}
    if not minimal_mode:
        valid_sb_tags.add("漏网之鱼")
        for s_name, s_lite, _, _ in sb_services:
            if (not is_lite or s_lite) and enable_groups.get(s_name, True):
                valid_sb_tags.add(s_name)

    def safe_sb_mc(t, default="默认代理"):
        if not t:
            return default
        if t in ["DIRECT", "direct", "直连"]:
            return "direct"
        if t in ["REJECT", "block", "AdBlock"]:
            return "block"
        if t in ["PROXY", "默认代理"]:
            return "默认代理"
        if t == "自动优选":
            return "自动选择" if "自动选择" in valid_sb_tags else "默认代理"
        return t if t in valid_sb_tags else default

    custom = rules_cfg.get("custom_rules", "").strip()
    if custom:
        for line in custom.splitlines():
            line = line.strip().lstrip("- ")
            if not line or line.startswith("#"):
                continue
            parts = [p.strip() for p in line.split(",")]
            if len(parts) >= 3:
                rtype, rval, rtarget = parts[0].upper(), parts[1], parts[2]
                tout = safe_sb_mc(rtarget, "默认代理")
                if rtype in ["DOMAIN-SUFFIX", "DOMAIN"]:
                    route_rules.append({"domain_suffix": [rval], "outbound": tout})
                elif rtype == "DOMAIN-KEYWORD":
                    route_rules.append({"domain_keyword": [rval], "outbound": tout})
                elif rtype in ["IP-CIDR", "IP-CIDR6"]:
                    route_rules.append({"ip_cidr": [rval], "outbound": tout})

    if enable_groups.get("AdBlock", True):
        route_rules.append({"geosite": ["category-ads-all"], "outbound": "block"})

    route_rules.extend([
        {"ip_cidr": ["127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "::1/128", "fc00::/7", "fe80::/10"], "outbound": "direct"},
        {"domain": ["fsend.cn", "international-gfe.download.nvidia.com"], "domain_suffix": ["ctaiot.com", "mcdn.bilivideo.com", "mcdn.bilivideo.cn"], "outbound": "direct"},
        {"geosite": ["apple@cn", "microsoft@cn", "category-games@cn"], "outbound": "direct"},
    ])

    if block_quic:
        route_rules.append({"network": "udp", "port": 443, "outbound": "block"})

    if not minimal_mode:
        for s_name, s_lite, s_dir, s_rule in sb_services:
            if is_lite and not s_lite:
                continue
            if not enable_groups.get(s_name, True):
                continue
            s_outbounds = ["默认代理"] + list(base_group_names) + list(region_select_names)
            if add_all_nodes:
                for nt in node_tags:
                    if nt not in s_outbounds:
                        s_outbounds.append(nt)
            if s_dir:
                s_outbounds.append("direct")
            group_outbounds.append({
                "type": "selector",
                "tag": s_name,
                "outbounds": s_outbounds,
                "default": s_outbounds[0]
            })
            r_entry = dict(s_rule)
            r_entry["outbound"] = s_name
            route_rules.append(r_entry)

        leak_outbounds = ["默认代理", "direct"] + list(region_select_names)
        group_outbounds.append({"type": "selector", "tag": "漏网之鱼", "outbounds": leak_outbounds, "default": "默认代理"})

    route_rules.extend([
        {"geosite": ["cn"], "domain_suffix": [".cn"], "outbound": "direct"},
        {"geoip": ["cn", "private"], "outbound": "direct"}
    ])

    group_outbounds.extend([{"type": "direct", "tag": "direct"}, {"type": "block", "tag": "block"}])
    final_tag = "默认代理" if minimal_mode else "漏网之鱼"

    return {
        "log": {"level": "info", "timestamp": True},
        "dns": {
            "servers": [
                {"tag": "dns-remote", "address": "https://1.1.1.1/dns-query", "address_resolver": "dns-direct", "strategy": "prefer_ipv4", "detour": "默认代理"},
                {"tag": "dns-direct", "address": "223.5.5.5", "strategy": "prefer_ipv4", "detour": "direct"},
                {"tag": "dns-block", "address": "rcode://success"}
            ],
            "rules": [
                {"outbound": "any", "server": "dns-direct"},
                {"clash_mode": "Global", "server": "dns-remote"},
                {"clash_mode": "Direct", "server": "dns-direct"},
                {"geosite": ["category-ads-all"], "server": "dns-block"},
                {"geosite": ["cn"], "server": "dns-direct"},
                {"domain_suffix": [".cn"], "server": "dns-direct"}
            ],
            "final": "dns-remote",
            "strategy": "prefer_ipv4"
        },
        "inbounds": [
            {"type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": 2080},
            {"type": "tun", "tag": "tun-in", "interface_name": "tun0", "address": ["172.19.0.1/30", "fdfe:dcba:9876::1/126"], "auto_route": True, "strict_route": True, "stack": "system"}
        ],
        "outbounds": group_outbounds + outbounds,
        "route": {
            "auto_detect_interface": True,
            "default_domain_resolver": "dns-direct",
            "final": final_tag,
            "rules": route_rules
        }
    }

def build_sing_box_client_profile(nodes, rules_cfg=None, sub_title=None):
    if rules_cfg is None:
        import db_ops
        rules_cfg = db_ops.get_subscription_rules()

    rule_profile = rules_cfg.get("rule_profile") or "classic"
    if rule_profile in ("myclash_full", "myclash_lite"):
        return _build_sing_box_myclash_profile(nodes, rules_cfg, sub_title, is_lite=(rule_profile == "myclash_lite"))

    # Failover filter with fallback
    active_nodes = [n for n in nodes if not is_node_in_failover(n.get("id"))]
    target_nodes = active_nodes if active_nodes else nodes
    outbounds, node_tags = _build_sing_box_proxy_outbounds(target_nodes)

    # Group outbounds
    selector_tags = []
    if rules_cfg.get("enable_auto_group", True) and node_tags:
        selector_tags.append("自动优选")
    selector_tags.extend(node_tags)
    selector_tags.append("direct")

    group_outbounds = []
    group_outbounds.append({
        "type": "selector",
        "tag": "PROXY",
        "outbounds": selector_tags if selector_tags else ["direct"],
        "default": selector_tags[0] if selector_tags else "direct"
    })

    if rules_cfg.get("enable_auto_group", True) and node_tags:
        group_outbounds.append({
            "type": "urltest",
            "tag": "自动优选",
            "outbounds": list(node_tags),
            "url": "http://www.gstatic.com/generate_204",
            "interval": "5m",
            "tolerance": 50
        })

    # AI Dedicated Group (Excluding Hong Kong nodes)
    non_hk_tags = [t for t in node_tags if not is_hk_node(t)]
    ai_candidates = non_hk_tags if non_hk_tags else node_tags

    if rules_cfg.get("enable_auto_group", True) and non_hk_tags:
        group_outbounds.append({
            "type": "urltest",
            "tag": "🤖 AI自动优选 (非香港)",
            "outbounds": list(non_hk_tags),
            "url": "https://api.openai.com/v1/models",
            "interval": "5m",
            "tolerance": 50
        })

    ai_selector_tags = []
    if rules_cfg.get("enable_auto_group", True) and non_hk_tags:
        ai_selector_tags.append("🤖 AI自动优选 (非香港)")
    ai_selector_tags.extend(ai_candidates)
    ai_selector_tags.append("PROXY")

    group_outbounds.append({
        "type": "selector",
        "tag": "🤖 AI服务",
        "outbounds": ai_selector_tags,
        "default": ai_selector_tags[0] if ai_selector_tags else "PROXY"
    })

    group_outbounds.extend([
        {"type": "direct", "tag": "direct"},
        {"type": "block", "tag": "block"}
    ])

    final_outbounds = group_outbounds + outbounds

    valid_sb_tags = set([o["tag"] for o in final_outbounds])

    def safe_sb_target(t, default="PROXY"):
        if not t:
            return default
        if t in ["DIRECT", "direct"]:
            return "direct"
        if t in ["REJECT", "block"]:
            return "block"
        if t in ["🤖 AI服务 (排除香港)", "🤖 AI服务"]:
            return "🤖 AI服务"
        if t in valid_sb_tags:
            return t
        return default

    # Route rules
    route_rules = [
        {"action": "sniff"},
        {"protocol": "dns", "action": "hijack-dns"},
        {"clash_mode": "Direct", "outbound": "direct"},
        {"clash_mode": "Global", "outbound": "PROXY"}
    ]

    # 1. Custom rules
    custom = rules_cfg.get("custom_rules", "").strip()
    if custom:
        for line in custom.splitlines():
            line = line.strip().lstrip("- ")
            if not line or line.startswith("#"):
                continue
            parts = [p.strip() for p in line.split(",")]
            if len(parts) >= 3:
                rtype, rval, rtarget = parts[0].upper(), parts[1], parts[2]
                target_out = "direct" if rtarget.upper() == "DIRECT" else ("block" if rtarget.upper() == "REJECT" else rtarget)
                target_out = safe_sb_target(target_out, "PROXY")
                if rtype in ["DOMAIN-SUFFIX", "DOMAIN"]:
                    route_rules.append({"domain_suffix": [rval], "outbound": target_out})
                elif rtype in ["DOMAIN-KEYWORD"]:
                    route_rules.append({"domain_keyword": [rval], "outbound": target_out})
                elif rtype in ["IP-CIDR", "IP-CIDR6"]:
                    route_rules.append({"ip_cidr": [rval], "outbound": target_out})

    # 2. BT / PT Direct rule
    if rules_cfg.get("direct_bt", True):
        route_rules.append({
            "process_name": [
                "qbittorrent", "qbittorrent-nox", "Transmission",
                "transmission-daemon", "aria2c", "fdm"
            ],
            "outbound": "direct"
        })
        route_rules.append({
            "domain_keyword": ["tracker", "torrent", "peer"],
            "outbound": "direct"
        })

    # 3. LAN Direct rule
    if rules_cfg.get("direct_lan", True):
        route_rules.append({
            "ip_cidr": [
                "127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
                "::1/128", "fc00::/7", "fe80::/10"
            ],
            "outbound": "direct"
        })

    # 4. Ad blocking
    if rules_cfg.get("block_ads", False):
        route_rules.append({
            "domain_keyword": ["adservice", "googleads", "pagead", "doubleclick"],
            "outbound": "block"
        })

    # 5. AI Services (OpenAI / Claude / Gemini / Perplexity -> 智能排除香港节点)
    if rules_cfg.get("proxy_ai", True):
        raw_t_ai = rules_cfg.get("target_ai")
        if not raw_t_ai or raw_t_ai in ["PROXY", "🤖 AI服务", "🤖 AI服务 (排除香港)"]:
            t_ai = "🤖 AI服务"
        else:
            t_ai = safe_sb_target(raw_t_ai, "🤖 AI服务")
        route_rules.append({
            "geosite": ["openai", "anthropic", "google-gemini"],
            "domain_suffix": [
                "chatgpt.com", "openai.com", "oaistatic.com", "oaiusercontent.com",
                "auth0.openai.com", "cdn.openai.com", "challenges.cloudflare.com",
                "ai.com", "sora.com", "anthropic.com", "claude.ai",
                "gemini.google.com", "proactivebackend-pa.googleapis.com",
                "copilot.microsoft.com", "groq.com", "cohere.ai", "cohere.com",
                "mistral.ai", "perplexity.ai", "perplex.ai", "poe.com"
            ],
            "domain_keyword": ["openai", "anthropic", "claude"],
            "outbound": t_ai
        })

    # 6. Telegram
    if rules_cfg.get("proxy_tg"):
        t_tg = safe_sb_target(rules_cfg.get("target_tg"), "PROXY")
        route_rules.append({
            "ip_cidr": [
                "91.108.4.0/22", "91.108.8.0/22", "91.108.12.0/22", "91.108.16.0/22",
                "91.108.56.0/22", "149.154.160.0/20", "149.154.164.0/22",
                "149.154.168.0/22", "149.154.172.0/22"
            ],
            "outbound": t_tg
        })

    # 7. Media
    if rules_cfg.get("proxy_media"):
        t_media = safe_sb_target(rules_cfg.get("target_media"), "PROXY")
        route_rules.append({
            "domain_suffix": [
                "youtube.com", "googlevideo.com", "netflix.com", "nflxvideo.net", "spotify.com"
            ],
            "outbound": t_media
        })

    # 8. Developer
    if rules_cfg.get("proxy_dev"):
        t_dev = safe_sb_target(rules_cfg.get("target_dev"), "PROXY")
        route_rules.append({
            "domain_suffix": [
                "github.com", "githubusercontent.com", "docker.com", "docker.io", "huggingface.co"
            ],
            "outbound": t_dev
        })

    # 9. Game platforms
    if rules_cfg.get("direct_games"):
        t_games = safe_sb_target(rules_cfg.get("target_games"), "direct")
        route_rules.append({
            "domain_suffix": [
                "steamserver.net", "steamcontent.com", "epicgames.com"
            ],
            "outbound": t_games
        })

    # 9.5 Microsoft & Apple System Update Direct (防偷跑节点珍贵流量)
    route_rules.append({
        "domain_suffix": [
            "windowsupdate.com", "update.microsoft.com", "msftconnecttest.com",
            "apple.com", "aaplimg.com", "mzstatic.com", "icloud-content.com"
        ],
        "outbound": "direct"
    })

    # 10. China Direct (Geosite:cn + GeoIP:CN 强制直连)
    if rules_cfg.get("direct_cn", True):
        route_rules.append({
            "geosite": ["cn"],
            "domain_suffix": [
                ".cn", "baidu.com", "qq.com", "163.com", "aliyun.com", "taobao.com", "jd.com", "bilibili.com",
                "zhihu.com", "weibo.com", "sina.com.cn", "sohu.com", "douyin.com", "xiaohongshu.com"
            ],
            "outbound": "direct"
        })
        route_rules.append({
            "geoip": ["cn", "private"],
            "outbound": "direct"
        })

    final_match = rules_cfg.get("final_match") or "PROXY"
    if final_match in ["DIRECT", "direct"]:
        final_outbound = "direct"
    elif final_match in valid_sb_tags:
        final_outbound = final_match
    else:
        final_outbound = "PROXY"

    split_dns_enabled = rules_cfg.get("split_dns", True)
    if split_dns_enabled:
        dns_config = {
            "servers": [
                {
                    "tag": "dns-remote",
                    "address": "https://1.1.1.1/dns-query",
                    "address_resolver": "dns-direct",
                    "strategy": "prefer_ipv4",
                    "detour": "PROXY"
                },
                {
                    "tag": "dns-ai",
                    "address": "https://1.1.1.1/dns-query",
                    "address_resolver": "dns-direct",
                    "strategy": "prefer_ipv4",
                    "detour": "🤖 AI服务"
                },
                {
                    "tag": "dns-direct",
                    "address": "223.5.5.5",
                    "strategy": "prefer_ipv4",
                    "detour": "direct"
                },
                {
                    "tag": "dns-block",
                    "address": "rcode://success"
                }
            ],
            "rules": [
                {"outbound": "any", "server": "dns-direct"},
                {"clash_mode": "Global", "server": "dns-remote"},
                {"clash_mode": "Direct", "server": "dns-direct"},
                {"geosite": ["category-ads-all"], "server": "dns-block"},
                {"geosite": ["openai", "anthropic", "google-gemini"], "server": "dns-ai"},
                {"domain_suffix": ["chatgpt.com", "openai.com", "oaistatic.com", "oaiusercontent.com", "anthropic.com", "claude.ai", "gemini.google.com"], "server": "dns-ai"},
                {"geosite": ["cn"], "server": "dns-direct"},
                {"domain_suffix": [".cn", "baidu.com", "qq.com", "163.com", "aliyun.com", "taobao.com", "jd.com", "bilibili.com"], "server": "dns-direct"}
            ],
            "final": "dns-remote",
            "strategy": "prefer_ipv4"
        }
    else:
        dns_config = {
            "servers": [
                {"tag": "dns-remote", "type": "tcp", "server": "1.1.1.1", "detour": "PROXY"},
                {"tag": "dns-direct", "type": "udp", "server": "223.5.5.5", "detour": "direct"}
            ],
            "rules": [
                {"clash_mode": "Global", "server": "dns-remote"},
                {"clash_mode": "Direct", "server": "dns-direct"}
            ],
            "strategy": "prefer_ipv4"
        }

    return {
        "log": {"level": "info", "timestamp": True},
        "dns": dns_config,
        "inbounds": [
            {
                "type": "mixed",
                "tag": "mixed-in",
                "listen": "127.0.0.1",
                "listen_port": 2080
            },
            {
                "type": "tun",
                "tag": "tun-in",
                "interface_name": "tun0",
                "address": ["172.19.0.1/30", "fdfe:dcba:9876::1/126"],
                "auto_route": True,
                "strict_route": True,
                "stack": "system"
            }
        ],
        "outbounds": final_outbounds,
        "route": {
            "auto_detect_interface": True,
            "default_domain_resolver": "dns-direct",
            "final": final_outbound,
            "rules": route_rules
        }
    }

