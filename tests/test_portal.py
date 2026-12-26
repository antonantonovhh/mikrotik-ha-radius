"""Unit & live HTTP integration tests for MikroTik HA RADIUS Web Admin Portal."""

from __future__ import annotations

import json
import os
import sys
import threading
import unittest
import urllib.error
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "web"))
sys.path.insert(0, os.path.join(ROOT, "monitoring"))

from radius_core import RadiusPortalStore, hash_password, verify_password  # noqa: E402
from server import create_server  # noqa: E402
import radius_exporter  # noqa: E402


class TestRadiusCore(unittest.TestCase):
    def setUp(self) -> None:
        self.store = RadiusPortalStore(db_path=":memory:")

    def tearDown(self) -> None:
        self.store.close()

    def test_password_hashing_and_verification(self) -> None:
        digest = hash_password("StrongPass!2026")
        self.assertTrue(digest.startswith("pbkdf2_sha256$120000$"))
        self.assertTrue(verify_password("StrongPass!2026", digest))
        self.assertFalse(verify_password("WrongPass!2026", digest))
        with self.assertRaises(ValueError):
            hash_password("123")

    def test_user_lifecycle_and_instant_revocation(self) -> None:
        created = self.store.create_user("sergey.ops", "Secret!2026", "write", "Sergey NetOps")
        self.assertEqual(created["username"], "sergey.ops")
        self.assertEqual(created["role"], "write")
        self.assertEqual(created["groupname"], "net-write")

        ok = self.store.simulate_radtest("sergey.ops", "Secret!2026", "10.255.1.11")
        self.assertTrue(ok["ok"])
        self.assertEqual(ok["reply"], "Access-Accept")
        self.assertEqual(ok["mikrotik_group"], "write")
        self.assertEqual(ok["radius_node"], "radius-primary")

        # Instant centralized revocation
        revoked = self.store.revoke_user("sergey.ops")
        self.assertEqual(revoked["is_active"], 0)
        denied = self.store.simulate_radtest("sergey.ops", "Secret!2026", "10.255.1.11")
        self.assertFalse(denied["ok"])
        self.assertEqual(denied["reply"], "Access-Reject")
        self.assertIn("revoked", denied["reason"].lower())

        # Restore access
        restored = self.store.restore_user("sergey.ops")
        self.assertEqual(restored["is_active"], 1)
        ok_again = self.store.simulate_radtest("sergey.ops", "Secret!2026", "10.255.1.11")
        self.assertTrue(ok_again["ok"])

    def test_ha_failover_primary_to_secondary_to_breakglass(self) -> None:
        # Take Primary down -> Secondary handles authentication
        self.store.set_node_status("radius-primary", False)
        res_sec = self.store.simulate_radtest("anton.admin", "NetOps!2026", "10.255.0.1")
        self.assertTrue(res_sec["ok"])
        self.assertEqual(res_sec["radius_node"], "radius-secondary")
        self.assertEqual(res_sec["mikrotik_group"], "full")
        self.assertGreaterEqual(res_sec["latency_ms"], 2000)

        # Take Secondary down too -> normal RADIUS user gets timeout, Break-Glass succeeds!
        self.store.set_node_status("radius-secondary", False)
        res_timeout = self.store.simulate_radtest("anton.admin", "NetOps!2026", "10.255.0.1")
        self.assertFalse(res_timeout["ok"])
        self.assertEqual(res_timeout["reply"], "RADIUS-Timeout")

        res_bg = self.store.simulate_radtest("breakglass-ops", "Emergency!MikroTik#2026", "10.255.0.1")
        self.assertTrue(res_bg["ok"])
        self.assertEqual(res_bg["reply"], "Access-Accept-Fallback")
        self.assertEqual(res_bg["radius_node"], "local-fallback")
        self.assertEqual(res_bg["mikrotik_group"], "full")

    def test_mikrotik_config_generator_v7_and_v6_ospf(self) -> None:
        nas_v7 = self.store.add_nas("10.255.9.1", "test-v7", "v7", "0.0.0.0", "10.255.9.1", "wg-hq", "bridge-lan", "Samara")
        cfg_v7 = self.store.generate_mikrotik_config(nas_v7["id"])
        self.assertIn("/routing ospf instance add name=ospf-v2 version=2 router-id=10.255.9.1", cfg_v7)
        self.assertIn("type=ptp", cfg_v7)
        self.assertIn("passive=yes", cfg_v7)
        self.assertIn("HA-RADIUS-Primary", cfg_v7)
        self.assertIn("HA-RADIUS-Secondary", cfg_v7)
        self.assertIn("breakglass-ops", cfg_v7)

        nas_v6 = self.store.add_nas("10.255.9.2", "test-v6", "v6", "0.0.0.0", "10.255.9.2", "gre-hq", "bridge-lan", "Ekb")
        cfg_v6 = self.store.generate_mikrotik_config(nas_v6["id"])
        self.assertIn("/routing ospf instance set default router-id=10.255.9.2", cfg_v6)
        self.assertIn("network-type=point-to-point", cfg_v6)

    def test_prometheus_metrics_format(self) -> None:
        metrics = self.store.render_prometheus_metrics()
        self.assertIn('radius_node_up{node="radius-primary",role="primary"', metrics)
        self.assertIn("radius_cluster_nodes_up 2", metrics)
        self.assertIn('radius_admin_users_total{status="active"}', metrics)
        self.assertIn('radius_auth_events_total{reply="Access-Accept"}', metrics)


class TestPortalHttpApi(unittest.TestCase):
    def setUp(self) -> None:
        os.environ["SILENT_HTTP_LOGS"] = "1"
        self.store = RadiusPortalStore(db_path=":memory:")
        self.httpd, _ = create_server(
            host="127.0.0.1",
            port=0,
            store=self.store,
            admin_token="test-secret-token",
            require_auth=True,
        )
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()
        self.store.close()

    def _req(self, method: str, path: str, body=None, auth: bool = True):
        data = json.dumps(body).encode("utf-8") if body is not None else None
        headers = {"Content-Type": "application/json"}
        if auth:
            headers["Authorization"] = "Bearer test-secret-token"
        req = urllib.request.Request(f"http://127.0.0.1:{self.port}{path}", data=data, headers=headers, method=method)
        with urllib.request.urlopen(req, timeout=5) as resp:
            raw = resp.read().decode("utf-8")
            ct = resp.headers.get("Content-Type", "")
            return resp.status, (json.loads(raw) if "json" in ct else raw)

    def test_health_metrics_and_auth_enforcement(self) -> None:
        code, health = self._req("GET", "/health", auth=False)
        self.assertEqual(code, 200)
        self.assertEqual(health["status"], "ok")

        code, metrics = self._req("GET", "/metrics", auth=False)
        self.assertEqual(code, 200)
        self.assertIn("radius_cluster_nodes_up 2", metrics)

        # Mutating POST without Bearer token must be rejected with 401
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            self._req("POST", "/api/users", {"username": "unauth", "password": "Password123", "role": "read"}, auth=False)
        self.assertEqual(ctx.exception.code, 401)

        # Authenticated POST succeeds
        code, res = self._req("POST", "/api/users", {"username": "api.user", "password": "Password123", "role": "read"}, auth=True)
        self.assertEqual(code, 201)
        self.assertEqual(res["user"]["username"], "api.user")

        code, rt = self._req("POST", "/api/radtest", {"username": "api.user", "password": "Password123", "nas_ip": "10.255.0.1"}, auth=True)
        self.assertEqual(code, 200)
        self.assertTrue(rt["ok"])

    def test_exporter_metrics_collection(self) -> None:
        out = radius_exporter.collect_metrics(
            [{"name": "radius-test", "host": "127.0.0.1", "port": "1"}],
            user="",
            password="",
            secret="",
        )
        self.assertIn('freeradius_probe_up{node="radius-test",host="127.0.0.1"}', out)
        self.assertIn("freeradius_cluster_nodes_up", out)


if __name__ == "__main__":
    unittest.main()
