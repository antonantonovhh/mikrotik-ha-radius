"""Zero-dependency HTTP server for MikroTik HA RADIUS Web Admin Portal + Prometheus /metrics."""

from __future__ import annotations

import json
import os
import re
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, Optional, Tuple
from urllib.parse import urlparse

from radius_core import RadiusPortalStore

STATIC_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static")


def create_server(
    host: str = "0.0.0.0",
    port: int = 8090,
    store: Optional[RadiusPortalStore] = None,
    admin_token: Optional[str] = None,
    require_auth: bool = False,
) -> Tuple[ThreadingHTTPServer, RadiusPortalStore]:
    portal_store = store or RadiusPortalStore(
        db_path=os.environ.get("PORTAL_DB_PATH", os.path.join(os.path.dirname(__file__), "radius_portal.db")),
        primary_ip=os.environ.get("PRIMARY_RADIUS_IP", "10.255.0.10"),
        secondary_ip=os.environ.get("SECONDARY_RADIUS_IP", "10.255.0.11"),
        shared_secret=os.environ.get("RADIUS_SHARED_SECRET", "CHANGE_ME_RADIUS_SECRET"),
    )
    expected_token = admin_token if admin_token is not None else os.environ.get("ADMIN_API_TOKEN", "")
    auth_enforced = require_auth or os.environ.get("REQUIRE_AUTH", "0") == "1"

    class PortalHandler(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: Any) -> None:
            if os.environ.get("SILENT_HTTP_LOGS") != "1":
                super().log_message(fmt, *args)

        def _send_json(self, code: int, payload: Any) -> None:
            raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(raw)

        def _send_text(self, code: int, text: str, content_type: str = "text/plain; charset=utf-8") -> None:
            raw = text.encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _read_json_body(self) -> Dict[str, Any]:
            length = int(self.headers.get("Content-Length", "0") or "0")
            if length <= 0:
                return {}
            if length > 262_144:
                raise ValueError("Payload too large")
            raw = self.rfile.read(length)
            data = json.loads(raw.decode("utf-8"))
            if not isinstance(data, dict):
                raise ValueError("JSON body must be an object")
            return data

        def _check_write_auth(self) -> bool:
            if not auth_enforced:
                return True
            hdr = self.headers.get("Authorization", "")
            if hdr == f"Bearer {expected_token}" and expected_token:
                return True
            self._send_json(HTTPStatus.UNAUTHORIZED, {"error": "Missing or invalid Bearer token"})
            return False

        def do_GET(self) -> None:  # noqa: N802
            path = urlparse(self.path).path
            try:
                if path in ("/", "/index.html"):
                    index_path = os.path.join(STATIC_DIR, "index.html")
                    with open(index_path, "r", encoding="utf-8") as fp:
                        self._send_text(HTTPStatus.OK, fp.read(), "text/html; charset=utf-8")
                    return

                if path == "/health":
                    s = portal_store.summary()
                    self._send_json(HTTPStatus.OK, {"status": "ok", "cluster_state": s["cluster_state"], "nodes_up": s["nodes_up"]})
                    return

                if path == "/metrics":
                    self._send_text(
                        HTTPStatus.OK,
                        portal_store.render_prometheus_metrics(),
                        "text/plain; version=0.0.4; charset=utf-8",
                    )
                    return

                if path == "/api/summary":
                    self._send_json(HTTPStatus.OK, portal_store.summary())
                    return

                if path == "/api/users":
                    self._send_json(HTTPStatus.OK, {"users": portal_store.list_users()})
                    return

                if path == "/api/nas":
                    self._send_json(HTTPStatus.OK, {"nas": portal_store.list_nas()})
                    return

                m_cfg = re.fullmatch(r"/api/nas/(\d+)/config", path)
                if m_cfg:
                    cfg = portal_store.generate_mikrotik_config(int(m_cfg.group(1)))
                    self._send_json(HTTPStatus.OK, {"nas_id": int(m_cfg.group(1)), "config": cfg})
                    return

                if path == "/api/logs":
                    self._send_json(HTTPStatus.OK, {"logs": portal_store.list_auth_logs()})
                    return

                if path == "/api/audit":
                    self._send_json(HTTPStatus.OK, {"audit": portal_store.list_audit_logs()})
                    return

                self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})
            except KeyError as exc:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": str(exc)})
            except Exception as exc:
                self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": str(exc)})

        def do_POST(self) -> None:  # noqa: N802
            path = urlparse(self.path).path
            if not self._check_write_auth():
                return
            try:
                body = self._read_json_body()

                if path == "/api/users":
                    user = portal_store.create_user(
                        username=str(body.get("username", "")),
                        password=str(body.get("password", "")),
                        role=str(body.get("role", "read")),
                        full_name=str(body.get("full_name", "")),
                    )
                    self._send_json(HTTPStatus.CREATED, {"user": user})
                    return

                m_rev = re.fullmatch(r"/api/users/([a-zA-Z0-9._-]+)/revoke", path)
                if m_rev:
                    user = portal_store.revoke_user(m_rev.group(1))
                    self._send_json(HTTPStatus.OK, {"user": user})
                    return

                m_res = re.fullmatch(r"/api/users/([a-zA-Z0-9._-]+)/restore", path)
                if m_res:
                    user = portal_store.restore_user(m_res.group(1))
                    self._send_json(HTTPStatus.OK, {"user": user})
                    return

                m_role = re.fullmatch(r"/api/users/([a-zA-Z0-9._-]+)/role", path)
                if m_role:
                    user = portal_store.change_user_role(m_role.group(1), str(body.get("role", "")))
                    self._send_json(HTTPStatus.OK, {"user": user})
                    return

                if path == "/api/nas":
                    nas = portal_store.add_nas(
                        nasname=str(body.get("nasname", "")),
                        shortname=str(body.get("shortname", "")),
                        routeros_version=str(body.get("routeros_version", "v7")),
                        ospf_area=str(body.get("ospf_area", "0.0.0.0")),
                        loopback_ip=str(body.get("loopback_ip", "")),
                        tunnel_if=str(body.get("tunnel_if", "wg-hq")),
                        lan_if=str(body.get("lan_if", "bridge-lan")),
                        site=str(body.get("site", "branch")),
                        description=str(body.get("description", "")),
                    )
                    self._send_json(HTTPStatus.CREATED, {"nas": nas})
                    return

                if path == "/api/ha/toggle":
                    node = portal_store.set_node_status(
                        node_id=str(body.get("node_id", "")),
                        is_up=bool(body.get("is_up", True)),
                    )
                    self._send_json(HTTPStatus.OK, {"node": node})
                    return

                if path == "/api/radtest":
                    res = portal_store.simulate_radtest(
                        username=str(body.get("username", "")),
                        password=str(body.get("password", "")),
                        nas_ip=str(body.get("nas_ip", "10.255.0.1")),
                    )
                    self._send_json(HTTPStatus.OK, res)
                    return

                self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})
            except ValueError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            except KeyError as exc:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": str(exc)})
            except Exception as exc:
                self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": str(exc)})

    httpd = ThreadingHTTPServer((host, port), PortalHandler)
    return httpd, portal_store


def main() -> None:
    host = os.environ.get("PORTAL_HOST", "0.0.0.0")
    port = int(os.environ.get("PORTAL_PORT", "8090"))
    httpd, _ = create_server(host=host, port=port)
    print(f"MikroTik HA RADIUS Web Portal listening on http://{host}:{port}")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()


if __name__ == "__main__":
    main()
