"""Standalone RADIUS HA & radtest Prometheus exporter (zero-dep Python stdlib).

Runs periodic health probes against Primary and Secondary FreeRADIUS nodes via `radtest`
(if installed on the host) or lightweight UDP socket checks, and exposes Prometheus metrics
on :9812/metrics for Alertmanager & Grafana / Zabbix.
"""

from __future__ import annotations

import os
import shutil
import socket
import subprocess
import time
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Dict, List, Tuple


def probe_radius_node(host: str, port: int, user: str, password: str, secret: str, timeout: float = 2.0) -> Tuple[int, float]:
    """Return (is_up, latency_ms) using radtest if available, else UDP socket probe."""
    t0 = time.perf_counter()
    radtest_bin = shutil.which("radtest")
    if radtest_bin and user and secret:
        try:
            proc = subprocess.run(
                [radtest_bin, "-t", "pap", user, password, f"{host}:{port}", "0", secret],
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
            elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            # Either Access-Accept or Access-Reject proves the RADIUS daemon replied over UDP 1812
            replied = ("Access-Accept" in proc.stdout) or ("Access-Reject" in proc.stdout)
            return (1 if replied else 0), elapsed_ms
        except subprocess.TimeoutExpired:
            return 0, round(timeout * 1000.0, 2)

    # Fallback lightweight UDP reachability probe (no external binary required)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        # Send minimal RFC 2865 Status-Server (code=12) header packet
        pkt = bytes([12, 1, 0, 20]) + bytes(16)
        sock.sendto(pkt, (host, port))
        try:
            sock.recvfrom(512)
            up = 1
        except socket.timeout:
            up = 0
        except OSError:
            up = 0
    except OSError:
        up = 0
    finally:
        sock.close()
    return up, round((time.perf_counter() - t0) * 1000.0, 2)


def collect_metrics(targets: List[Dict[str, str]], user: str, password: str, secret: str) -> str:
    lines = [
        "# HELP freeradius_probe_up FreeRADIUS live probe status (1=up, 0=down)",
        "# TYPE freeradius_probe_up gauge",
        "# HELP freeradius_probe_latency_ms FreeRADIUS probe response latency in ms",
        "# TYPE freeradius_probe_latency_ms gauge",
    ]
    up_total = 0
    for t in targets:
        up, lat = probe_radius_node(t["host"], int(t["port"]), user, password, secret)
        up_total += up
        lines.append(f'freeradius_probe_up{{node="{t["name"]}",host="{t["host"]}"}} {up}')
        lines.append(f'freeradius_probe_latency_ms{{node="{t["name"]}",host="{t["host"]}"}} {lat}')
    lines.extend(
        [
            "# HELP freeradius_cluster_nodes_up Total healthy FreeRADIUS nodes",
            "# TYPE freeradius_cluster_nodes_up gauge",
            f"freeradius_cluster_nodes_up {up_total}",
        ]
    )
    return "\n".join(lines) + "\n"


def main() -> None:
    listen_port = int(os.environ.get("EXPORTER_PORT", "9812"))
    targets = [
        {"name": "radius-primary", "host": os.environ.get("PRIMARY_RADIUS_IP", "127.0.0.1"), "port": os.environ.get("PRIMARY_RADIUS_PORT", "1812")},
        {"name": "radius-secondary", "host": os.environ.get("SECONDARY_RADIUS_IP", "127.0.0.1"), "port": os.environ.get("SECONDARY_RADIUS_PORT", "11812")},
    ]
    user = os.environ.get("PROBE_USER", "healthcheck")
    password = os.environ.get("PROBE_PASSWORD", "healthcheck")
    secret = os.environ.get("RADIUS_SHARED_SECRET", "")

    class ExporterHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            if self.path == "/metrics":
                payload = collect_metrics(targets, user, password, secret).encode("utf-8")
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
                return
            self.send_response(HTTPStatus.NOT_FOUND)
            self.end_headers()

    srv = ThreadingHTTPServer(("0.0.0.0", listen_port), ExporterHandler)
    print(f"FreeRADIUS HA Exporter listening on :{listen_port}/metrics")
    srv.serve_forever()


if __name__ == "__main__":
    main()
