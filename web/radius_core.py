"""Core HA FreeRADIUS + MikroTik Fleet management engine (zero-dep Python stdlib).

Supports:
- Administrator account lifecycle (create, role change, instant revoke/restore, password reset)
- PBKDF2-SHA256 salted password hashing (never stores or logs plaintext passwords)
- MikroTik VSA attribute mapping (Mikrotik-Group := full | write | read)
- MikroTik NAS fleet inventory with RouterOS v6/v7 + OSPF Area 0 + Break-Glass config generator
- HA cluster failover & radtest simulation (Primary -> Secondary -> Local Break-Glass Fallback)
- Authentication accounting log (radpostauth), admin audit log, and Prometheus /metrics output
"""

from __future__ import annotations

import hashlib
import hmac
import os
import secrets
import sqlite3
import threading
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

VALID_ROLES = ("full", "write", "read")
VALID_ROS_VERSIONS = ("v7", "v6")

ROLE_TO_GROUP = {
    "full": "net-full",
    "write": "net-write",
    "read": "net-read",
}


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def hash_password(password: str, salt: Optional[str] = None) -> str:
    if not password or len(password) < 6:
        raise ValueError("Password must be at least 6 characters long")
    salt_hex = salt or secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt_hex.encode("utf-8"), 120_000)
    return f"pbkdf2_sha256$120000${salt_hex}${dk.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        scheme, iters_str, salt_hex, digest_hex = stored.split("$", 3)
        if scheme != "pbkdf2_sha256":
            return False
        dk = hashlib.pbkdf2_hmac(
            "sha256",
            password.encode("utf-8"),
            salt_hex.encode("utf-8"),
            int(iters_str),
        )
        return hmac.compare_digest(dk.hex(), digest_hex)
    except Exception:
        return False


class RadiusPortalStore:
    """Thread-safe SQLite store mirroring FreeRADIUS rlm_sql tables."""

    def __init__(
        self,
        db_path: str = ":memory:",
        primary_ip: str = "10.255.0.10",
        secondary_ip: str = "10.255.0.11",
        shared_secret: str = "CHANGE_ME_RADIUS_SECRET",
        breakglass_user: str = "breakglass-ops",
        breakglass_pass: str = "Emergency!MikroTik#2026",
    ) -> None:
        self.db_path = db_path
        self.primary_ip = primary_ip
        self.secondary_ip = secondary_ip
        self.shared_secret = shared_secret
        self.breakglass_user = breakglass_user
        self._breakglass_hash = hash_password(breakglass_pass)
        self._lock = threading.RLock()
        if db_path != ":memory:":
            parent = os.path.dirname(os.path.abspath(db_path))
            if parent:
                os.makedirs(parent, exist_ok=True)
        self._conn = sqlite3.connect(db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()
        self._seed_defaults()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def _init_schema(self) -> None:
        with self._lock, self._conn:
            self._conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS radcheck (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT NOT NULL UNIQUE,
                    password_hash TEXT NOT NULL,
                    full_name TEXT NOT NULL DEFAULT '',
                    role TEXT NOT NULL DEFAULT 'read',
                    groupname TEXT NOT NULL DEFAULT 'net-read',
                    is_active INTEGER NOT NULL DEFAULT 1,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    revoked_at TEXT
                );

                CREATE TABLE IF NOT EXISTS nas (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    nasname TEXT NOT NULL UNIQUE,
                    shortname TEXT NOT NULL,
                    routeros_version TEXT NOT NULL DEFAULT 'v7',
                    ospf_area TEXT NOT NULL DEFAULT '0.0.0.0',
                    loopback_ip TEXT NOT NULL DEFAULT '',
                    tunnel_if TEXT NOT NULL DEFAULT 'wg-hq',
                    lan_if TEXT NOT NULL DEFAULT 'bridge-lan',
                    site TEXT NOT NULL DEFAULT 'branch',
                    status TEXT NOT NULL DEFAULT 'online',
                    description TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS ha_nodes (
                    node_id TEXT PRIMARY KEY,
                    role TEXT NOT NULL,
                    ip_address TEXT NOT NULL,
                    port INTEGER NOT NULL DEFAULT 1812,
                    is_up INTEGER NOT NULL DEFAULT 1,
                    latency_ms INTEGER NOT NULL DEFAULT 9,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS radpostauth (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT NOT NULL,
                    nas_ip TEXT NOT NULL,
                    nas_name TEXT NOT NULL,
                    reply TEXT NOT NULL,
                    mikrotik_group TEXT NOT NULL DEFAULT '',
                    radius_node TEXT NOT NULL,
                    latency_ms INTEGER NOT NULL DEFAULT 0,
                    reason TEXT NOT NULL DEFAULT '',
                    authdate TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS audit_log (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    actor TEXT NOT NULL DEFAULT 'portal-admin',
                    action TEXT NOT NULL,
                    target TEXT NOT NULL,
                    details TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL
                );
                """
            )

    def _seed_defaults(self) -> None:
        now = utc_now_iso()
        with self._lock, self._conn:
            if self._conn.execute("SELECT COUNT(*) FROM ha_nodes").fetchone()[0] == 0:
                self._conn.executemany(
                    "INSERT INTO ha_nodes (node_id, role, ip_address, port, is_up, latency_ms, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
                    [
                        ("radius-primary", "primary", self.primary_ip, 1812, 1, 8, now),
                        ("radius-secondary", "secondary", self.secondary_ip, 1812, 1, 14, now),
                    ],
                )

            if self._conn.execute("SELECT COUNT(*) FROM radcheck").fetchone()[0] == 0:
                seed_users = [
                    ("anton.admin", "NetOps!2026", "Антон Антонов (Lead NetOps)", "full", 1),
                    ("ivan.l2", "MikroTik#2026", "Иван Петров (L2 Инженер)", "write", 1),
                    ("elena.noc", "Monitor#2026", "Елена Смирнова (NOC Дежурный)", "read", 1),
                    ("former.contractor", "OldPass#2025", "Бывший подрядчик (отозван)", "write", 0),
                ]
                for uname, pwd, fname, role, active in seed_users:
                    self._conn.execute(
                        """
                        INSERT INTO radcheck (username, password_hash, full_name, role, groupname, is_active, created_at, updated_at, revoked_at)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            uname,
                            hash_password(pwd),
                            fname,
                            role,
                            ROLE_TO_GROUP[role],
                            active,
                            now,
                            now,
                            None if active else now,
                        ),
                    )

            if self._conn.execute("SELECT COUNT(*) FROM nas").fetchone()[0] == 0:
                seed_nas = [
                    ("10.255.0.1", "core-hq-ccr2116", "v7", "0.0.0.0", "10.255.0.1", "wg-backbone", "bridge-mgmt", "HQ-DC1", "online", "Ядро ЦОД Москва (OSPF ABR + RadSec)"),
                    ("10.255.0.2", "core-dr-ccr2004", "v7", "0.0.0.0", "10.255.0.2", "wg-backbone", "bridge-mgmt", "HQ-DC2", "online", "Резервное ядро ЦОД-2"),
                    ("10.255.1.11", "br-samara-01", "v7", "0.0.0.0", "10.255.1.11", "wg-hq", "bridge-lan", "Самара", "online", "Филиал Самара (RB5009, OSPF PtP)"),
                    ("10.255.1.12", "br-kazan-01", "v7", "0.0.0.0", "10.255.1.12", "wg-hq", "bridge-lan", "Казань", "online", "Филиал Казань (hEX S, OSPF PtP)"),
                    ("10.255.1.24", "br-ekb-warehouse", "v6", "0.0.0.0", "10.255.1.24", "gre-hq", "bridge-lan", "Екатеринбург", "online", "Склад ЕКБ (RouterOS v6 legacy GRE)"),
                    ("10.255.1.88", "br-nsk-retail", "v7", "0.0.0.0", "10.255.1.88", "wg-hq", "bridge-lan", "Новосибирск", "online", "Точка продаж Новосибирск (1 из 100+)"),
                ]
                for row in seed_nas:
                    self._conn.execute(
                        """
                        INSERT INTO nas (nasname, shortname, routeros_version, ospf_area, loopback_ip, tunnel_if, lan_if, site, status, description, created_at)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (*row, now),
                    )

            if self._conn.execute("SELECT COUNT(*) FROM radpostauth").fetchone()[0] == 0:
                seed_logs = [
                    ("anton.admin", "10.255.0.1", "core-hq-ccr2116", "Access-Accept", "full", "radius-primary", 8, "OK (Mikrotik-Group:=full)", now),
                    ("elena.noc", "10.255.1.11", "br-samara-01", "Access-Accept", "read", "radius-primary", 10, "OK (Mikrotik-Group:=read)", now),
                    ("former.contractor", "10.255.1.24", "br-ekb-warehouse", "Access-Reject", "", "radius-primary", 7, "Account revoked centrally", now),
                ]
                self._conn.executemany(
                    """
                    INSERT INTO radpostauth (username, nas_ip, nas_name, reply, mikrotik_group, radius_node, latency_ms, reason, authdate)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    seed_logs,
                )

            if self._conn.execute("SELECT COUNT(*) FROM audit_log").fetchone()[0] == 0:
                self._conn.execute(
                    "INSERT INTO audit_log (actor, action, target, details, created_at) VALUES (?, ?, ?, ?, ?)",
                    ("system", "BOOTSTRAP", "cluster", "Initialized HA FreeRADIUS + MikroTik fleet demo data", now),
                )

    def _record_audit(self, actor: str, action: str, target: str, details: str) -> None:
        self._conn.execute(
            "INSERT INTO audit_log (actor, action, target, details, created_at) VALUES (?, ?, ?, ?, ?)",
            (actor, action, target, details, utc_now_iso()),
        )

    # ---------------- Admin Users ----------------

    def list_users(self) -> List[Dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT id, username, full_name, role, groupname, is_active, created_at, updated_at, revoked_at FROM radcheck ORDER BY is_active DESC, username ASC"
            ).fetchall()
            return [dict(r) for r in rows]

    def create_user(
        self,
        username: str,
        password: str,
        role: str,
        full_name: str = "",
        actor: str = "portal-admin",
    ) -> Dict[str, Any]:
        uname = username.strip().lower()
        if not uname or len(uname) < 3 or any(ch not in "abcdefghijklmnopqrstuvwxyz0123456789._-" for ch in uname):
            raise ValueError("Username must be >=3 chars (a-z, 0-9, ., _, -)")
        if role not in VALID_ROLES:
            raise ValueError(f"Role must be one of: {', '.join(VALID_ROLES)}")
        pwd_hash = hash_password(password)
        now = utc_now_iso()
        with self._lock, self._conn:
            try:
                cur = self._conn.execute(
                    """
                    INSERT INTO radcheck (username, password_hash, full_name, role, groupname, is_active, created_at, updated_at)
                    VALUES (?, ?, ?, ?, ?, 1, ?, ?)
                    """,
                    (uname, pwd_hash, full_name.strip() or uname, role, ROLE_TO_GROUP[role], now, now),
                )
            except sqlite3.IntegrityError as exc:
                raise ValueError(f"User '{uname}' already exists") from exc
            self._record_audit(actor, "USER_CREATE", uname, f"Mikrotik-Group:={role}")
            row = self._conn.execute(
                "SELECT id, username, full_name, role, groupname, is_active, created_at, updated_at, revoked_at FROM radcheck WHERE id = ?",
                (cur.lastrowid,),
            ).fetchone()
            return dict(row)

    def revoke_user(self, username: str, actor: str = "portal-admin") -> Dict[str, Any]:
        uname = username.strip().lower()
        now = utc_now_iso()
        with self._lock, self._conn:
            cur = self._conn.execute(
                "UPDATE radcheck SET is_active = 0, updated_at = ?, revoked_at = ? WHERE username = ?",
                (now, now, uname),
            )
            if cur.rowcount == 0:
                raise KeyError(f"User '{uname}' not found")
            self._record_audit(actor, "USER_REVOKE", uname, "Immediate access revocation across all NAS")
            row = self._conn.execute(
                "SELECT id, username, full_name, role, groupname, is_active, created_at, updated_at, revoked_at FROM radcheck WHERE username = ?",
                (uname,),
            ).fetchone()
            return dict(row)

    def restore_user(self, username: str, actor: str = "portal-admin") -> Dict[str, Any]:
        uname = username.strip().lower()
        now = utc_now_iso()
        with self._lock, self._conn:
            cur = self._conn.execute(
                "UPDATE radcheck SET is_active = 1, updated_at = ?, revoked_at = NULL WHERE username = ?",
                (now, uname),
            )
            if cur.rowcount == 0:
                raise KeyError(f"User '{uname}' not found")
            self._record_audit(actor, "USER_RESTORE", uname, "Restored active RADIUS access")
            row = self._conn.execute(
                "SELECT id, username, full_name, role, groupname, is_active, created_at, updated_at, revoked_at FROM radcheck WHERE username = ?",
                (uname,),
            ).fetchone()
            return dict(row)

    def change_user_role(self, username: str, role: str, actor: str = "portal-admin") -> Dict[str, Any]:
        if role not in VALID_ROLES:
            raise ValueError(f"Role must be one of: {', '.join(VALID_ROLES)}")
        uname = username.strip().lower()
        now = utc_now_iso()
        with self._lock, self._conn:
            cur = self._conn.execute(
                "UPDATE radcheck SET role = ?, groupname = ?, updated_at = ? WHERE username = ?",
                (role, ROLE_TO_GROUP[role], now, uname),
            )
            if cur.rowcount == 0:
                raise KeyError(f"User '{uname}' not found")
            self._record_audit(actor, "USER_ROLE_CHANGE", uname, f"Mikrotik-Group:={role}")
            row = self._conn.execute(
                "SELECT id, username, full_name, role, groupname, is_active, created_at, updated_at, revoked_at FROM radcheck WHERE username = ?",
                (uname,),
            ).fetchone()
            return dict(row)

    # ---------------- MikroTik NAS Fleet ----------------

    def list_nas(self) -> List[Dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute("SELECT * FROM nas ORDER BY site ASC, shortname ASC").fetchall()
            return [dict(r) for r in rows]

    def add_nas(
        self,
        nasname: str,
        shortname: str,
        routeros_version: str = "v7",
        ospf_area: str = "0.0.0.0",
        loopback_ip: str = "",
        tunnel_if: str = "wg-hq",
        lan_if: str = "bridge-lan",
        site: str = "branch",
        description: str = "",
        actor: str = "portal-admin",
    ) -> Dict[str, Any]:
        ip = nasname.strip()
        name = shortname.strip()
        if not ip or not name:
            raise ValueError("nasname (management IP) and shortname are required")
        if routeros_version not in VALID_ROS_VERSIONS:
            raise ValueError("routeros_version must be 'v7' or 'v6'")
        lo_ip = loopback_ip.strip() or ip
        now = utc_now_iso()
        with self._lock, self._conn:
            try:
                cur = self._conn.execute(
                    """
                    INSERT INTO nas (nasname, shortname, routeros_version, ospf_area, loopback_ip, tunnel_if, lan_if, site, status, description, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'online', ?, ?)
                    """,
                    (ip, name, routeros_version, ospf_area.strip() or "0.0.0.0", lo_ip, tunnel_if.strip() or "wg-hq", lan_if.strip() or "bridge-lan", site.strip() or "branch", description.strip(), now),
                )
            except sqlite3.IntegrityError as exc:
                raise ValueError(f"NAS '{ip}' already exists") from exc
            self._record_audit(actor, "NAS_ADD", name, f"IP={ip}, RouterOS={routeros_version}, OSPF={ospf_area}")
            row = self._conn.execute("SELECT * FROM nas WHERE id = ?", (cur.lastrowid,)).fetchone()
            return dict(row)

    def get_nas(self, nas_id: int) -> Dict[str, Any]:
        with self._lock:
            row = self._conn.execute("SELECT * FROM nas WHERE id = ?", (nas_id,)).fetchone()
            if not row:
                raise KeyError(f"NAS id={nas_id} not found")
            return dict(row)

    def generate_mikrotik_config(self, nas_id: int) -> str:
        nas = self.get_nas(nas_id)
        ver = nas["routeros_version"]
        lo = nas["loopback_ip"] or nas["nasname"]
        area = nas["ospf_area"] or "0.0.0.0"
        tun = nas["tunnel_if"] or "wg-hq"
        lan = nas["lan_if"] or "bridge-lan"
        secret_placeholder = "<RADIUS_SHARED_SECRET>"

        lines = [
            f"# =====================================================================",
            f"# MikroTik HA RADIUS + Break-Glass + OSPF Config ({ver.upper()})",
            f"# Host: {nas['shortname']} ({nas['nasname']}) | Site: {nas['site']}",
            f"# Generated: {utc_now_iso()}",
            f"# =====================================================================",
            "",
            "# 1. Pre-flight backup (run before changes)",
            f"/export file=pre-radius-backup-{nas['shortname']}",
            "",
            "# 2. Emergency Local Break-Glass Admin (local fallback if BOTH RADIUS nodes are unreachable)",
            f"/user add name={self.breakglass_user} group=full password=\"<STRONG_VAULT_PASSWORD>\" comment=\"Emergency Break-Glass Fallback\"",
            "",
            "# 3. HA RADIUS Servers (Primary + Secondary over management VPN)",
            f"/radius add service=login address={self.primary_ip} secret=\"{secret_placeholder}\" timeout=2000ms src-address={lo} comment=\"HA-RADIUS-Primary\"",
            f"/radius add service=login address={self.secondary_ip} secret=\"{secret_placeholder}\" timeout=2000ms src-address={lo} comment=\"HA-RADIUS-Secondary\"",
            "/user aaa set use-radius=yes default-group=read accounting=yes",
            "",
            "# 4. Centralized Authentication Syslog",
            f"/system logging action add name=syslog-sec target=remote remote={self.primary_ip} remote-port=514",
            "/system logging add topics=system,account,info action=syslog-sec",
            "",
            f"# 5. OSPF Dynamic Routing ({ver.upper()} · Area {area} · Loopback RID {lo})",
        ]

        if ver == "v7":
            lines.extend(
                [
                    "/interface bridge add name=lo0 comment=\"OSPF Loopback\"",
                    f"/ip address add address={lo}/32 interface=lo0",
                    f"/routing ospf instance add name=ospf-v2 version=2 router-id={lo}",
                    f"/routing ospf area add name=backbone instance=ospf-v2 area-id={area}",
                    f"/routing ospf interface-template add area=backbone interfaces=lo0 passive=yes",
                    f"/routing ospf interface-template add area=backbone interfaces={tun} type=ptp cost=10 auth=md5 auth-key=\"<OSPF_MD5_KEY>\"",
                    f"/routing ospf interface-template add area=backbone interfaces={lan} passive=yes",
                    "# Verify: /routing/ospf/neighbor/print  (expected state: Full)",
                ]
            )
        else:
            lines.extend(
                [
                    "/interface bridge add name=lo0 comment=\"OSPF Loopback\"",
                    f"/ip address add address={lo}/32 interface=lo0",
                    f"/routing ospf instance set default router-id={lo}",
                    f"/routing ospf network add network={lo}/32 area=backbone",
                    f"/routing ospf interface add interface={tun} network-type=point-to-point cost=10 authentication=md5 authentication-key=\"<OSPF_MD5_KEY>\"",
                    f"/routing ospf interface add interface={lan} passive=yes",
                    "# Verify: /routing ospf neighbor print  (expected state: Full)",
                ]
            )
        return "\n".join(lines) + "\n"

    # ---------------- HA Nodes & Live radtest Failover ----------------

    def get_ha_nodes(self) -> List[Dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute("SELECT * FROM ha_nodes ORDER BY role ASC").fetchall()
            return [dict(r) for r in rows]

    def set_node_status(self, node_id: str, is_up: bool, actor: str = "portal-admin") -> Dict[str, Any]:
        now = utc_now_iso()
        with self._lock, self._conn:
            cur = self._conn.execute(
                "UPDATE ha_nodes SET is_up = ?, updated_at = ? WHERE node_id = ?",
                (1 if is_up else 0, now, node_id),
            )
            if cur.rowcount == 0:
                raise KeyError(f"Node '{node_id}' not found")
            self._record_audit(actor, "HA_NODE_TOGGLE", node_id, f"state={'UP' if is_up else 'DOWN'}")
            row = self._conn.execute("SELECT * FROM ha_nodes WHERE node_id = ?", (node_id,)).fetchone()
            return dict(row)

    def simulate_radtest(self, username: str, password: str, nas_ip: str = "10.255.0.1") -> Dict[str, Any]:
        uname = username.strip().lower()
        t0 = time.perf_counter()
        with self._lock, self._conn:
            nas_row = self._conn.execute("SELECT shortname, nasname FROM nas WHERE nasname = ?", (nas_ip,)).fetchone()
            nas_name = nas_row["shortname"] if nas_row else nas_ip

            nodes = {
                r["node_id"]: dict(r)
                for r in self._conn.execute("SELECT * FROM ha_nodes").fetchall()
            }
            primary = nodes.get("radius-primary", {"is_up": 0, "latency_ms": 0})
            secondary = nodes.get("radius-secondary", {"is_up": 0, "latency_ms": 0})

            active_node: Optional[str] = None
            base_latency = 0
            failover_trace: List[str] = []

            if primary["is_up"]:
                active_node = "radius-primary"
                base_latency = int(primary["latency_ms"])
                failover_trace.append("1. Sent Access-Request to radius-primary (UDP 1812) -> ONLINE")
            else:
                failover_trace.append("1. Sent Access-Request to radius-primary (UDP 1812) -> TIMEOUT (2000ms)")
                if secondary["is_up"]:
                    active_node = "radius-secondary"
                    base_latency = 2000 + int(secondary["latency_ms"])
                    failover_trace.append("2. Failover to radius-secondary (UDP 1812) -> ONLINE")
                else:
                    failover_trace.append("2. Failover to radius-secondary (UDP 1812) -> TIMEOUT (2000ms)")
                    failover_trace.append("3. Both RADIUS nodes unreachable -> RouterOS triggers Local Break-Glass Fallback")

            now = utc_now_iso()
            elapsed_ms = int((time.perf_counter() - t0) * 1000)

            # Both RADIUS nodes down -> Local break-glass fallback check
            if active_node is None:
                if uname == self.breakglass_user and verify_password(password, self._breakglass_hash):
                    reply = "Access-Accept-Fallback"
                    group = "full"
                    node_used = "local-fallback"
                    reason = "RADIUS unreachable; authenticated via local break-glass admin"
                else:
                    reply = "RADIUS-Timeout"
                    group = ""
                    node_used = "none"
                    reason = "Both RADIUS nodes unreachable (only break-glass local admin allowed)"
                latency = 4000 + elapsed_ms
                self._conn.execute(
                    """
                    INSERT INTO radpostauth (username, nas_ip, nas_name, reply, mikrotik_group, radius_node, latency_ms, reason, authdate)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (uname, nas_ip, nas_name, reply, group, node_used, latency, reason, now),
                )
                return {
                    "ok": reply == "Access-Accept-Fallback",
                    "reply": reply,
                    "username": uname,
                    "nas_ip": nas_ip,
                    "nas_name": nas_name,
                    "mikrotik_group": group,
                    "radius_node": node_used,
                    "latency_ms": latency,
                    "reason": reason,
                    "trace": failover_trace,
                }

            # Authenticate against centralized radcheck
            user_row = self._conn.execute("SELECT * FROM radcheck WHERE username = ?", (uname,)).fetchone()
            if not user_row:
                reply = "Access-Reject"
                group = ""
                reason = "Unknown administrator username"
            elif not user_row["is_active"]:
                reply = "Access-Reject"
                group = ""
                reason = "Account revoked centrally"
            elif not verify_password(password, user_row["password_hash"]):
                reply = "Access-Reject"
                group = ""
                reason = "Invalid credentials"
            else:
                reply = "Access-Accept"
                group = user_row["role"]
                reason = f"Authenticated via {active_node} (Mikrotik-Group:={group})"

            latency = base_latency + elapsed_ms
            self._conn.execute(
                """
                INSERT INTO radpostauth (username, nas_ip, nas_name, reply, mikrotik_group, radius_node, latency_ms, reason, authdate)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (uname, nas_ip, nas_name, reply, group, active_node, latency, reason, now),
            )
            return {
                "ok": reply == "Access-Accept",
                "reply": reply,
                "username": uname,
                "nas_ip": nas_ip,
                "nas_name": nas_name,
                "mikrotik_group": group,
                "radius_node": active_node,
                "latency_ms": latency,
                "reason": reason,
                "trace": failover_trace,
            }

    # ---------------- Logs & Prometheus Metrics ----------------

    def list_auth_logs(self, limit: int = 50) -> List[Dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM radpostauth ORDER BY id DESC LIMIT ?",
                (max(1, min(limit, 200)),),
            ).fetchall()
            return [dict(r) for r in rows]

    def list_audit_logs(self, limit: int = 50) -> List[Dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM audit_log ORDER BY id DESC LIMIT ?",
                (max(1, min(limit, 200)),),
            ).fetchall()
            return [dict(r) for r in rows]

    def summary(self) -> Dict[str, Any]:
        with self._lock:
            nodes = self.get_ha_nodes()
            up_count = sum(1 for n in nodes if n["is_up"])
            active_users = self._conn.execute("SELECT COUNT(*) FROM radcheck WHERE is_active = 1").fetchone()[0]
            revoked_users = self._conn.execute("SELECT COUNT(*) FROM radcheck WHERE is_active = 0").fetchone()[0]
            nas_total = self._conn.execute("SELECT COUNT(*) FROM nas").fetchone()[0]
            accepts = self._conn.execute("SELECT COUNT(*) FROM radpostauth WHERE reply = 'Access-Accept'").fetchone()[0]
            rejects = self._conn.execute("SELECT COUNT(*) FROM radpostauth WHERE reply = 'Access-Reject'").fetchone()[0]
            fallbacks = self._conn.execute("SELECT COUNT(*) FROM radpostauth WHERE reply = 'Access-Accept-Fallback'").fetchone()[0]
            return {
                "cluster_state": "HEALTHY" if up_count == 2 else ("DEGRADED" if up_count == 1 else "CRITICAL_FALLBACK"),
                "nodes_up": up_count,
                "nodes_total": len(nodes),
                "nodes": nodes,
                "active_users": active_users,
                "revoked_users": revoked_users,
                "nas_total": nas_total,
                "auth_accepts": accepts,
                "auth_rejects": rejects,
                "auth_fallbacks": fallbacks,
            }

    def render_prometheus_metrics(self) -> str:
        s = self.summary()
        lines = [
            "# HELP radius_node_up Whether a FreeRADIUS HA node is reachable (1=up, 0=down)",
            "# TYPE radius_node_up gauge",
        ]
        for n in s["nodes"]:
            lines.append(f'radius_node_up{{node="{n["node_id"]}",role="{n["role"]}",ip="{n["ip_address"]}"}} {n["is_up"]}')
        lines.extend(
            [
                "# HELP radius_node_latency_ms Probe authentication latency in milliseconds",
                "# TYPE radius_node_latency_ms gauge",
            ]
        )
        for n in s["nodes"]:
            lat = n["latency_ms"] if n["is_up"] else 2000
            lines.append(f'radius_node_latency_ms{{node="{n["node_id"]}",role="{n["role"]}"}} {lat}')
        lines.extend(
            [
                "# HELP radius_cluster_nodes_up Number of healthy RADIUS nodes in HA cluster",
                "# TYPE radius_cluster_nodes_up gauge",
                f"radius_cluster_nodes_up {s['nodes_up']}",
                "# HELP radius_admin_users_total Total administrator accounts by status",
                "# TYPE radius_admin_users_total gauge",
                f'radius_admin_users_total{{status="active"}} {s["active_users"]}',
                f'radius_admin_users_total{{status="revoked"}} {s["revoked_users"]}',
                "# HELP radius_nas_fleet_total Total managed MikroTik NAS routers",
                "# TYPE radius_nas_fleet_total gauge",
                f"radius_nas_fleet_total {s['nas_total']}",
                "# HELP radius_auth_events_total Total recorded authentication events by reply type",
                "# TYPE radius_auth_events_total counter",
                f'radius_auth_events_total{{reply="Access-Accept"}} {s["auth_accepts"]}',
                f'radius_auth_events_total{{reply="Access-Reject"}} {s["auth_rejects"]}',
                f'radius_auth_events_total{{reply="Access-Accept-Fallback"}} {s["auth_fallbacks"]}',
            ]
        )
        return "\n".join(lines) + "\n"
