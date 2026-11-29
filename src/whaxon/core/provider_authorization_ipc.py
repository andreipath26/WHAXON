"""Authenticated Core↔provider-broker authorization IPC over Unix sockets."""
from __future__ import annotations

import http.client
import json
import os
import socket
import struct
from dataclasses import asdict
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.request import Request

from .provider_authorization import ProviderCapabilityClaims

CORE_AUTH_SOCKET = "/run/whaxon-core/provider-auth.sock"
BROKER_UID_FILE = "/run/whaxon-egress/broker.uid"
CORE_UID_FILE = "/run/whaxon-core/core.uid"


def _peer_uid(sock: socket.socket) -> int:
    if not hasattr(socket, "SO_PEERCRED"):
        raise RuntimeError("provider authorization IPC requires Unix peer credentials")
    raw = sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
    _pid, uid, _gid = struct.unpack("3i", raw)
    return uid


def _read_uid(path: str) -> int:
    value = Path(path).read_text(encoding="ascii").strip()
    if not value.isdecimal():
        raise RuntimeError("trusted IPC peer UID file is malformed")
    return int(value)


class _UnixServer(HTTPServer):
    address_family = socket.AF_UNIX
    allow_reuse_address = False

    def __init__(self, path, handler, core, allowed_uids):
        self.bind_path = path
        self.core = core
        self.allowed_uids = frozenset(allowed_uids)
        if not self.allowed_uids:
            raise ValueError("Core authorization IPC requires allowed broker UIDs")
        if not hasattr(socket, "SO_PEERCRED"):
            raise RuntimeError("provider authorization IPC requires Unix peer credentials")
        super().__init__(path, handler)

    def server_bind(self):
        self.socket = socket.socket(self.address_family, self.socket_type)
        self.server_address = self.bind_path
        self.socket.bind(self.bind_path)
        self.server_activate()

    def get_request(self):
        connection, address = super().get_request()
        try:
            if _peer_uid(connection) not in self.allowed_uids:
                raise PermissionError("provider broker peer UID is not authorized")
            return connection, address
        except Exception:
            connection.close()
            raise


class CoreAuthorizationIPCServer:
    """Serve claim derivation/revalidation to only the configured broker UID."""

    def __init__(self, core, *, socket_path: str = CORE_AUTH_SOCKET,
                 allowed_client_uids: set[int]) -> None:
        self.core = core
        self.socket_path = socket_path
        self.allowed_client_uids = allowed_client_uids
        self._server = None

    def serve_forever(self):
        try:
            os.unlink(self.socket_path)
        except FileNotFoundError:
            pass
        owner = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                try:
                    if self.path not in {"/v1/derive", "/v1/revalidate", "/v1/terminate", "/v1/revoke"}:
                        self.send_error(404)
                        return
                    size = int(self.headers.get("Content-Length", "0"))
                    if size <= 0 or size > 2 * 1024 * 1024:
                        raise ValueError("IPC request size is invalid")
                    payload = json.loads(self.rfile.read(size))
                    if self.path == "/v1/derive":
                        task = owner._load_exact_task(
                            payload["plan_id"], payload["task_id"], payload["attempt_id"],
                        )
                        request = Request(
                            payload["url"],
                            data=bytes.fromhex(payload["body"]),
                            headers=payload["headers"],
                            method=payload["method"],
                        )
                        claims = owner.core.derive_provider_capability_claims(
                            task, request, payload["issuer"], payload["audience"],
                        )
                        result = asdict(claims)
                    elif self.path in {"/v1/terminate", "/v1/revoke"}:
                        from .provider_egress_broker import ProviderEgressBroker
                        closed = 0
                        for k in ("plan_id", "approval_id", "task_id", "epoch_id"):
                            val = payload.get(k)
                            if val and isinstance(val, str):
                                closed += ProviderEgressBroker.terminate_all_connections(val)
                        result = {"status": "terminated", "closed_sockets": closed}
                    else:
                        claims = ProviderCapabilityClaims(**payload["claims"])
                        result = {"valid": owner.core.revalidate_provider_capability(claims)}
                    body = json.dumps(result, sort_keys=True, separators=(",", ":")).encode()
                    self.send_response(200)
                except Exception as exc:
                    body = json.dumps({"error": type(exc).__name__}).encode()
                    self.send_response(403)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, _format, *_args):
                return

        Path(CORE_UID_FILE).write_text(f"{os.geteuid()}\n", encoding="ascii")
        os.chmod(CORE_UID_FILE, 0o444)
        self._server = _UnixServer(
            self.socket_path, Handler, self.core, self.allowed_client_uids,
        )
        import grp
        try:
            group_id = grp.getgrnam("whaxon-egress").gr_gid
            os.chown(self.socket_path, os.geteuid(), group_id)
        except (KeyError, PermissionError) as exc:
            if os.geteuid() == 0:
                self._server.server_close()
                raise RuntimeError("whaxon-egress group is required for broker IPC") from exc
        os.chmod(self.socket_path, 0o660)
        self._server.serve_forever()

    def _load_exact_task(self, plan_id: str, task_id: str, attempt_id: str):
        from .workflow import WorkflowPlan

        if not all(isinstance(value, str) and value for value in (plan_id, task_id, attempt_id)):
            raise ValueError("provider workflow identity is incomplete")
        row = self.core.store.get_workflow_plan(plan_id)
        if row is None:
            raise PermissionError("provider workflow plan is unavailable")
        plan = WorkflowPlan.from_dict(row["plan"])
        if plan.digest != row.get("digest"):
            raise PermissionError("persisted provider workflow plan integrity failed")
        matches = [task for task in plan.tasks if task.id == task_id]
        if len(matches) != 1:
            raise PermissionError("provider task is not in persisted plan")
        task = matches[0]
        object.__setattr__(task, "_plan_id", plan_id)
        object.__setattr__(task, "_attempt_id", attempt_id)
        return task

    def shutdown(self):
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()


class CoreAuthorizationIPCClient:
    """Broker-side authenticated client for Core-derived request claims."""

    def __init__(self, socket_path: str = CORE_AUTH_SOCKET,
                 expected_core_uid: int | None = None, timeout: float = 5.0):
        self.socket_path = socket_path
        self.expected_core_uid = expected_core_uid
        self.timeout = timeout

    def _post(self, path: str, payload: dict) -> dict:
        data = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        try:
            sock.connect(self.socket_path)
            expected_uid = (
                _read_uid(CORE_UID_FILE)
                if self.expected_core_uid is None else self.expected_core_uid
            )
            if _peer_uid(sock) != expected_uid:
                raise PermissionError("Core IPC server UID mismatch")
            conn = http.client.HTTPConnection("localhost", timeout=self.timeout)
            conn.sock = sock
            conn.putrequest("POST", path)
            conn.putheader("Host", "localhost")
            conn.putheader("Content-Type", "application/json")
            conn.putheader("Content-Length", str(len(data)))
            conn.endheaders(data)
            response = conn.getresponse()
            raw = response.read(2 * 1024 * 1024 + 1)
            if response.status >= 400:
                raise PermissionError("Core authorization IPC denied request")
            result = json.loads(raw)
            if not isinstance(result, dict):
                raise PermissionError("Core authorization IPC response is malformed")
            return result
        except (ConnectionResetError, BrokenPipeError, http.client.RemoteDisconnected) as exc:
            raise PermissionError("Core authorization IPC connection rejected by peer") from exc
        finally:
            sock.close()

    def derive(self, plan_id, task_id, attempt_id, url, method, headers, body,
               issuer, audience) -> ProviderCapabilityClaims:
        payload = {
            "plan_id": plan_id, "task_id": task_id, "attempt_id": attempt_id,
            "url": url, "method": method, "headers": headers,
            "body": body.hex(), "issuer": issuer, "audience": audience,
        }
        return ProviderCapabilityClaims(**self._post("/v1/derive", payload))

    def revalidate(self, claims: ProviderCapabilityClaims) -> bool:
        return self._post("/v1/revalidate", {"claims": asdict(claims)}).get("valid") is True

    def revoke(
        self, *, plan_id: str = "", approval_id: str = "", task_id: str = "", epoch_id: str = "",
    ) -> dict:
        payload = {
            "plan_id": plan_id, "approval_id": approval_id,
            "task_id": task_id, "epoch_id": epoch_id,
        }
        return self._post("/v1/revoke", payload)

