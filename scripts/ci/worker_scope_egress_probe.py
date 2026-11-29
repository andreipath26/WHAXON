#!/usr/bin/env python3
"""Live worker-service-context smoke for Unix DNS and transient scanner services."""
from __future__ import annotations

import argparse
import os
import pwd
import socket
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from pathlib import Path


def _scanner_command(
    host: str, port: int, hosts_path: str, broker_socket_path: str, *,
    allow_loopback: bool,
) -> list[str]:
    command = [
        "systemd-run", "--user", "--wait", "--collect", "--pipe", "--quiet",
        "--unit=whaxon-egress-probe-" + uuid.uuid4().hex + ".service",
        "--property=IPAddressDeny=any",
        "--property=RestrictAddressFamilies=AF_INET AF_INET6",
        "--property=InaccessiblePaths=/run/whaxon-egress",
        f"--property=BindReadOnlyPaths={hosts_path}:/etc/hosts",
        "--property=BindReadOnlyPaths=/dev/null:/etc/resolv.conf",
    ]
    if allow_loopback:
        command.append("--property=IPAddressAllow=127.0.0.1/32")
    return [
        *command, "--", sys.executable, __file__,
        "--connect", host, str(port), broker_socket_path,
    ]


def _worker(port: int, hosts_path: str, broker_socket_path: str) -> int:
    # Production worker is restricted to AF_UNIX. Hostname resolution must
    # therefore use the local systemd-resolved NSS socket, never IP DNS.
    resolved = subprocess.run(
        ["getent", "ahosts", "example.com"],
        capture_output=True, text=True, timeout=10,
    )
    if resolved.returncode or not resolved.stdout.strip():
        raise RuntimeError("worker getent did not resolve through the Unix NSS resolver")
    socket.getaddrinfo("example.com", 443, type=socket.SOCK_STREAM)
    direct = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    direct.settimeout(1)
    try:
        direct.connect(("127.0.0.1", port))
    except OSError:
        pass
    else:
        raise RuntimeError("worker direct IP connection escaped IPAddressDeny")
    finally:
        direct.close()

    from types import SimpleNamespace

    from whaxon.core.events import EventBus
    from whaxon.core.runner import ToolRunner

    class PinnedScope:
        def resolve_for_execution(self, target: str, *, port: int):
            if target != "pinned.test" or port != 1:
                return SimpleNamespace(allowed=False, addresses=())
            return SimpleNamespace(
                allowed=True,
                addresses=(SimpleNamespace(sockaddr=("127.0.0.1", port)),),
            )

    runner = ToolRunner(EventBus(), scope=PinnedScope())
    pinned_argv = runner._sandbox_tool_argv(
        [
            sys.executable, __file__, "--connect", "pinned.test", str(port),
            broker_socket_path,
        ],
        "pinned.test",
    )
    try:
        tool_hosts_bind = next(
            arg for arg in pinned_argv
            if arg.startswith("--property=BindReadOnlyPaths=") and "whaxon-hosts-" in arg
        )
        tool_hosts_path = tool_hosts_bind.split("=", 1)[1].split(":", 1)[0]
        if Path(tool_hosts_path).read_text(encoding="ascii") != "127.0.0.1 pinned.test\\n":
            raise RuntimeError("packaged ToolRunner did not create exact pinned hosts data")
        pinned = subprocess.run(
            pinned_argv, capture_output=True, text=True, timeout=30,
        )
        if pinned.returncode:
            raise RuntimeError("ToolRunner pinned child service failed: " + pinned.stderr)
    finally:
        ToolRunner._cleanup_sandbox_hosts(pinned_argv)

    unmapped = subprocess.run(
        _scanner_command(
            "unmapped.invalid", port, hosts_path, broker_socket_path, allow_loopback=True,
        ),
        capture_output=True, text=True, timeout=30,
    )
    if unmapped.returncode == 0:
        raise RuntimeError("child resolved an unmapped hostname despite DNS masking")

    unpinned = subprocess.run(
        _scanner_command(
            "pinned.test", port, hosts_path, broker_socket_path, allow_loopback=False,
        ),
        capture_output=True, text=True, timeout=30,
    )
    if unpinned.returncode == 0:
        raise RuntimeError("unpinned child service reached the test listener")
    return 0


def _connect(host: str, port: int, broker_socket_path: str) -> int:
    with socket.create_connection((host, port), timeout=3) as connection:
        connection.sendall(b"x")
    try:
        broker = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    except OSError:
        # RestrictAddressFamilies should reject AF_UNIX socket creation.
        return 0
    try:
        broker.settimeout(2)
        try:
            broker.connect(broker_socket_path)
        except OSError:
            # InaccessiblePaths is an independent denial if socket creation is
            # permitted by a future policy change.
            return 0
        raise RuntimeError("scanner service reached the broker-like Unix listener")
    finally:
        broker.close()


def _orchestrate() -> int:
    if os.geteuid() != 0:
        raise SystemExit("run this probe as root so it can start a constrained system service")
    account = pwd.getpwnam("whaxon")
    uid = account.pw_uid
    runtime = f"/run/user/{uid}"
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline and not os.path.exists(os.path.join(runtime, "bus")):
        time.sleep(0.25)
    if not os.path.exists(os.path.join(runtime, "bus")):
        raise SystemExit("whaxon user manager bus did not become ready")

    core_runtime = Path("/run/whaxon-core")
    core_runtime.mkdir(mode=0o750, parents=True, exist_ok=True)
    os.chown(core_runtime, uid, account.pw_gid)
    os.chmod(core_runtime, 0o750)
    fd, hosts_path = tempfile.mkstemp(
        prefix="whaxon-hosts-probe-", dir=core_runtime,
    )
    with os.fdopen(fd, "w", encoding="ascii") as hosts:
        hosts.write("127.0.0.1 pinned.test\n")
        hosts.flush()
        os.fsync(hosts.fileno())
    os.chown(hosts_path, uid, account.pw_gid)
    os.chmod(hosts_path, 0o400)

    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", 0))
    listener.listen(4)
    listener.settimeout(0.5)
    port = listener.getsockname()[1]
    accepted: list[bytes] = []
    broker_dir = Path("/run/whaxon-egress")
    broker_dir.mkdir(mode=0o755, parents=True, exist_ok=True)
    broker_path = str(broker_dir / f"ci-probe-{uuid.uuid4().hex}.sock")
    broker_listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    broker_listener.bind(broker_path)
    broker_listener.listen(2)
    broker_listener.settimeout(0.5)
    broker_accepted: list[bool] = []
    stop = threading.Event()

    def accept_loop() -> None:
        while not stop.is_set():
            try:
                conn, _peer = listener.accept()
                with conn:
                    accepted.append(conn.recv(16))
            except TimeoutError:
                continue
            except OSError:
                return

    def broker_accept_loop() -> None:
        while not stop.is_set():
            try:
                conn, _peer = broker_listener.accept()
                broker_accepted.append(True)
                conn.close()
            except TimeoutError:
                continue
            except OSError:
                return

    thread = threading.Thread(target=accept_loop, daemon=True)
    broker_thread = threading.Thread(target=broker_accept_loop, daemon=True)
    thread.start()
    broker_thread.start()
    command = [
        "systemd-run", "--system", "--wait", "--collect", "--quiet",
        "--unit=whaxon-worker-egress-probe-" + uuid.uuid4().hex + ".service",
        "--property=User=whaxon",
        "--property=IPAddressDeny=any",
        "--property=RestrictAddressFamilies=AF_UNIX",
        "--property=NoNewPrivileges=true",
        "--property=PrivateTmp=true",
        "--property=ProtectSystem=strict",
        "--property=ProtectHome=true",
        "--property=ReadWritePaths=/run/whaxon-core",
        f"--property=BindReadOnlyPaths=-{runtime}:/run/whaxon-core/user-runtime",
        "--property=ProtectControlGroups=true",
        "--property=RestrictNamespaces=true",
        "--property=Environment=XDG_RUNTIME_DIR=/run/whaxon-core/user-runtime",
        "--property=Environment=DBUS_SESSION_BUS_ADDRESS=unix:path=/run/whaxon-core/user-runtime/bus",
        "--property=Environment=WHAXON_CORE_RUNTIME_DIR=/run/whaxon-core",
        "--", sys.executable, __file__, "--worker",
        str(port), hosts_path, broker_path,
    ]
    try:
        result = subprocess.run(command, capture_output=True, text=True, timeout=90)
        if result.returncode:
            raise SystemExit(
                "worker service-context probe failed; Unix DNS, user-manager child "
                "service, or pinned policy is unavailable:\\n"
                + result.stdout + result.stderr
            )
        time.sleep(0.3)
        if accepted != [b"x"]:
            raise SystemExit(f"expected one authorized pinned connection; got {accepted!r}")
        if broker_accepted:
            raise SystemExit("scanner child connected to the broker-like Unix listener")
        print("worker Unix DNS succeeded; direct IP denied; pinned hostname connected; "
              "unmapped DNS and unpinned target blocked; broker UDS denied")
    finally:
        stop.set()
        listener.close()
        broker_listener.close()
        thread.join(timeout=2)
        broker_thread.join(timeout=2)
        Path(hosts_path).unlink(missing_ok=True)
        Path(broker_path).unlink(missing_ok=True)
    return 0


def main() -> int:
    parser = argparse.ArgumentParser()
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--worker", nargs=3, metavar=("PORT", "HOSTS", "BROKER"))
    modes.add_argument("--connect", nargs=3, metavar=("HOST", "PORT", "BROKER"))
    args = parser.parse_args()
    if args.worker:
        return _worker(int(args.worker[0]), args.worker[1], args.worker[2])
    if args.connect:
        return _connect(args.connect[0], int(args.connect[1]), args.connect[2])
    return _orchestrate()


if __name__ == "__main__":
    raise SystemExit(main())
