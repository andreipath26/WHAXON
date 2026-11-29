#!/usr/bin/env python3
"""Live worker-service-context smoke for Unix DNS and transient scanner services."""
from __future__ import annotations

import argparse
import os
import pwd
import socket
import subprocess
import sys
import threading
import time
import uuid


def _scanner_command(port: int, *, allow_loopback: bool) -> list[str]:
    command = [
        "systemd-run", "--user", "--wait", "--collect", "--pipe", "--quiet",
        "--unit=whaxon-egress-probe-" + uuid.uuid4().hex + ".service",
        "--property=IPAddressDeny=any",
        "--property=RestrictAddressFamilies=AF_INET AF_INET6",
        "--property=InaccessiblePaths=/run/whaxon-egress",
    ]
    if allow_loopback:
        command.append("--property=IPAddressAllow=127.0.0.1/32")
    return [
        *command, "--", sys.executable, __file__,
        "--connect", str(port),
    ]


def _worker(port: int) -> int:
    # The production worker is restricted to AF_UNIX. Hostname resolution must
    # therefore use the local systemd-resolved NSS socket, never IP DNS.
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

    uds = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        uds.connect("/run/whaxon-egress/provider.sock")
    except OSError:
        pass
    else:
        raise RuntimeError("worker unexpectedly reached the provider broker socket")
    finally:
        uds.close()

    allowed = subprocess.run(
        _scanner_command(port, allow_loopback=True),
        capture_output=True, text=True, timeout=30,
    )
    if allowed.returncode:
        raise RuntimeError("pinned child service failed: " + allowed.stderr)
    denied = subprocess.run(
        _scanner_command(port, allow_loopback=False),
        capture_output=True, text=True, timeout=30,
    )
    if denied.returncode == 0:
        raise RuntimeError("unpinned child service reached the test listener")
    return 0


def _connect(port: int) -> int:
    with socket.create_connection(("127.0.0.1", port), timeout=3) as connection:
        connection.sendall(b"x")
    return 0


def _orchestrate() -> int:
    if os.geteuid() != 0:
        raise SystemExit("run this probe as root so it can start a constrained system service")
    uid = pwd.getpwnam("whaxon").pw_uid
    runtime = f"/run/user/{uid}"
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline and not os.path.exists(os.path.join(runtime, "bus")):
        time.sleep(0.25)
    if not os.path.exists(os.path.join(runtime, "bus")):
        raise SystemExit("whaxon user manager bus did not become ready")

    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", 0))
    listener.listen(4)
    listener.settimeout(0.5)
    port = listener.getsockname()[1]
    accepted: list[bytes] = []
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

    thread = threading.Thread(target=accept_loop, daemon=True)
    thread.start()
    command = [
        "systemd-run", "--system", "--wait", "--collect", "--quiet",
        "--unit=whaxon-worker-egress-probe-" + uuid.uuid4().hex + ".service",
        "--property=User=whaxon",
        "--property=IPAddressDeny=any",
        "--property=RestrictAddressFamilies=AF_UNIX",
        f"--property=Environment=XDG_RUNTIME_DIR={runtime}",
        f"--property=Environment=DBUS_SESSION_BUS_ADDRESS=unix:path={runtime}/bus",
        "--", sys.executable, __file__, "--worker", str(port),
    ]
    try:
        result = subprocess.run(command, capture_output=True, text=True, timeout=90)
        if result.returncode:
            raise SystemExit(
                "worker service-context probe failed; hostname resolution, "
                "user-manager child service, or fail-closed IP policy is unavailable:\\n"
                + result.stdout + result.stderr
            )
        time.sleep(0.3)
        if accepted != [b"x"]:
            raise SystemExit(f"expected one authorized pinned connection; got {accepted!r}")
        print("worker AF_UNIX resolver succeeded; direct IP and AF_UNIX denied; "
              "pinned child connected; unpinned child blocked")
    finally:
        stop.set()
        listener.close()
        thread.join(timeout=2)
    return 0


def main() -> int:
    parser = argparse.ArgumentParser()
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--worker", type=int)
    modes.add_argument("--connect", type=int)
    args = parser.parse_args()
    if args.worker is not None:
        return _worker(args.worker)
    if args.connect is not None:
        return _connect(args.connect)
    return _orchestrate()


if __name__ == "__main__":
    raise SystemExit(main())
