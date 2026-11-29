#!/usr/bin/env python3
"""Live worker-service-context smoke for Unix DNS and transient scanner services."""
from __future__ import annotations

import os
import pwd
import socket
import subprocess
import sys
import threading
import time
import uuid


def _must_fail(command: list[str]) -> None:
    result = subprocess.run(command, capture_output=True, text=True, timeout=20)
    if result.returncode == 0:
        raise RuntimeError("unapproved child network operation unexpectedly succeeded")


def _child_script(port: int, *, allow_loopback: bool) -> list[str]:
    command = [
        "systemd-run", "--user", "--wait", "--collect", "--pipe", "--quiet",
        "--unit=whaxon-egress-probe-" + uuid.uuid4().hex + ".service",
        "--property=IPAddressDeny=any",
        "--property=RestrictAddressFamilies=AF_INET AF_INET6",
        "--property=InaccessiblePaths=/run/whaxon-egress",
    ]
    if allow_loopback:
        command.append("--property=IPAddressAllow=127.0.0.1/32")
    child = (
        "import socket; "
        f"s=socket.create_connection(('127.0.0.1',{port}),timeout=3); "
        "s.sendall(b'x'); s.close()"
    )
    return [*command, "--", sys.executable, "-c", child]


def main() -> int:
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

    worker = [
        "systemd-run", "--system", "--wait", "--collect", "--quiet",
        "--unit=whaxon-worker-egress-probe-" + uuid.uuid4().hex + ".service",
        "--property=User=whaxon",
        "--property=IPAddressDeny=any",
        "--property=RestrictAddressFamilies=AF_UNIX",
        f"--property=Environment=XDG_RUNTIME_DIR={runtime}",
        f"--property=Environment=DBUS_SESSION_BUS_ADDRESS=unix:path={runtime}/bus",
        "--", sys.executable, "-c",
        (
            "import socket,subprocess,sys; "
            "socket.getaddrinfo('example.com',443,type=socket.SOCK_STREAM); "
            "s=socket.socket(socket.AF_INET,socket.SOCK_STREAM); "
            "s.settimeout(1); "
            "exec(\"try: s.connect(('127.0.0.1',%d)); raise SystemExit('direct IP succeeded')\n"
            "except OSError: pass\"); "
            "u=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM); "
            "exec(\"try: u.connect('/run/whaxon-egress/provider.sock'); raise SystemExit('AF_UNIX allowed')\n"
            "except OSError: pass\"); "
            "ok=subprocess.run(%r,capture_output=True,timeout=30); "
            "assert ok.returncode == 0, ok.stderr.decode(); "
            "bad=subprocess.run(%r,capture_output=True,timeout=30); "
            "assert bad.returncode != 0, bad.stderr.decode()"
        ) % (
            port,
            _child_script(port, allow_loopback=True),
            _child_script(port, allow_loopback=False),
        ),
    ]
    try:
        result = subprocess.run(worker, capture_output=True, text=True, timeout=60)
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


if __name__ == "__main__":
    raise SystemExit(main())
