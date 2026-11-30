"""Deny-by-default launchers for standalone Linux user entry points."""
from __future__ import annotations

import os
import shutil
import subprocess
import sys


def _safe_environment() -> dict[str, str]:
    """Keep only display/terminal basics and WHAXON configuration; never inherit proxy or token variables."""
    allowed = {
        "HOME", "PATH", "LANG", "LC_ALL", "TERM", "DISPLAY", "WAYLAND_DISPLAY",
        "XAUTHORITY", "XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS",
    }
    if os.name == "nt":
        allowed.update({
            "APPDATA", "COMSPEC", "HOMEDRIVE", "HOMEPATH", "LOCALAPPDATA",
            "PATHEXT", "PROGRAMDATA", "SYSTEMROOT", "TEMP", "TMP", "USERPROFILE",
            "WINDIR",
        })
    return {
        key: value for key, value in os.environ.items()
        if key in allowed or key.startswith("WHAXON_")
    }


def _has_user_manager() -> bool:
    """Whether this process can reach a user manager for an OS egress unit."""
    address = os.environ.get("DBUS_SESSION_BUS_ADDRESS", "")
    if address.startswith("unix:path="):
        return os.path.exists(address[len("unix:path="):])
    runtime = os.environ.get("XDG_RUNTIME_DIR", "")
    return bool(runtime and os.path.exists(os.path.join(runtime, "bus")))


def run_hardened_entrypoint(module: str, *, app_name: str, argv=None) -> int:
    """Launch a standalone UI under systemd IP denial when its user manager exists.

    Local/read-only UI commands remain available without systemd. In that case,
    provider requests still require the dedicated authorization-aware broker and
    scanner process creation still requires its per-task systemd IP allowlist.
    Network server entrypoints (serve, web) must bind and accept incoming connections.
    """
    arguments = list(sys.argv[1:] if argv is None else argv)
    code = (
        "import sys; "
        f"sys.argv = { [app_name, *arguments]!r}; "
        f"from {module} import main; "
        "main()"
    )
    is_network_server = bool(arguments and arguments[0] in ("serve", "web"))
    systemd_run = shutil.which("systemd-run")
    if systemd_run and _has_user_manager() and not is_network_server:
        command = [
            systemd_run, "--user", "--scope", "--collect",
            "--quiet", "--property=IPAddressDeny=any",
            "--", sys.executable, "-c", code,
        ]
    else:
        command = [sys.executable, "-c", code]
    result = subprocess.run(command, env=_safe_environment(), check=False)
    return int(result.returncode)


def _launch(module: str, app_name: str) -> None:
    try:
        status = run_hardened_entrypoint(module, app_name=app_name)
    except (OSError, RuntimeError) as exc:
        print(f"{app_name}: startup denied: {exc}", file=sys.stderr)
        raise SystemExit(1) from exc
    raise SystemExit(status)


def cli_main() -> None:
    _launch("whaxon.cli", "whaxon")


def tui_main() -> None:
    _launch("whaxon.interfaces.tui.app", "whaxon-tui")


def gui_main() -> None:
    _launch("whaxon.interfaces.gui.app", "whaxon-gui")
