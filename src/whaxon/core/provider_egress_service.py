"""Dedicated provider egress broker service entrypoint."""
from __future__ import annotations

import os
import signal
from pathlib import Path

from .provider_authorization import ProviderCapabilityAuthority, SqliteCapabilityNonceStore
from .provider_authorization_ipc import CORE_AUTH_SOCKET, CoreAuthorizationIPCClient
from .provider_egress_broker import ProviderEgressBroker

BROKER_SOCKET = "/run/whaxon-egress/provider.sock"
BROKER_UID_PATH = "/run/whaxon-egress/broker.uid"
NONCE_DATABASE = "/var/lib/whaxon-egress/nonces.sqlite"
BROKER_ISSUER = "whaxon-provider-egress-broker"
BROKER_AUDIENCE = "whaxon-provider-egress-v1"


def main() -> int:
    """Run with the dedicated systemd identity and credential-provided key."""
    credentials_dir = os.environ.get("CREDENTIALS_DIRECTORY")
    if not credentials_dir:
        raise RuntimeError("systemd broker credential directory is required")
    key_path = Path(credentials_dir) / "capability-key"
    authority = ProviderCapabilityAuthority.from_key_file(
        key_path, broker_uid=os.geteuid(),
        issuer=BROKER_ISSUER, audience=BROKER_AUDIENCE,
    )
    os.umask(0o077)
    Path(BROKER_UID_PATH).write_text(f"{os.geteuid()}\n", encoding="ascii")
    os.chmod(BROKER_UID_PATH, 0o444)
    core = CoreAuthorizationIPCClient(socket_path=CORE_AUTH_SOCKET)
    broker = ProviderEgressBroker(
        BROKER_SOCKET,
        authority=authority,
        nonce_store=SqliteCapabilityNonceStore(NONCE_DATABASE),
        revalidate=core.revalidate,
        grant_resolver=core.derive,
    )
    previous = {}

    def stop(_signum, _frame):
        broker.shutdown()

    for sig in (signal.SIGTERM, signal.SIGINT):
        previous[sig] = signal.signal(sig, stop)
    try:
        broker.serve_forever()
    finally:
        broker.shutdown()
        for sig, old in previous.items():
            signal.signal(sig, old)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
