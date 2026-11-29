# Provider and scanner egress deployment

The provider broker is the only component that opens remote provider sockets. Install
`whaxon-provider-egress.service` and the sysusers file shipped with the package.
The broker uses a separate `whaxon-egress` UID and reads its signing key only through
systemd credentials.

## Install the broker key

Create the key on the deployment host as root. Keep it outside source control and do
not put it in an environment file:

```sh
install -d -o root -g root -m 0755 /etc/whaxon
umask 077
openssl rand -out /etc/whaxon/provider-egress.key 32
chown root:root /etc/whaxon/provider-egress.key
chmod 0400 /etc/whaxon/provider-egress.key
```

The system service uses `LoadCredential=capability-key:/etc/whaxon/provider-egress.key`;
systemd presents a private read-only credential to the broker. The broker refuses to
start if the credential is missing, too short, or has unsafe runtime ownership/mode.
Never copy the credential into `/var/lib/whaxon`, a task record, command arguments,
or scanner environment.

Install and start the unit and its account:

```sh
systemd-sysusers /usr/lib/sysusers.d/whaxon-provider-egress.conf
systemctl daemon-reload
systemctl enable --now whaxon-provider-egress.service
```

The workflow worker uses a transient per-task systemd service through the `whaxon` user manager. Install a user-unit drop-in at `/etc/systemd/user/dbus.socket.d/whaxon-core.conf` with `[Socket]`, an empty `ListenStream=`, and `ListenStream=/run/whaxon-core/bus`, plus `SocketUser=whaxon` and `SocketMode=0660`. Enable the socket for user managers with `systemctl --global enable dbus.socket`, create `/run/whaxon-core` owned by `whaxon` mode 0750 before starting the manager, and set `XDG_RUNTIME_DIR=/run/whaxon-core` and `DBUS_SESSION_BUS_ADDRESS=unix:path=/run/whaxon-core/bus` for the manager. Enable lingering so the manager starts at boot:

```sh
loginctl enable-linger whaxon
```

The worker keeps `ProtectHome=true` and exposes no `/run/user` directory. Pinned host
files are kept separately under `/run/whaxon-scanner`; scanner children cannot access
the manager bus runtime. If the bus or manager is unavailable, scanner dispatch fails closed.
Its `RestrictAddressFamilies=AF_UNIX` policy requires hostname resolution through
the host's systemd-resolved NSS Unix socket; direct DNS over IP is blocked. Verify
`resolve` is configured in `/etc/nsswitch.conf` and systemd-resolved is active.
Without that socket, hostname targets fail closed. If the user manager or its IP
filtering is unavailable, scanner process creation fails closed. Confirm the installed
worker unit has `IPAddressDeny=any`, and confirm that the broker service is active
before enabling workflow dispatch.

## Scanner policy boundary

Each scanner task resolves its target once through the V2 scope resolver. The runner
creates the pinned hosts file under `/run/whaxon-scanner`, then starts a
transient user service so systemd applies its mount namespace and cgroup policy. It
mounts a private `/etc/hosts` containing only that task's returned hostname-to-IP
pins, masks `/etc/resolv.conf`, and creates a unique service cgroup that denies IP
traffic by default and allows only those exact IPs. Tools cannot issue arbitrary DNS
queries from the task service; rebinding to any different address, including loopback,
is blocked. Loopback is reachable only when the exact loopback address is explicitly
returned by the authorized V2 scope resolution.

systemd's `IPAddressAllow` filter is address based, not port aware. Therefore every
TCP/UDP port on each explicitly authorized target IP is reachable by that scanner
task. The per-task cgroup policy does not claim per-port enforcement. Do not use this deployment
when an engagement requires narrower destination-port control unless a port-aware
firewall or network namespace policy is installed for each task.

On Linux, standalone CLI, TUI, and GUI launchers apply deny-all IP filtering when
a user systemd manager is available. Without that manager, sanitized local/read-only
UI commands remain available, but no app-wide OS network boundary is applied.
Provider requests still require the broker, and scanner process creation fails closed
unless the per-task systemd IP allowlist is available. Keep the user manager enabled
for app-wide cgroup filtering; do not treat fallback mode as arbitrary-socket isolation.

## Operational verification

Use the repository's scanner sandbox and broker test suites, then verify installed
units on the target host with `systemd-analyze verify`. CI's live worker service-context test is
conditional on a user systemd manager with IP filtering support. A passing unit test
does not prove the deployed worker can create per-task child services; run a live scanner service-context
check under the installed `whaxon-workflow-worker.service` account before enabling
production jobs.
