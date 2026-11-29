# Engine V2 provider and scanner egress

External provider requests are routed through the dedicated `whaxon-provider-egress`
broker. Its systemd service runs as the separate `whaxon-egress` account, owns the
capability signing key, and opens provider sockets only after the Core authorization
IPC service derives and revalidates the persisted plan/task/attempt approval binding.
Provider clients use the broker Unix socket; their request context contains workflow
identifiers, not bearer keys. The broker uses HTTPS certificate and hostname
verification for external provider origins and does not follow redirects.

The web service and workflow worker deny IP egress by default. The web unit retains a
loopback exception for its local HTTP listener. Provider API calls, including Ollama
chat requests, must still use the broker. The only direct Ollama probe is the bounded,
bodyless, queryless GET to exactly `/api/tags` with no request headers; it contains no
prompt or credentials. All other loopback HTTP provider requests fail closed without
a broker context.

## Provisioning

Install `whaxon-provider-egress.service` and
`whaxon-provider-egress.conf` from the package. Generate a random 32-byte key as
root, outside source control, then store it at
`/etc/whaxon/provider-egress.key` with mode 0400 and owner root:root. The service
loads it using systemd `LoadCredential`; the broker exits if it is missing or invalid.
Enable the shipped sysusers account and broker service. The detailed commands and
user-manager setup are in [provider egress deployment](security/provider-egress-deployment.md).

### Egress drop-in configuration

Before running a network workflow, operators can configure an explicit IP allowlist drop-in for `whaxon-workflow-worker.service` or `whaxon.service` to specify an authorized resolver and target IP range:

```ini
# /etc/systemd/system/whaxon-workflow-worker.service.d/egress.conf
[Service]
IPAddressAllow=127.0.0.0/8
IPAddressAllow=::1/128
IPAddressAllow=192.0.2.53/32
IPAddressAllow=198.51.100.24/32
```

Both services fail closed with `IPAddressDeny=any`. A blocked destination outside the allowlist cannot connect. The broker and authorization services cryptographically bind each provider request to an approved workflow task.

The workflow worker is restricted to AF_UNIX and denies IP traffic. Hostname resolution
therefore requires the host NSS configuration to provide the local systemd-resolved
Unix socket (the `resolve` NSS module); if that trusted Unix resolver is unavailable,
DNS resolution fails closed. The worker launches each scanner task in a privileged/system-scoped
transient `systemd-run --system` unit or dedicated network namespace confinement. Because
per-user systemd instances (`systemd-run --user`) cannot enforce cgroup `IPAddressDeny=any` /
`IPAddressAllow=` filters, scanner execution requires system-level transient units or active
network namespace isolation; if the environment lacks the privileges or kernel features to enforce
IP-level filtering, execution fails closed immediately. The worker keeps `ProtectHome=true` and
uses `/run/whaxon-core` only for the protected IPC bus. It does not expose any `/run/user` directory.
Per-task pinned hosts files live under `/run/whaxon-scanner` and are bind-mounted into scanner children.
Each child masks `/run/whaxon-core`, `/run/whaxon-egress`, and `/run/whaxon-scanner`, so it cannot reach the
IPC bus or provider broker. If either runtime directory or IP filter enforcement is unavailable,
scanner dispatch fails closed.

## Per-task scanner policy

Before process creation, the runner calls the V2 resolver once and uses its returned
numeric addresses as the task's only IP allowlist. It binds a per-task hosts file
containing only the resolved target hostname and those numeric addresses, then masks
`/etc/resolv.conf` inside the scope. This prevents arbitrary DNS queries and
name-rebinding to loopback or another destination. A loopback address is reachable
only when that exact loopback address is returned by the V2 authorization resolver.
Redirects or secondary requests to an unpinned host/IP cannot connect.

While systemd `IPAddressAllow` filters addresses at the OS network boundary, port-level
isolation is strictly enforced both at the network boundary and in the execution adapters
(`src/whaxon/core/port_filter.py`). The runner requires explicit allowed port sets per task/scope
rule and extracts explicit ports from the authorized target and command-line arguments (e.g. `-p`,
`--port`, `-u`, `--url`), rejecting unauthorized port expansion, mismatching port arguments, or
arbitrary port scanning outside the approved target port tuple before process execution. Default catalog
tools (such as Nmap) are pinned to explicit approved ports rather than unbounded default top-port scans.


The scanner child service is restricted to AF_INET/AF_INET6, cannot open AF_UNIX
sockets, and has `/run/whaxon-egress` and `/run/whaxon-core` inaccessible. That prevents a same-UID scanner
from reading or tampering with pin files, or presenting forged workflow identifiers to the provider broker over its UDS.

On Linux, standalone CLI, TUI, and GUI launchers use a transient user-systemd service
with deny-all IP filtering when a user manager is available. If systemd or its user
manager is unavailable, the sanitized launcher still permits local/read-only UI
commands. In that fallback there is no app-wide OS network boundary: provider API
calls remain broker-only, and scanner process creation fails closed unless its
per-task systemd IP allowlist can be applied. Deploy with the user manager enabled
when an app-wide cgroup boundary is required.

## Verification and deployment boundary

Unit tests verify broker forwarding/denial, Core IPC peer checks, request binding,
pinned host data, DNS masking, and fail-closed launcher behavior. CI's live scanner
scope test runs only when the runner provides a working user systemd manager and
cgroup IP filtering. A production deployment must additionally prove the child scope
from the installed worker service account before dispatch is enabled; checking unit
text alone is not proof that the worker can create a per-task service. Other operating systems
and container runtimes require equivalent OS-level confinement and are unsupported
for scanner network execution unless that boundary is provided.
