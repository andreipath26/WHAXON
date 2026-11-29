# Engine V2 provider egress isolation

The durable workflow worker runs catalog scanners as child processes. The
worker's systemd control group now denies IPv4/IPv6 traffic by default and
allows loopback only. This is an OS-level egress boundary: scanner descendants
cannot bypass it by changing their process environment.

## Authorizing a deployment

Before running a network workflow, install a root-owned systemd drop-in for
`whaxon-workflow-worker.service`. Add only the resolver and target IP
addresses/CIDRs that the active engagement explicitly authorizes:

```ini
# /etc/systemd/system/whaxon-workflow-worker.service.d/egress.conf
[Service]
IPAddressAllow=127.0.0.0/8
IPAddressAllow=::1/128
IPAddressAllow=192.0.2.53/32
IPAddressAllow=198.51.100.24/32
```

Replace the documentation-only addresses above with the exact approved
resolver and target addresses. Add IPv4 and IPv6 entries separately. Keep the
drop-in readable only by administrators. Apply it with:

```sh
systemctl daemon-reload
systemctl restart whaxon-workflow-worker.service
systemctl show whaxon-workflow-worker.service -p IPAddressDeny -p IPAddressAllow
```

The worker will fail closed for non-loopback traffic if no drop-in is installed.
The IP allowlist is static: update it when scope changes, DNS answers change,
or approval is revoked. Include only resolver IPs required by the deployment.
DNS names are not accepted by systemd's IP filter; scope and DNS-rebinding
controls must still authorize the resolved addresses before dispatch.

## Platform limits and required verification

This control is available for system services on systemd hosts with the
required cgroup BPF support. A kernel or container manager that cannot attach
the filters may not enforce them; do not treat configuration presence as proof.
The deployment gate must run `systemd-analyze verify` and then exercise an
authorized destination and a blocked destination from the worker's cgroup.
Container deployments require an equivalent host/container network policy;
this systemd unit does not constrain unrelated Docker workloads.

The control filters IP addresses, not destination ports or application-layer
redirect destinations. Redirect/sub-request authorization and destination
canonicalization remain necessary. The HTTPS endpoint checks for external LLM
backends authenticate the configured host using the standard certificate
verifier, but do not cryptographically bind that host to a workflow approval
record. Per-request binding/revocation and runtime verification remain
separate G02 work.
