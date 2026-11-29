# Engine V2 provider egress isolation

The web service handles provider API calls and the durable workflow worker runs
catalog scanners as child processes. Both systemd control groups deny IPv4/IPv6
traffic by default and allow loopback only. This OS-level boundary applies to
descendants and cannot be bypassed by changing their process environment.

## Authorizing a deployment

Before running network workflows or external model providers, install root-owned
systemd drop-ins for both `whaxon.service` and
`whaxon-workflow-worker.service`. Add only the resolver and target IP
addresses/CIDRs that the active engagement explicitly authorizes:

```ini
# /etc/systemd/system/whaxon.service.d/egress.conf
# /etc/systemd/system/whaxon-workflow-worker.service.d/egress.conf
[Service]
IPAddressAllow=127.0.0.0/8
IPAddressAllow=::1/128
IPAddressAllow=192.0.2.53/32
IPAddressAllow=198.51.100.24/32
```

Replace the documentation-only addresses above with the exact authorized
resolver and target IP addresses/CIDRs for each service. Add IPv4 and IPv6
entries separately. Keep each drop-in readable only by administrators. Apply
with:

```sh
systemctl daemon-reload
systemctl restart whaxon.service whaxon-workflow-worker.service
systemctl show whaxon.service whaxon-workflow-worker.service -p IPAddressDeny -p IPAddressAllow
```

Both services fail closed for non-loopback traffic if no allowlist drop-in is installed.
The IP allowlist is static: update it when scope changes, DNS answers change,
or approval is revoked. Include only resolver IPs required by the deployment.
DNS names are not accepted by systemd's IP filter; the authorized resolver and target IP must still pass scope and DNS-rebinding
checks before dispatch.

## Platform limits and required verification

This control is available for system services on systemd hosts with the
required cgroup BPF support. It covers only processes launched inside these two
units. Operator-launched CLI, TUI, GUI, and other standalone WHAXON processes can
still make provider requests outside these cgroups; all-provider egress isolation
is therefore not yet established. Deploy those entry points under an equivalent
host-enforced network sandbox or disable external providers until an
authorization-aware broker is available. A kernel or container manager that
cannot attach the filters may not enforce them; do not treat configuration
presence as proof.
The deployment gate must run `systemd-analyze verify` on both production units
and exercise an authorized destination and a blocked destination from each
service cgroup.
Container deployments require equivalent host/container network policies for
both services; these systemd units do not constrain unrelated Docker workloads.

The control filters IP addresses, not destination ports or application-layer
redirect destinations. Redirect/sub-request authorization and destination
canonicalization remain necessary. The HTTPS endpoint checks for external LLM
backends authenticate the configured host using the standard certificate
verifier, but do not cryptographically bind that host to a workflow approval
record. Per-request binding/revocation and runtime verification remain
separate G02 work.
