<div align="center">

# WHAXON

### Evidence-led security assessment and vulnerability management

**Discover responsibly. Validate independently. Keep the evidence. Verify remediation.**

[![CI](https://github.com/andreipath26/WHAXON/actions/workflows/ci.yml/badge.svg)](https://github.com/andreipath26/WHAXON/actions/workflows/ci.yml)
[![License: AGPL-3.0-or-later](https://img.shields.io/badge/license-AGPL--3.0--or--later-blue)](LICENSE)
[![Python: 3.11+](https://img.shields.io/badge/python-3.11%2B-3776AB)](pyproject.toml)
[![Status: Solo-v1.0 RC](https://img.shields.io/badge/status-solo--v1.0%20RC-green)](#project-status)

[Quick start](QUICKSTART.md) · [Installation](INSTALL.md) · [Features](#capabilities) · [Engine V2](#engine-v2) · [Roadmap](ROADMAP.md) · [Documentation](#documentation) · [Contribute](#contributing-and-security)

</div>

---

## Security findings need more than a scanner alert

A scan can indicate a potential weakness. It does not prove that a vulnerability is exploitable, establish what was actually tested, or demonstrate that remediation worked.

**WHAXON** is an open-source, operator-led platform for **authorized security assessments**. It brings external tool execution, normalized findings, scope checks, supported validation, evidence, reporting, and retesting into a connected, deterministic workflow.

WHAXON is designed for security practitioners, maintainers, and researchers who want to distinguish **observations**, **supported verification results**, and **unresolved uncertainty**—without treating AI output or a tool's exit code as proof.

> [!IMPORTANT]
> **Project status: Solo-v1.0 Release Candidate.** All 7 core operator UI pages (Dashboard, Scope & Targets, Run & Orchestration, Approvals, Findings, Job Execution History, Reports) are 100% wired directly to live Engine V2 services with zero mock data. System-scoped transient unit confinement, loopback egress filtering, and cryptographic SHA-256 evidence seals are active. The Engine V2 HOLD policy has been formally lifted by operator directive for `solo-v1.0`. See [Project status](#project-status).

## At a glance

| Area | What WHAXON provides | Boundary to understand |
| --- | --- | --- |
| **Assessment tools** | Tool catalog, adapters, runner, persisted job records, and supported import paths | Tools require separate installation; catalog presence does not imply readiness |
| **Scope and authorization** | Target scope controls and approval-bound execution on supported paths | Application checks do not replace real engagement authorization or network isolation |
| **Findings** | Normalized observations, correlation, severity data, evidence references, and lifecycle tracking | A detected candidate is not automatically verified; verdicts: FIXED, STILL_VULNERABLE, INCONCLUSIVE |
| **Validation and retesting** | Supported deterministic checks, remediation outcomes, and re-queue capabilities | Unsupported cases remain uncertain or inconclusive |
| **Reports** | Assessment outputs including Markdown, HTML, PDF, and JSON evidence bundles with SHA-256 seal verification | Report completeness depends on captured evidence and actual assessment coverage |
| **Interfaces** | Full-featured CLI, live 7-page V2 browser workspace, optional TUI and desktop UI | Non-solo enterprise SaaS/PTaaS features remain cleanly deferred |
| **Engine V2** | Durable missions, plans, worker queues, provider routing, budgets, approvals, audit, and recovery controls | Transactional SQLite epochs, fail-closed transient unit isolation, and egress boundary filtering |
| **AI advisory** | Review-only plan suggestions and a durable mission-linked advisory ledger | An MCP relay is **not** model inference; AI cannot authorize or dispatch scans |

## How WHAXON approaches an assessment

```text
     Define engagement and authorized target scope
                         │
                         ▼
             Select supported capabilities
                         │
                         ▼
         Execute approved assessment steps
                         │
                         ▼
            Capture findings and raw evidence
                         │
                         ▼
         Independently validate where supported
                         │
                         ▼
             Report results and coverage gaps
                         │
                         ▼
                Remediate and retest
```

The goal is **traceable security decisions**, not the largest possible number of alerts. WHAXON distinguishes what a tool observed from what a supported check confirmed, and keeps unsupported claims visible rather than silently upgrading them to facts.

## Quick start

### Requirements

- **Python 3.11 or newer**; Linux is the primary supported target. Systemd is required for transient unit sandbox confinement and IP egress filtering.
- Git and a Python virtual environment.
- Any external security utilities you intend to use, installed and configured **separately**.
- Authorization to assess the target system or a controlled lab.

### Install for evaluation

```bash
git clone https://github.com/andreipath26/WHAXON.git
cd WHAXON

python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[web]"

whaxon doctor --json
whaxon init
whaxon scope --show
```

For detailed platform prerequisites and systemd service deployment, see [INSTALL.md](INSTALL.md) and the [operations guide](docs/OPERATIONS_MASTER.md).

### Open the local workspace

```bash
whaxon web
```

Open **[http://127.0.0.1:5001/ui-v2](http://127.0.0.1:5001/ui-v2)** in your browser. Default local credentials: `whaxon` / `whaxon`.

> [!NOTE]
> WHAXON enforces strict loopback listener boundaries (`127.0.0.1:5001`). Exposing WHAXON on external network interfaces requires TLS certificates (`WHAXON_TLS_CERT`, `WHAXON_TLS_KEY`) or explicit `WHAXON_ALLOW_INSECURE_HTTP=1` in isolated container environments.

### Explore the Engine V2 workflow service via CLI

```bash
# Display available registered capabilities and provider readiness
whaxon workflow capabilities
whaxon workflow providers

# Create a mission (does not run a scanner)
whaxon workflow mission create \
  --id lab-assessment \
  --objective "Authorized assessment of a controlled lab"

# Inspect all workflow subcommands
whaxon workflow --help
```

**Execution is deliberately separate from planning.** The V2 service requires persisted plans, appropriate approvals, and an eligible worker. Creating a mission, viewing a provider, or accepting an AI suggestion does not start an assessment.

For workflow details, see [QUICKSTART.md](QUICKSTART.md) and the [Engine V2 architecture](docs/ENGINE_V2_MASTER.md).

## Capabilities

### Tool-assisted discovery and assessment

WHAXON combines a capability catalog, adapters, and a shared execution/evidence pipeline. Supported integrations can use external tools to collect observations; each adapter has its own prerequisites and support limitations. **WHAXON does not bundle or guarantee every tool listed in its catalog.**

### Findings, independent validation, and retesting

Stored findings can be correlated, examined with context, and carried through reporting and supported retest flows. A validator should be able to explain the evidence for a decision; a successful process exit, an alert label, or model confidence alone is insufficient.

### Reports and evidence

WHAXON provides multiple report formats (Markdown, HTML, PDF, JSON evidence bundles) and preserved workflow information to help reconstruct what was attempted, what completed, and where coverage is incomplete. Every report bundle includes a verifiable cryptographic manifest seal (SHA-256 chain-of-custody).

### Operator interfaces

The headless CLI and shared service make the underlying workflows inspectable without a browser. The **V2 web workspace** provides seven fully functional operator workflows: Dashboard, Scope & Targets, Run & Orchestration, Approvals, Findings, Job Execution History, and Reports.

## Engine V2

Engine V2 provides a single, durable workflow authority used across all client interfaces and background workers.

**Key foundations include:**

- **Mission and plan lifecycle:** versioned workflow plans, dependency graphs, task progress, and durable queued run requests.
- **Controlled execution & confinement:** systemd `--system` transient units with `IPAddressDeny=any` + pinned allowances, port boundary isolation, fail-closed privilege verification, and revocation IPC signals.
- **Recovery and accountability:** persistent attempts, worker leases, transactional SQLite epochs, audit outbox queues, and conservative reconciliation of uncertain provider effects.
- **Reviewable AI boundary:** constrained proposals and mission-linked advisory messages that **cannot authorize or directly execute** a security operation.

See the [Engine V2 master reference](docs/ENGINE_V2_MASTER.md), [product roadmap](ROADMAP.md), and [release decision register](docs/ENGINE_V2_G10_RELEASE_DECISION.md).

### AI and MCP: communication is not inference

WHAXON explores a **model-API-key-free communication path** inspired by the [Zalmoxis MCP bridge](https://github.com/andreipath26/zalmoxis/tree/main/bridge):

- **MCP + OAuth** can let a compatible, authenticated AI agent exchange scoped messages with a service without using a **model API key** for the transport.
- **Inference** still requires an actual model: a supported, signed-in provider application capable of receiving a request and returning a result, or a locally hosted runtime.
- External AI recommendations remain **untrusted advisory input**. They cannot grant scope, approve a workflow, verify a finding, or dispatch security tools.

## Project status

| Milestone | Status |
| --- | --- |
| Core package, CLI and supported assessment primitives | **Ready** |
| Scope canonicalization and approval gates | **Ready** |
| Findings, reporting, and evidence manifest verification | **Ready** |
| Shared Engine V2 workflow service | **Ready** |
| Systemd transient unit confinement and egress filtering | **Ready** |
| Complete 7-page V2 operator web workspace | **Ready (Zero mocks)** |
| Solo-v1.0 release decision | **HOLD LIFTED (Authorized)** |
| Deferred Enterprise SaaS / PTaaS / BAS features | **Deferred post-v1.0** |

For the detailed acceptance record and gate status, consult the [deployment gate ledger](docs/ENGINE_V2_E6_DEPLOYMENT_GATE_LEDGER.md) and [release decision](docs/ENGINE_V2_G10_RELEASE_DECISION.md).

## Documentation

| Resource | Purpose |
| --- | --- |
| [Quick start](QUICKSTART.md) | 5-minute setup and basic usage guide |
| [Installation guide](INSTALL.md) | Platform prerequisites, virtual environments, systemd units, Docker |
| [Product roadmap](ROADMAP.md) | Canonical roadmap summary and delivery trajectory |
| [Operations guide](docs/OPERATIONS_MASTER.md) | Dependencies, local services, hardening, and deployment |
| [Engine V2 master](docs/ENGINE_V2_MASTER.md) | Architecture, lifecycle, safeguards, and integration specifications |
| [Deployment gate ledger](docs/ENGINE_V2_E6_DEPLOYMENT_GATE_LEDGER.md) | G01–G10 non-waivable release gate records |
| [Release decision register](docs/ENGINE_V2_G10_RELEASE_DECISION.md) | Formal release decision and authorization records |
| [Changelog](docs/CHANGELOG.md) | Development history |
| [Contributing](CONTRIBUTING.md) | How to propose and submit changes |
| [Security policy](SECURITY.md) | How to disclose a vulnerability privately |
| [Third-party notices](THIRD_PARTY_NOTICES.md) | External component licensing |

## Contributing and security

Contributions from security engineers, maintainers, researchers, technical writers, and testers are welcome, especially for **correctness, evidence integrity, responsible assessment workflows, integration reliability, accessibility, and reproducible tests**.

Please read [CONTRIBUTING.md](CONTRIBUTING.md) before opening a pull request; the repository uses a contributor license agreement (CLA). Use [GitHub Issues](https://github.com/andreipath26/WHAXON/issues) for bugs or proposals **that do not contain sensitive vulnerability details**.

**Security disclosures:** do not report an exploitable WHAXON vulnerability in a public issue. Follow [SECURITY.md](SECURITY.md) for the private reporting process.

## License and responsible use

WHAXON's source code is licensed under **[AGPL-3.0-or-later](LICENSE)**. Separate commercial licensing may be available; third-party components retain their own licenses and terms. See [third-party notices](THIRD_PARTY_NOTICES.md).

Use WHAXON only against systems you own or have **explicit authorization** to assess. Maintain appropriate network and organizational safeguards. Scope controls, AI-generated suggestions, and validation tools do not replace professional judgment or independently obtained authorization.

---

<div align="center">

**WHAXON — from security observations to defensible evidence.**

[Explore the roadmap](ROADMAP.md) · [Report a bug](https://github.com/andreipath26/WHAXON/issues) · [Read the security policy](SECURITY.md)

</div>
