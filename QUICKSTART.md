# WHAXON Quick Start Guide

Get up and running with WHAXON in five minutes.

---

## 1. Initialize Engagement & Scope

WHAXON requires explicit authorization boundaries before running any security assessment tool.

```bash
# Generate default local scope configuration (data/scope.json)
whaxon init

# Verify active scope
whaxon scope --show
```

By default, `data/scope.json` permits local loopback (`127.0.0.1/8`, `::1`) and RFC1918 private subnets. Edit `data/scope.json` to add your explicitly authorized target IPs, hostnames, and CIDR ranges.

---

## 2. Launch the Web Workspace

Start the local operator workspace:

```bash
whaxon web
```

Open **[http://127.0.0.1:5001/ui-v2](http://127.0.0.1:5001/ui-v2)** in your browser. Default local credentials: `whaxon` / `whaxon`.

### Core Operator UI Pages

All 7 core operator interfaces are connected directly to live Engine V2 services:

1. **Dashboard (`/ui-v2`):** Real-time posture KPIs, active missions, quick actions, and tool readiness summary.
2. **Scope & Targets (`/ui-v2/scope`):** Manage in-scope CIDRs, excluded targets, target tags, and verification rules.
3. **Run & Orchestration (`/ui-v2/run`):** Interactive execution planner, tool selection, target parameterization, and batch dispatch.
4. **Approvals (`/ui-v2/approvals`):** Review pending tool execution requests, parameter diffs, security impacts, and grant/deny authorizations.
5. **Findings (`/ui-v2/findings`):** Inspect normalized security observations, triage status, verification verdicts (FIXED, STILL_VULNERABLE, INCONCLUSIVE), and cryptographic evidence seals.
6. **Job History (`/ui-v2/history`):** Audit executed tool jobs, stdout/stderr logs, durations, exit codes, and trigger safe re-queues.
7. **Reports (`/ui-v2/reports`):** Generate multi-format executive summaries (Markdown, HTML, PDF, JSON), verify cryptographic manifests, and download evidence archives.

---

## 3. Headless CLI Workflow

Prefer working from the terminal? WHAXON provides full headless CLI parity:

### Check Tool Capabilities

```bash
# View all registered and bound security adapters
whaxon workflow capabilities
whaxon workflow providers
```

### Create and Manage Missions

```bash
# Create a new mission
whaxon workflow mission create \
  --id lab-assessment-01 \
  --objective "Assess lab perimeter"

# List active missions
whaxon workflow mission list
```

### Query Findings and Verification Status

```bash
# List all recorded findings
whaxon findings

# View raw JSON findings
whaxon findings --json
```

### Generate and Verify Reports

```bash
# Export assessment report to Markdown
whaxon report --engagement default --format md --out report.md

# Generate sealed evidence bundle (.whaxon) and verify cryptographic manifest
whaxon report --engagement default --format whaxon --out report.whaxon
whaxon report --verify report.whaxon
```

---

## 4. Diagnostic Doctor

Verify dependencies, network confinement boundaries, and tool status at any time:

```bash
whaxon doctor
```
