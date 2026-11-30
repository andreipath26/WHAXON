# WHAXON Installation Guide

This guide describes how to install and configure WHAXON for local evaluation, development, or production operation.

---

## Prerequisites

- **Operating System:** Linux is the primary supported operating system (Ubuntu 22.04/24.04, Debian 12, Kali Linux, Fedora). Systemd is required for transient unit confinement and cgroup-level network egress filtering.
- **Python:** Python 3.11, 3.12, or 3.13.
- **System Utilities:** `git`, `systemd`, `ca-certificates`.
- **Target Tools (Optional):** External scanning utilities (`nmap`, `nuclei`, `ffuf`, `sqlmap`, `gobuster`, `nikto`, `whois`, `dig`) installed via standard package managers.

---

## 1. Local Development / Evaluation Setup

### Clone Repository

```bash
git clone https://github.com/andreipath26/WHAXON.git
cd WHAXON
```

### Create Virtual Environment

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install --upgrade pip setuptools wheel
```

### Install Package with Extras

Choose the extra features you need:

```bash
# Minimal web interface (recommended default)
pip install -e ".[web]"

# Full installation including TUI, GUI, Web, and development tools
pip install -e ".[tui,gui,web,dev]"
```

Available extras:
- `[web]`: Flask, Waitress, Gunicorn, bcrypt, markdown (browser interface)
- `[tui]`: Textual, Rich (terminal interface)
- `[gui]`: PySide6 (desktop interface)
- `[metasploit]`: pymetasploit3 (Metasploit RPC integration)
- `[dev]`: pytest, ruff, mypy, build, playwright (testing & linting)

### Verify Environment Readiness

Run the built-in diagnostic doctor:

```bash
whaxon doctor
# Or formatted as JSON:
whaxon doctor --json
```

---

## 2. Security & Network Boundary Configuration

By default, WHAXON binds strictly to `127.0.0.1:5001`.

### Local Development / Loopback

When running on `127.0.0.1`, default credentials (`whaxon` / `whaxon`) are permitted for rapid evaluation.

### Non-Loopback Network Deployment

To bind to external interfaces (`0.0.0.0` or a specific network interface), WHAXON enforces security boundaries:

1. **TLS Encryption (Mandatory for non-loopback):**
   ```bash
   export WHAXON_HOST="0.0.0.0"
   export WHAXON_PORT="5001"
   export WHAXON_TLS_CERT="/etc/ssl/certs/whaxon.crt"
   export WHAXON_TLS_KEY="/etc/ssl/private/whaxon.key"
   export WHAXON_AUTH_USER="admin"
   export WHAXON_AUTH_PASS="your-strong-password"
   ```

2. **Insecure Lab Override (Container / Air-Gapped Testbeds Only):**
   If deploying behind an external TLS reverse proxy or inside an isolated container testbed:
   ```bash
   export WHAXON_ALLOW_INSECURE_HTTP=1
   ```

---

## 3. Systemd Production Services

WHAXON provides systemd service definitions in `src/whaxon/data/systemd/`:

1. **`whaxon.service`**: Web application and API service.
2. **`whaxon-workflow-worker.service`**: Background worker processing durable task queues with transactional leases.
3. **`whaxon-provider-egress.service`**: Loopback egress filtering proxy enforcing scope and port isolation.

### Installing Units

```bash
sudo cp src/whaxon/data/systemd/whaxon*.service /etc/systemd/system/
sudo cp src/whaxon/data/sysusers.d/whaxon-provider-egress.conf /etc/sysusers.d/
sudo systemctl daemon-reload

# Enable and start services
sudo systemctl enable --now whaxon-provider-egress.service
sudo systemctl enable --now whaxon-workflow-worker.service
sudo systemctl enable --now whaxon.service
```

---

## 4. Docker Deployment

A production-ready Dockerfile is provided:

```bash
# Build container image
docker build -t whaxon:latest .

# Run container (exposing loopback on host)
docker run -d --name whaxon \
  -p 127.0.0.1:5001:5001 \
  -v $(pwd)/data:/data \
  whaxon:latest
```

---

## Next Steps

See [QUICKSTART.md](QUICKSTART.md) to initialize your target scope and execute your first assessment.
