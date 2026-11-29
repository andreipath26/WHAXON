"""Core provider qualification & contract verification for Engine V2 Phase 5.

Verifies the primary admitted catalog providers:
- Nmap
- Nuclei
- ffuf
- SQLMap
- Gobuster

Covers input/output contracts, execution isolation, deterministic result
normalization, conservative error handling, and recovery classification.
"""

from __future__ import annotations

import asyncio
from types import SimpleNamespace

import pytest

from whaxon.adapters.ffuf import FfufAdapter
from whaxon.adapters.gobuster import GobusterAdapter
from whaxon.adapters.nmap import NmapAdapter
from whaxon.adapters.nuclei import NucleiAdapter
from whaxon.adapters.sqlmap import SqlmapAdapter
from whaxon.core.capabilities import CapabilityRegistry
from whaxon.core.provider_execution import (
    RESULT_ONLY_RECOVERY_CAPABILITY_IDS,
    provider_capability_identity_is_known,
    provider_supports_result_only_recovery,
    provider_tool_id_for_capability,
)
from whaxon.core.providers import (
    _CATALOG_TARGETS,
    CatalogAdapterProvider,
    _provider_process_environment,
    _target_type,
)
from whaxon.core.workflow import WorkflowTask

CORE_FIVE_PROVIDERS = ("nmap", "nuclei", "ffuf", "sqlmap", "gobuster")


# ==============================================================================
# 1. Input/Output Contracts & Target Classification
# ==============================================================================


def test_core_five_providers_are_admitted_in_catalog():
    for tool_id in CORE_FIVE_PROVIDERS:
        assert tool_id in _CATALOG_TARGETS, f"{tool_id} must be in _CATALOG_TARGETS"
        capability_id = f"tool.{tool_id}"
        assert provider_capability_identity_is_known(capability_id)
        assert provider_tool_id_for_capability(capability_id) == tool_id


def test_core_five_target_types_enforced():
    # Nmap & Gobuster accept hostname or IP; reject URL
    assert _target_type("example.com") == "hostname"
    assert _target_type("192.0.2.1") == "ip"
    with pytest.raises(ValueError):
        # Nmap and Gobuster do not admit URL targets in catalog bindings
        assert "url" not in _CATALOG_TARGETS["nmap"]
        assert "url" not in _CATALOG_TARGETS["gobuster"]

    # ffuf, nuclei, sqlmap require URL targets
    for tool_id in ("ffuf", "nuclei", "sqlmap"):
        assert _CATALOG_TARGETS[tool_id] == ("url",)

    assert _target_type("https://example.com/api") == "url"
    assert _target_type("http://192.0.2.1:8080/path") == "url"

    # URL parser rejects malformed schemes, credentials, and fragments
    with pytest.raises(ValueError, match="unsupported URL target"):
        _target_type("ftp://example.com/file")
    with pytest.raises(ValueError, match="unsupported URL target"):
        _target_type("http://admin:secret@example.com/")
    with pytest.raises(ValueError, match="unsupported URL target"):
        _target_type("https://example.com/page#fragment")


# ==============================================================================
# 2. Execution Isolation & Sanitized Subprocess Environment
# ==============================================================================


def test_provider_process_environment_isolation(monkeypatch):
    monkeypatch.setenv("PATH", "/usr/bin:/bin")
    monkeypatch.setenv("HTTP_PROXY", "http://evil-proxy:8080")
    monkeypatch.setenv("HTTPS_PROXY", "http://evil-proxy:8080")
    monkeypatch.setenv("ALL_PROXY", "socks5://evil-proxy:1080")
    monkeypatch.setenv("PYTHONPATH", "/malicious/lib")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "SECRET_KEY_123")
    monkeypatch.setenv("WHAXON_TOKEN", "BEARER_TOKEN_ABC")

    env = _provider_process_environment(isolated_home="/tmp/isolated-home")
    assert env["PATH"] == "/usr/bin:/bin"
    assert env["HOME"] == "/tmp/isolated-home"
    assert "HTTP_PROXY" not in env
    assert "HTTPS_PROXY" not in env
    assert "ALL_PROXY" not in env
    assert "PYTHONPATH" not in env
    assert "AWS_SECRET_ACCESS_KEY" not in env
    assert "WHAXON_TOKEN" not in env


# ==============================================================================
# 3. Deterministic Result Normalization Across the Core 5 Tools
# ==============================================================================


def test_nmap_adapter_normalization():
    lines = [
        ("stdout", "22/tcp   open  ssh     OpenSSH 8.2p1"),
        ("stdout", "80/tcp   open  http    Apache httpd 2.4.41"),
        ("stdout", "443/tcp  open  ssl/http Apache httpd 2.4.41"),
    ]
    findings = NmapAdapter().parse(lines)
    assert len(findings) == 3
    by_port = {f.data["port"]: f for f in findings}
    assert by_port[22].severity == "medium"
    assert by_port[22].cwe == "CWE-287"
    assert by_port[22].cvss == 5.3
    assert "SSH" in by_port[22].remediation
    assert by_port[80].severity == "info"
    assert by_port[443].severity == "info"


def test_nuclei_adapter_normalization():
    lines = [
        ("stdout", "[critical] [CVE-2021-44228] https://target.example.com/api"),
        ("stdout", "[high] [sqli-error-based] https://target.example.com/search?id=1"),
        ("stdout", "[medium] [exposed-git-config] https://target.example.com/.git/config"),
        ("stdout", "[info] [tech-detect:nginx] https://target.example.com/"),
    ]
    findings = NucleiAdapter().parse(lines)
    assert len(findings) == 4
    cve = next(f for f in findings if f.data["template"] == "CVE-2021-44228")
    assert cve.severity == "critical"
    assert cve.cvss == 9.8
    assert cve.cwe == "CWE-1395"

    sqli = next(f for f in findings if f.data["template"] == "sqli-error-based")
    assert sqli.severity == "high"
    assert sqli.cvss == 7.5
    assert sqli.cwe == "CWE-89"

    git = next(f for f in findings if f.data["template"] == "exposed-git-config")
    assert git.severity == "medium"
    assert git.cvss == 5.3
    assert git.cwe == "CWE-200"


def test_ffuf_adapter_normalization():
    lines = [
        ("stdout", "admin                  [Status: 200, Size: 1234]"),
        ("stdout", "login                  [Status: 301, Size: 0]"),
        ("stdout", "secret                 [Status: 403, Size: 512]"),
        ("stdout", "missing                [Status: 404, Size: 0]"),
    ]
    findings = FfufAdapter().parse(lines)
    assert len(findings) == 3  # 404 is filtered out
    admin = next(f for f in findings if f.data["path"] == "admin")
    assert admin.severity == "info"
    assert admin.data["status"] == 200
    assert "does not establish" in admin.impact


def test_sqlmap_adapter_normalization():
    lines = [
        ("stdout", "Parameter: cat (GET)"),
        ("stdout", "    Type: boolean-based blind"),
        ("stdout", "    Title: AND boolean-based blind"),
        ("stdout", "    Payload: cat=1 AND 5555=5555"),
        ("stdout", "current database: 'target_db'"),
    ]
    findings = SqlmapAdapter().parse(lines)
    sqli = next(f for f in findings if f.kind == "sqli")
    assert sqli.severity == "critical"
    assert sqli.cwe == "CWE-89"
    assert sqli.data["parameter"] == "cat"
    assert sqli.data["type"] == "boolean-based blind"

    db_info = next(f for f in findings if f.kind == "sqli_info")
    assert db_info.data["value"] == "target_db"


def test_gobuster_adapter_normalization():
    lines = [
        ("stdout", "/admin                (Status: 200) [Size: 1024]"),
        ("stdout", "/dashboard            (Status: 302) [Size: 0]"),
        ("stdout", "/hidden               (Status: 403) [Size: 256]"),
        ("stdout", "/notfound             (Status: 404) [Size: 0]"),
    ]
    findings = GobusterAdapter().parse(lines)
    assert len(findings) == 3  # 404 filtered
    admin = next(f for f in findings if f.data["path"] == "/admin")
    assert admin.severity == "info"
    assert admin.data["status"] == 200
    assert "does not establish" in admin.impact


# ==============================================================================
# 4. Conservative Error Handling, Output Sealing & Non-zero Exit Fencing
# ==============================================================================


class _MockCatalog:
    def __init__(self, tools):
        self._tools = {t.id: t for t in tools}

    def list(self):
        return list(self._tools.values())

    def get(self, tool_id):
        return self._tools.get(tool_id)


class _MockRunner:
    def __init__(self, exit_code=0, error=None):
        self.exit_code = exit_code
        self.error = error
        self.run_calls = []

    async def run_tool(self, **kwargs):
        self.run_calls.append(kwargs)
        return kwargs["job_id"]


class _MockStore:
    def __init__(self, exit_code=0, error=None):
        self.exit_code = exit_code
        self.error = error
        self.sealed = False

    def mark_engine_v2_execution_job(self, job_id, manifest=None):
        pass

    def seal_engine_v2_provider_result(self, job_id):
        self.sealed = True
        return True

    def get(self, job_id):
        return {
            "id": job_id,
            "tool": "nmap",
            "target": "192.0.2.10",
            "status": "finished" if self.exit_code == 0 and not self.error else "failed",
            "exit_code": self.exit_code,
            "duration_s": 1.25,
            "error": self.error,
        }

    def get_findings(self, job_id):
        return [{"kind": "open_port", "data": {"port": 80}}]


def test_catalog_dispatch_seals_on_success():
    tool = SimpleNamespace(
        id="nmap",
        available=True,
        binary="nmap",
        category="recon",
        transport="cli",
    )
    store = _MockStore(exit_code=0)
    runner = _MockRunner(exit_code=0)
    registry = CapabilityRegistry()
    provider = CatalogAdapterProvider(
        catalog=_MockCatalog([tool]),
        runner=runner,
        store=store,
        registry=registry,
    )

    task = WorkflowTask(
        "task-1",
        "tool.nmap",
        "192.0.2.10",
        permissions=("network.scan",),
        impact="moderate",
    )
    res = asyncio.run(provider.dispatch(task))
    assert res["exit_code"] == 0
    assert store.sealed is True
    assert res["tool_id"] == "nmap"
    assert "findings" in res


def test_catalog_dispatch_refuses_to_seal_on_nonzero_exit():
    tool = SimpleNamespace(
        id="nmap",
        available=True,
        binary="nmap",
        category="recon",
        transport="cli",
    )
    store = _MockStore(exit_code=1)
    runner = _MockRunner(exit_code=1)
    registry = CapabilityRegistry()
    provider = CatalogAdapterProvider(
        catalog=_MockCatalog([tool]),
        runner=runner,
        store=store,
        registry=registry,
    )

    task = WorkflowTask(
        "task-1",
        "tool.nmap",
        "192.0.2.10",
        permissions=("network.scan",),
        impact="moderate",
    )
    with pytest.raises(RuntimeError, match="failed"):
        asyncio.run(provider.dispatch(task))
    assert store.sealed is False


def test_catalog_dispatch_handles_timeout_conservatively():
    tool = SimpleNamespace(
        id="nmap",
        available=True,
        binary="nmap",
        category="recon",
        transport="cli",
    )
    store = _MockStore(exit_code=0, error="timeout")
    runner = _MockRunner(exit_code=0)
    registry = CapabilityRegistry()
    provider = CatalogAdapterProvider(
        catalog=_MockCatalog([tool]),
        runner=runner,
        store=store,
        registry=registry,
    )

    task = WorkflowTask(
        "task-1",
        "tool.nmap",
        "192.0.2.10",
        permissions=("network.scan",),
        impact="moderate",
    )
    with pytest.raises(TimeoutError):
        asyncio.run(provider.dispatch(task))
    assert store.sealed is False


# ==============================================================================
# 5. Recovery Classification: Observational vs. Stateful Injection
# ==============================================================================


def test_observational_providers_permit_result_only_recovery():
    # Passive / observational discovery tools admit result-only recovery
    for tool_id in ("nmap", "nuclei", "ffuf", "gobuster"):
        capability_id = f"tool.{tool_id}"
        assert provider_supports_result_only_recovery(capability_id) is True, (
            f"{capability_id} should be in RESULT_ONLY_RECOVERY_CAPABILITY_IDS"
        )


def test_sqlmap_active_injection_strictly_requires_manual_reconciliation():
    # SQLMap is an active stateful injection tool and must NEVER be automatically
    # replayed or blindly recovered without explicit operator reconciliation.
    assert provider_supports_result_only_recovery("tool.sqlmap") is False
    assert provider_supports_result_only_recovery("web.sql_injection.assess") is False
    assert "tool.sqlmap" not in RESULT_ONLY_RECOVERY_CAPABILITY_IDS
    assert "web.sql_injection.assess" not in RESULT_ONLY_RECOVERY_CAPABILITY_IDS
