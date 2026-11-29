"""Integration and backend wiring verification for V2 Scope & Targets.

Verifies live API contracts, target canonicalization previews, active authorization
epochs, rule persistence, exclusion precedence, and error handling.
"""

from __future__ import annotations

import tempfile
from pathlib import Path

from whaxon.core import Core
from whaxon.interfaces.web.server import AsyncRunner, JobRegistry, create_app


def _make_test_client():
    temp_dir = tempfile.TemporaryDirectory()
    core = Core(Path(temp_dir.name))
    registry = JobRegistry(core)
    runner = AsyncRunner(core)
    app = create_app(core, registry, runner)
    app.config["TESTING"] = True
    client = app.test_client()
    return temp_dir, core, client


def test_scope_ui_route_serves_canonical_html():
    """Verify /ui-v2/scope serves the scope workspace with all wired controls."""
    temp_dir, _core, client = _make_test_client()
    try:
        resp = client.get("/ui-v2/scope")
        assert resp.status_code == 200
        assert b"targetTableBody" in resp.data
        assert b"scopeEpochInspectBtn" in resp.data
        assert b"modalTargetCanonicalPreview" in resp.data
        assert b"scopeCheckCanonicalPreview" in resp.data
        assert b"/api/scope" in resp.data
    finally:
        temp_dir.cleanup()


def test_scope_api_get_and_post_persistence():
    """Verify /api/scope returns live configuration including authorization epoch."""
    temp_dir, _core, client = _make_test_client()
    try:
        # Initial read
        resp = client.get("/api/scope")
        assert resp.status_code == 200
        data = resp.get_json()
        assert data["enabled"] is True
        assert data["engagement"] == "default"
        assert isinstance(data["in_scope"], list)
        assert isinstance(data["out_of_scope"], list)
        assert data["auth_epoch"] == 1
        assert data["revocation_in_flight"] is False

        # Persist new scope
        payload = {
            "engagement": "Engagement-Alpha",
            "enabled": True,
            "in_scope": ["target.example.corp", "10.0.0.0/24"],
            "out_of_scope": ["10.0.0.1"],
            "notes": "Authorized scope for Alpha",
        }
        post_resp = client.post("/api/scope", json=payload)
        assert post_resp.status_code == 200
        saved = post_resp.get_json()
        assert saved["engagement"] == "Engagement-Alpha"
        assert "target.example.corp" in saved["in_scope"]
        assert "10.0.0.0/24" in saved["in_scope"]
        assert "10.0.0.1" in saved["out_of_scope"]
        assert saved["auth_epoch"] == 1

        # Re-fetch verifies persistence
        resp2 = client.get("/api/scope")
        assert resp2.status_code == 200
        assert resp2.get_json()["engagement"] == "Engagement-Alpha"
    finally:
        temp_dir.cleanup()


def test_scope_api_validation_and_disable_guard():
    """Verify /api/scope rejects malformed rules and requires confirmation to disable."""
    temp_dir, _core, client = _make_test_client()
    try:
        # Rejects malformed rule
        bad_resp = client.post("/api/scope", json={
            "engagement": "Test",
            "enabled": True,
            "in_scope": ["not a valid rule @@@ !!!"],
            "out_of_scope": [],
            "notes": "",
        })
        assert bad_resp.status_code == 400
        assert "invalid scope rule" in bad_resp.get_json()["error"]

        # Requires confirm_disable=True
        disable_attempt = client.post("/api/scope", json={
            "engagement": "Test",
            "enabled": False,
            "in_scope": ["192.168.1.1"],
            "out_of_scope": [],
            "notes": "",
        })
        assert disable_attempt.status_code == 400
        assert "confirm_disable" in disable_attempt.get_json()["error"]

        # Disabling succeeds with confirm_disable
        disable_confirmed = client.post("/api/scope", json={
            "engagement": "Test",
            "enabled": False,
            "confirm_disable": True,
            "in_scope": ["192.168.1.1"],
            "out_of_scope": [],
            "notes": "",
        })
        assert disable_confirmed.status_code == 200
        assert disable_confirmed.get_json()["enabled"] is False
    finally:
        temp_dir.cleanup()


def test_scope_canonicalization_api():
    """Verify /api/v2/scope/canonicalize previews canonical identity and kind."""
    temp_dir, _core, client = _make_test_client()
    try:
        # URL input
        r1 = client.post("/api/v2/scope/canonicalize", json={"target": "https://Sub.TARGET-ORG.com:8443/api/v1"})
        assert r1.status_code == 200
        d1 = r1.get_json()
        assert d1["canonical"] == "sub.target-org.com"
        assert d1["kind"] == "url"
        assert d1["valid"] is True

        # Hostname input
        r1_host = client.post("/api/v2/scope/canonicalize", json={"target": "api.target-org.corp"})
        assert r1_host.status_code == 200
        d1_host = r1_host.get_json()
        assert d1_host["canonical"] == "api.target-org.corp"
        assert d1_host["kind"] == "host"
        assert d1_host["valid"] is True

        # IP address
        r2 = client.post("/api/v2/scope/canonicalize", json={"target": "192.168.10.5"})
        assert r2.status_code == 200
        d2 = r2.get_json()
        assert d2["canonical"] == "192.168.10.5"
        assert d2["kind"] == "ip"
        assert d2["valid"] is True

        # CIDR subnet
        r3 = client.post("/api/v2/scope/canonicalize", json={"target": "10.24.0.0/16"})
        assert r3.status_code == 200
        d3 = r3.get_json()
        assert d3["canonical"] == "10.24.0.0/16"
        assert d3["kind"] == "subnet"
        assert d3["valid"] is True

        # Rejects empty target
        r4 = client.post("/api/v2/scope/canonicalize", json={"target": ""})
        assert r4.status_code == 400
    finally:
        temp_dir.cleanup()


def test_scope_preflight_check_returns_canonical_and_enforces():
    """Verify /api/scope/check returns verdicts with canonical identity and rule matches."""
    temp_dir, _core, client = _make_test_client()
    try:
        # 1. Hostname-only scope
        client.post("/api/scope", json={
            "engagement": "Hostname-Engagement",
            "enabled": True,
            "in_scope": ["*.example.com"],
            "out_of_scope": ["admin.example.com"],
            "notes": "",
        })

        # In-scope hostname check
        c1 = client.post("/api/scope/check", json={"target": "api.example.com"})
        assert c1.status_code == 200
        v1 = c1.get_json()
        assert v1["allowed"] is True
        assert v1["canonical_target"] == "api.example.com"
        assert v1["matched_rule"] == "*.example.com"

        # Explicit exclusion check (takes precedence)
        c2 = client.post("/api/scope/check", json={"target": "admin.example.com"})
        assert c2.status_code == 200
        v2 = c2.get_json()
        assert v2["allowed"] is False
        assert v2["canonical_target"] == "admin.example.com"
        assert v2["matched_rule"] == "admin.example.com"

        # 2. IP / CIDR scope
        client.post("/api/scope", json={
            "engagement": "Subnet-Engagement",
            "enabled": True,
            "in_scope": ["10.0.0.0/24"],
            "out_of_scope": ["10.0.0.1"],
            "notes": "",
        })

        # In-subnet check
        c3 = client.post("/api/scope/check", json={"target": "10.0.0.5"})
        assert c3.status_code == 200
        v3 = c3.get_json()
        assert v3["allowed"] is True
        assert v3["canonical_target"] == "10.0.0.5"
        assert v3["matched_rule"] == "10.0.0.0/24"

        # Explicitly excluded IP in subnet
        c4 = client.post("/api/scope/check", json={"target": "10.0.0.1"})
        assert c4.status_code == 200
        v4 = c4.get_json()
        assert v4["allowed"] is False
        assert v4["matched_rule"] == "10.0.0.1"
    finally:
        temp_dir.cleanup()



def test_scope_authorization_epoch_inspection_and_advance():
    """Verify /api/v2/scope/authorization inspects and advances active epochs."""
    temp_dir, _core, client = _make_test_client()
    try:
        # Initial authorization inspect
        resp = client.get("/api/v2/scope/authorization")
        assert resp.status_code == 200
        info = resp.get_json()
        assert info["auth_epoch"] == 1
        assert info["revocation_in_flight"] is False
        assert info["scope_enabled"] is True

        # Advance authorization epoch
        adv_resp = client.post("/api/v2/scope/authorization/epoch/advance", json={
            "reason": "Scope boundary rotation",
        })
        assert adv_resp.status_code == 200
        adv_data = adv_resp.get_json()
        assert adv_data["auth_epoch"] == 2
        assert adv_data["reason"] == "Scope boundary rotation"

        # Inspect reflects the incremented epoch
        resp2 = client.get("/api/v2/scope/authorization")
        assert resp2.status_code == 200
        assert resp2.get_json()["auth_epoch"] == 2

        # /api/scope also reflects updated epoch
        scope_resp = client.get("/api/scope")
        assert scope_resp.status_code == 200
        assert scope_resp.get_json()["auth_epoch"] == 2
    finally:
        temp_dir.cleanup()
