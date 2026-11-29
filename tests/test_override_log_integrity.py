from __future__ import annotations

import pytest

from whaxon.core import override_log


@pytest.mark.parametrize("field", ["tool_id", "target", "program"])
@pytest.mark.parametrize("bad", ["a\tb", "a\nb", "a\rb", "a\x00b", "a\u2028b", 42])
def test_override_rejects_malformed_fields_without_mutation(tmp_path, field, bad):
    assert override_log.log_override(tmp_path, "fixture", "local")
    path = override_log.log_path(tmp_path)
    original = path.read_bytes()
    fields = {"tool_id": "fixture", "target": "local", "program": "example"}
    fields[field] = bad
    assert override_log.log_override(tmp_path, **fields) is False
    assert path.read_bytes() == original
    assert len(override_log.read_overrides(tmp_path)) == 1


def test_override_preserves_valid_three_and_four_field_records(tmp_path):
    assert override_log.log_override(tmp_path, "fixture", "local")
    assert override_log.log_override(tmp_path, "fixture", "local", program="example")
    records = override_log.read_overrides(tmp_path)
    assert len(records) == 2
    assert records[0]["program"] == ""
    assert records[1]["program"] == "example"


def test_override_reports_fsync_failure(tmp_path, monkeypatch):
    def fail_sync(_fd):
        raise OSError("injected audit durability failure")

    monkeypatch.setattr(override_log.os, "fsync", fail_sync)
    assert override_log.log_override(tmp_path, "fixture", "local") is False
