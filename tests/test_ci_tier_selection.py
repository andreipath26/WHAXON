"""The reduced draft tier must never become release qualification."""
from scripts.ci.select_tier import GROUPS, classify


def test_documentation_and_ui_drafts_select_focused_security():
    assert classify(["docs/OPERATIONS_MASTER.md"]) == {"security"}
    assert classify(["src/whaxon/interfaces/web/templates/ui_v2_run.html"]) == {"security"}


def test_security_shared_or_unknown_changes_require_full_matrix():
    for path in (
        "src/whaxon/core/store.py",
        "src/whaxon/core/provider_authorization.py",
        "src/whaxon/security_launcher.py",
        "pyproject.toml",
        ".github/workflows/ci.yml",
        "scripts/ci/select_tier.py",
        "__unknown_change__",
    ):
        assert classify([path]) == set(GROUPS)


def test_empty_or_mixed_change_set_is_conservative():
    assert classify([]) == set(GROUPS)
    assert classify(["docs/example.md", "Dockerfile"]) == set(GROUPS)
