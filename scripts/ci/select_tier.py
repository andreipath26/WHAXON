"""Conservative draft CI selection; full qualification is never optional."""
from __future__ import annotations

import json
import os
from urllib.request import Request, urlopen

GROUPS = ("deployment", "packaging", "providers", "security")


def classify(paths: list[str]) -> set[str]:
    """Unrecognized/shared changes deliberately select all integration groups."""
    selected = {"security"}
    if not paths:
        return set(GROUPS)
    for path in paths:
        if path.startswith("docs/") and path.endswith((".md", ".csv")):
            continue
        if path in {"README.md", "AGENTS.md", "CONTRIBUTING.md"}:
            continue
        if path.startswith("src/whaxon/interfaces/web/templates/"):
            continue
        if path.startswith("src/whaxon/interfaces/web/static/"):
            continue
        if path.startswith("tests/test_web_ui_v2_") and path.endswith(".py"):
            continue
        # Core, authorization, shared dependencies, workflows, renamed/deleted
        # paths and any other uncertain change use the conservative full suite.
        return set(GROUPS)
    return selected


def fetch_paths(event: dict) -> list[str]:
    """Get complete PR filenames, checking the event head/base before and after."""
    pr = event["pull_request"]
    root = os.environ["GITHUB_API_URL"]
    repo = os.environ["GITHUB_REPOSITORY"]
    token = os.environ["GH_TOKEN"]
    endpoint = f"{root}/repos/{repo}/pulls/{pr['number']}"

    def read(url):
        request = Request(url, headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
        })
        with urlopen(request, timeout=20) as response:
            return json.load(response)

    def check_current():
        current = read(endpoint)
        if (current["head"]["sha"] != pr["head"]["sha"]
                or current["base"]["sha"] != pr["base"]["sha"]):
            raise ValueError("PR changed during classification")
        return current["changed_files"]

    count = check_current()
    if not 0 < count <= 3000:
        raise ValueError("PR file list unavailable or too large")
    paths = []
    seen = 0
    for page in range(1, (count + 99) // 100 + 1):
        batch = read(f"{endpoint}/files?per_page=100&page={page}")
        seen += len(batch)
        for item in batch:
            paths.append(item["filename"])
            if item.get("previous_filename"):
                paths.append(item["previous_filename"])
            if item.get("status") in {"removed", "renamed"}:
                # Even a removed docs file can have a test dependency.
                paths.append("__unknown_change__")
    if seen != count or check_current() != count:
        raise ValueError("incomplete PR file list")
    return paths


def main() -> None:
    with open(os.environ["GITHUB_EVENT_PATH"], encoding="utf-8") as stream:
        event = json.load(stream)
    draft = (
        os.environ["GITHUB_EVENT_NAME"] == "pull_request"
        and event.get("pull_request", {}).get("draft") is True
    )
    selected = set(GROUPS)
    if draft:
        try:
            selected = classify(fetch_paths(event))
        except (OSError, ValueError, KeyError, TypeError):
            # Any API failure or uncertainty costs time, never coverage.
            selected = set(GROUPS)
    full = not draft or selected == set(GROUPS)
    versions = ["3.11", "3.12", "3.13"] if full else ["3.12"]
    outputs = {
        "full": str(full).lower(),
        "draft": str(draft).lower(),
        "versions": json.dumps(versions),
        **{group: str(group in selected).lower() for group in GROUPS},
    }
    with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as stream:
        for key, value in outputs.items():
            stream.write(f"{key}={value}\n")


if __name__ == "__main__":
    main()
