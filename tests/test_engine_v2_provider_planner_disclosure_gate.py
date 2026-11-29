from __future__ import annotations

from whaxon.ai.providers.llm import LLMProvider


class _RemoteBackend:
    name = "remote-test"
    requires_broker_authorization = True

    def __init__(self):
        self.calls = 0

    def available(self):
        return True, ""

    def chat(self, _messages, timeout=60.0, authorization_context=None):
        self.calls += 1
        return '{"kind":"stop","rationale":"model output"}'


def test_remote_planner_without_persisted_disclosure_context_is_disabled():
    backend = _RemoteBackend()
    provider = LLMProvider(backend)

    audit = provider.audit_prompt("analyze target.example.test")
    action = provider.plan_step(
        "analyze target.example.test", [], [], {}, step=1, max_steps=1,
    )

    assert audit["feasible"] is False
    assert "disclosure authorization" in audit["reason"]
    assert action.kind == "ask_human"
    assert "without persisted disclosure authorization" in action.rationale
    assert backend.calls == 0
