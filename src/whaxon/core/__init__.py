"""WHAXON core — headless, UI-agnostic."""
from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any

from .catalog import ToolCatalog
from .events import (
    CoverageSkipped,
    EventBus,
    JobFailed,
    JobFindings,
    JobFinished,
    JobOutput,
    JobStarted,
)
from .msf import MSFClient
from .msf_tracker import MSFTracker
from .runner import ToolRunner
from .scope import ScopeManager
from .store import JobStore


class Core:
    """Single entry point for every interface. Holds no UI state."""

    def __init__(self, data_dir: Path) -> None:
        self.data_dir = Path(data_dir)
        self.bus = EventBus()
        self.catalog = ToolCatalog(self.bus, self.data_dir / "tools.json")
        self.scope = ScopeManager(self.data_dir / "scope.json")
        from .settings import Settings
        self.settings = Settings(self.data_dir / "settings.json")
        # Phase E.2: a resolver that queries live portfwd state on demand.
        # Returns None on any MSF failure, so the runner behaves normally
        # when Metasploit is not running.
        from .routes import live_resolver
        _route_resolver = live_resolver()
        # Local vulnerability database (CVSS / EPSS / CISA KEV). Used by the
        # severity resolver to set finding severity from CVSS when a CVE is
        # present. See docs/report-redesign.md section 1e.
        from .vulndb import VulnDB
        self.vulndb = VulnDB(self.data_dir / "vulndb.db")
        self.runner = ToolRunner(self.bus, self.catalog, self.scope,
                                 route_resolver=_route_resolver,
                                 vulndb=self.vulndb)
        # SQLite-backed persistence for all UIs
        state_path = self.data_dir / "whaxon.db"
        self.store = JobStore(state_path)
        from .workflow_requests import WorkflowRunQueue
        self.workflow_requests = WorkflowRunQueue(self.store)
        from .ai_advisory import AIAdvisoryLedger
        self.ai_advisories = AIAdvisoryLedger(self.store)
        self.runner.bind_session_lookup(self.store.get_session)
        # Subscribe the persister FIRST so every other JobFindings consumer
        # (correlator, suggester, automator) sees findings already in the store.
        self._wire_store()
        # Cross-finding correlation (deterministic, no AI).
        from .correlator import Correlator
        self.correlator = Correlator(self.bus, self.store)
        self.correlator.attach()

        # Attach next-step suggestions from adapters to findings.
        from .suggester import Suggester
        def _adapter_lookup(tool_id):
            try:
                from ..adapters import get_adapter
                return get_adapter(tool_id)
            except Exception:
                return None
        self.suggester = Suggester(self.bus, self.store, _adapter_lookup)
        self.suggester.attach()

        # Deterministic auto-chain rules (nmap -> nikto per web port).
        from .automation import Automator
        self.automator = Automator(self.bus, self.store, self.runner)
        self.automator.attach()
        # Recon: passive checks that flow through the same event pipeline.
        from . import recon_checks as _rc
        from .recon import ReconRunner
        self.recon = ReconRunner(
            scope=self.scope,
            bus=self.bus,
            resolver=self.runner._resolve_findings,
        )
        self.recon.register("dns", _rc.check_dns)
        self.recon.register("ssl", _rc.check_ssl)
        self.recon.register("headers", _rc.check_headers)
        self.recon.register("tech", _rc.check_tech)
        self.recon.register("robots", _rc.check_robots)
        self.recon.register("security_txt", _rc.check_security_txt)
        self.recon.register("cookies", _rc.check_cookies)
        self.recon.register("redirects", _rc.check_redirects)
        self.recon.register("waf", _rc.check_waf)
        self.recon.register("dns_full", _rc.check_dns_full)
        # Metasploit RPC + session tracker
        self.msf = MSFClient()
        self.msf_tracker = MSFTracker(self.bus, self.store, self.msf)
        # A PyPI installation must work from an arbitrary working directory.
        # Seed the user data directory from the packaged catalog on first run;
        # never overwrite an operator's existing tools.json.
        if not self.catalog.path.exists():
            packaged_catalog = Path(__file__).parent.parent / "data" / "tools.json"
            if packaged_catalog.is_file():
                self.data_dir.mkdir(parents=True, exist_ok=True)
                try:
                    self.catalog.path.write_text(
                        packaged_catalog.read_text(encoding="utf-8"),
                        encoding="utf-8",
                    )
                except OSError as exc:
                    raise RuntimeError(
                        f"cannot initialize tool catalog at {self.catalog.path}: {exc}"
                    ) from exc

        # Scope enforcement
        if self.catalog.path.exists():
            self.catalog.load()

        # Engine v2 uses the same catalog, runner, adapter parser and event store
        # as the existing interfaces. Bounded verification and the opt-in,
        # fixed-target lab provider have separate approval-bound contracts.
        from .capabilities import CapabilityRegistry
        from .dns_full_v2 import DnsFullPostureProvider
        from .headers_v2 import HeadersReconProvider
        from .http_recon_v2 import PassiveHttpsReconProvider
        from .lab_access import MetasploitableLabAccessProvider
        from .providers import (
            BoundProviderRouter,
            CatalogAdapterProvider,
            FindingVerificationProvider,
            SemanticOperationProvider,
        )
        from .recon_v2 import PassiveDnsReconProvider
        from .redirect_recon_v2 import RedirectObservationProvider
        from .robots_recon_v2 import RobotsReconProvider
        from .security_txt_v2 import SecurityTxtReconProvider
        from .tls_cert_v2 import TlsCertificateProvider
        self.capabilities = CapabilityRegistry(self.store)
        catalog_provider = CatalogAdapterProvider(
            catalog=self.catalog,
            runner=self.runner,
            store=self.store,
            registry=self.capabilities,
            suppress_legacy_followup=self.automator.suppress_legacy_followup,
        )
        verification_provider = FindingVerificationProvider(
            store=self.store, registry=self.capabilities, scope=self.scope,
            authorize_task=self.authorize_workflow_task_for_plan,
        )
        lab_access_provider = MetasploitableLabAccessProvider(
            store=self.store, registry=self.capabilities, scope=self.scope, msf=self.msf,
        )
        passive_dns_provider = PassiveDnsReconProvider(
            store=self.store, registry=self.capabilities, scope=self.scope,
        )
        redirect_observation_provider = RedirectObservationProvider(
            store=self.store, registry=self.capabilities, scope=self.scope,
        )
        dns_full_provider = DnsFullPostureProvider(
            store=self.store, registry=self.capabilities, scope=self.scope,
        )
        headers_recon_provider = HeadersReconProvider(
            store=self.store, registry=self.capabilities, scope=self.scope,
        )
        https_recon_provider = PassiveHttpsReconProvider(
            store=self.store, registry=self.capabilities, scope=self.scope,
        )
        robots_recon_provider = RobotsReconProvider(
            store=self.store, registry=self.capabilities, scope=self.scope,
        )
        security_txt_provider = SecurityTxtReconProvider(
            store=self.store, registry=self.capabilities, scope=self.scope,
        )
        tls_certificate_provider = TlsCertificateProvider(
            store=self.store, registry=self.capabilities, scope=self.scope,
        )
        self.providers = BoundProviderRouter((
            catalog_provider,
            SemanticOperationProvider(catalog_provider, self.capabilities),
            verification_provider,
            lab_access_provider,
            passive_dns_provider,
            redirect_observation_provider,
            dns_full_provider,
            headers_recon_provider,
            https_recon_provider,
            robots_recon_provider,
            security_txt_provider,
            tls_certificate_provider,
        ))

    def _wire_store(self) -> None:
        """Subscribe the store to every job event so history persists."""
        def _on_started(e):
            self.store.create(e.job_id)
            self.store.set_started(e.job_id, e.tool_id, e.target, lease_token=e.lease_token)
        def _on_output(e):
            if self.store.owns_lease(e.job_id, e.lease_token):
                self.store.append_line(e.job_id, e.stream, e.line)
        def _on_finished(e):
            self.store.set_finished(e.job_id, e.exit_code, e.duration_s, lease_token=e.lease_token)
        def _on_failed(e):
            self.store.set_failed(e.job_id, e.error, lease_token=e.lease_token)
        def _on_findings(e):
            if not self.store.owns_lease(e.job_id, e.lease_token):
                return
            for i, f in enumerate(e.findings):
                self.store.append_finding(e.job_id, f, i)
        self.bus.subscribe(JobStarted, _on_started)
        self.bus.subscribe(JobOutput, _on_output)
        self.bus.subscribe(JobFinished, _on_finished)
        self.bus.subscribe(JobFailed, _on_failed)
        self.bus.subscribe(JobFindings, _on_findings)
        def _on_coverage(e):
            self.store.record_coverage(e.job_id, e.tool_id, e.target, e.kind, e.detail, getattr(e, "phase", ""))
        self.bus.subscribe(CoverageSkipped, _on_coverage)

    def create_mission(self, mission_id: str, objective: str, metadata=None):
        """Create a durable Engine v2 mission through the shared Core service."""
        return self.store.create_mission(mission_id, objective, metadata)

    def grant_workflow_approval(
        self, plan_id: str, task_key: str, approval_id: str, actor: str,
        *, expires_at: float, policy_version: str = "policy.v1",
    ):
        return self.store.grant_workflow_approval(
            plan_id, task_key, approval_id, actor,
            expires_at=expires_at, policy_version=policy_version,
        )

    def revoke_workflow_approval(self, plan_id: str, approval_id: str, *, actor: str):
        revoked = self.store.revoke_workflow_approval(
            plan_id, approval_id, actor=actor,
        )
        if revoked:
            from .provider_authorization import PROVIDER_BROKER_SOCKET
            from .provider_egress_broker import ProviderBrokerClient, ProviderEgressBroker
            ProviderEgressBroker.terminate_all_connections(plan_id)
            ProviderEgressBroker.terminate_all_connections(approval_id)
            if Path(PROVIDER_BROKER_SOCKET).exists():
                try:
                    ProviderBrokerClient(PROVIDER_BROKER_SOCKET).terminate(
                        plan_id=plan_id, approval_id=approval_id,
                    )
                except Exception:
                    pass
            if hasattr(self, "_provider_egress_broker") and self._provider_egress_broker:
                try:
                    self._provider_egress_broker.terminate_connections(plan_id)
                    self._provider_egress_broker.terminate_connections(approval_id)
                except Exception:
                    pass
            active_ids = self.store.get_active_attempt_ids_for_plan(plan_id)
            if hasattr(self, "runner") and self.runner:
                try:
                    self.runner.terminate_plan_processes(active_ids)
                except Exception:
                    pass
            if self.store.workflow_execution_stop_reason(plan_id) == "approval_revoked":
                # Reuse the bounded source-linked cancellation walk so descendants
                # also receive the durable stop barrier after active consent is pulled.
                self.cancel_workflow_plan(plan_id)
        return revoked

    def workflow_approvals(self, plan_id: str):
        return self.store.list_workflow_approvals(plan_id)

    def workflow_approval_queue(self, *, limit: int = 100):
        """Return bounded persisted V2 tasks and their exact approval state."""
        import json

        candidates = self.store.list_workflow_approval_candidates(limit=limit)
        approvals_by_plan = {}
        for item in candidates:
            plan_id = item["plan_id"]
            task_key = item["task_key"]
            if plan_id not in approvals_by_plan:
                try:
                    approvals_by_plan[plan_id] = self.store.list_workflow_approvals(plan_id)
                except Exception:
                    # Corrupt approval bindings must not hide other review
                    # candidates or be presented as valid consent.
                    approvals_by_plan[plan_id] = []
            approvals = approvals_by_plan[plan_id]
            task_approvals = [
                row for row in approvals if row["task_key"] == task_key
            ]
            item["current_approval"] = task_approvals[-1] if task_approvals else None
            try:
                item["approval_valid"] = self.store.has_valid_workflow_approval(
                    plan_id, task_key,
                ) is True
            except Exception:
                # Malformed plan or approval data remains visible for review,
                # but cannot be treated as an authorization.
                item["approval_valid"] = False
            try:
                epoch_info = self.store.get_workflow_auth_epoch(plan_id)
                item["auth_epoch"] = epoch_info.get("auth_epoch", 1)
                item["revocation_in_flight"] = epoch_info.get("revocation_in_flight", 0)
            except Exception:
                item["auth_epoch"] = 1
                item["revocation_in_flight"] = 0
            try:
                c = self.store._conn()
                try:
                    t_row = c.execute(
                        "SELECT inputs_json, timeout_s, permissions_json FROM workflow_tasks WHERE plan_id=? AND task_key=?",
                        (plan_id, task_key),
                    ).fetchone()
                    if t_row:
                        raw_inp = t_row["inputs_json"]
                        item["inputs"] = json.loads(raw_inp) if raw_inp else {}
                        item["timeout_s"] = t_row["timeout_s"]
                        raw_perm = t_row["permissions_json"]
                        item["permissions"] = json.loads(raw_perm) if raw_perm else []
                finally:
                    c.close()
            except Exception:
                item["inputs"] = {}
                item["timeout_s"] = 0
                item["permissions"] = []
        return candidates

    def workflow_approval_history(self, *, limit: int = 100):
        """Return attributable historical workflow approvals across all plans."""
        import json

        c = self.store._conn()
        try:
            rows = c.execute(
                "SELECT a.approval_id, a.plan_id, a.task_key, a.actor, a.policy_version, "
                "a.created_at, a.revoked_at, a.binding_json, p.digest, m.id AS mission_id, "
                "m.objective, t.capability_id, t.target, t.impact, t.status AS task_status "
                "FROM workflow_approvals a "
                "JOIN workflow_plans p ON p.id=a.plan_id "
                "JOIN missions m ON m.id=p.mission_id "
                "LEFT JOIN workflow_tasks t ON t.plan_id=a.plan_id AND t.task_key=a.task_key "
                "ORDER BY a.created_at DESC, a.approval_id LIMIT ?",
                (limit,),
            ).fetchall()
            items = []
            for row in rows:
                item = dict(row)
                try:
                    binding = json.loads(item.pop("binding_json", "{}"))
                    item["expires_at"] = binding.get("expires_at")
                    item["input_digest"] = binding.get("input_digest")
                except Exception:
                    item["expires_at"] = None
                    item["input_digest"] = None
                items.append(item)
            return items
        finally:
            c.close()

    def workflow_approval_stats(self):
        """Return aggregate summary metrics for approvals."""
        c = self.store._conn()
        try:
            total_approvals = c.execute("SELECT COUNT(*) FROM workflow_approvals").fetchone()[0]
            active_approvals = c.execute(
                "SELECT COUNT(*) FROM workflow_approvals WHERE revoked_at IS NULL",
            ).fetchone()[0]
            revoked_approvals = c.execute(
                "SELECT COUNT(*) FROM workflow_approvals WHERE revoked_at IS NOT NULL",
            ).fetchone()[0]
            return {
                "total_approvals": total_approvals,
                "active_approvals": active_approvals,
                "revoked_approvals": revoked_approvals,
            }
        finally:
            c.close()

    def configure_workflow_rate_limit(self, plan_id: str, *, min_spacing_s: float):
        return self.store.set_workflow_rate_limit(plan_id, min_spacing_s=min_spacing_s)

    def configure_workflow_deadline(self, plan_id: str, *, deadline_at: float):
        return self.store.set_workflow_deadline(plan_id, deadline_at=deadline_at)

    def configure_workflow_limits(
        self, plan_id: str, *, max_total_attempts: int, max_concurrency: int,
    ):
        return self.store.set_workflow_limits(
            plan_id, max_total_attempts=max_total_attempts,
            max_concurrency=max_concurrency,
        )

    def reconcile_workflow_plan(self, plan_id: str, *, stale_after_s: float = 60.0):
        """Reconcile expired worker leases without repeating external effects."""
        return self.store.reconcile_workflow_plan(plan_id, stale_after_s=stale_after_s)

    def reconcile_workflow_attempt(
        self, plan_id: str, attempt_id: str, *, disposition: str,
        actor: str, evidence_ref: str, note: str,
    ):
        """Record a manual effect decision without certifying success or replaying."""
        return self.store.record_workflow_attempt_reconciliation(
            plan_id, attempt_id, disposition=disposition, actor=actor,
            evidence_ref=evidence_ref, note=note,
        )

    def recover_workflow_attempt_from_provider_job(self, plan_id: str, attempt_id: str):
        """Recover a lost acknowledgment from a verified durable provider result."""
        return self.store.recover_workflow_attempt_from_provider_job(
            plan_id, attempt_id,
        )

    def workflow_event_cursor(self, plan_id: str, consumer_id: str):
        return self.store.get_workflow_event_cursor(plan_id, consumer_id)

    def deliver_workflow_outbox_events(
        self, plan_id: str, consumer_id: str, publish, *, limit: int = 100,
    ):
        """At-least-once event delivery with post-publish durable acknowledgement."""
        from .outbox import WorkflowEventOutbox

        return WorkflowEventOutbox(self.store).deliver(
            plan_id, consumer_id, publish, limit=limit,
        )

    def workflow_event_inbox(self, plan_id: str, consumer_id: str, *, limit: int = 100):
        return self.store.list_unacknowledged_workflow_events(
            plan_id, consumer_id, limit=limit,
        )

    def acknowledge_workflow_event(self, plan_id: str, consumer_id: str, event_id: int):
        return self.store.acknowledge_workflow_events(plan_id, consumer_id, event_id)

    def workflow_events(self, plan_id: str, *, after_id: int = 0, limit: int = 100):
        return self.store.list_workflow_events(plan_id, after_id, limit)

    def configure_mission_cost_limit(self, mission_id: str, *, max_cost_microusd: int):
        return self.store.set_mission_cost_limit(
            mission_id, max_cost_microusd=max_cost_microusd,
        )

    def record_workflow_attempt_cost(
        self, attempt_id: str, *, cost_microusd: int, source: str,
    ):
        return self.store.record_workflow_attempt_cost(
            attempt_id, cost_microusd=cost_microusd, source=source,
        )

    def mission_cost_summary(self, mission_id: str):
        return self.store.get_mission_cost_summary(mission_id)

    def configure_mission_rate_limit(self, mission_id: str, *, min_spacing_s: float):
        return self.store.set_mission_rate_limit(
            mission_id, min_spacing_s=min_spacing_s,
        )

    def mission_rate_limit(self, mission_id: str):
        return self.store.get_mission_rate_limit(mission_id)

    def configure_mission_deadline(self, mission_id: str, *, deadline_at: float):
        return self.store.set_mission_deadline(mission_id, deadline_at=deadline_at)

    def mission_deadline(self, mission_id: str):
        """Read the authoritative persisted mission cutoff for every interface."""
        return self.store.get_mission_deadline(mission_id)

    def mission_execution_limits(self, mission_id: str):
        return self.store.get_mission_execution_limits(mission_id)

    def configure_mission_runtime_limit(self, mission_id: str, *, max_runtime_s: float):
        return self.store.set_mission_runtime_limit(
            mission_id, max_runtime_s=max_runtime_s,
        )

    def mission_runtime_limit(self, mission_id: str):
        return self.store.get_mission_runtime_limit(mission_id)

    def configure_mission_execution_limits(
        self, mission_id: str, *, max_total_attempts: int, max_concurrency: int,
    ):
        return self.store.set_mission_execution_limits(
            mission_id, max_total_attempts=max_total_attempts,
            max_concurrency=max_concurrency,
        )

    def missions(self, *, limit: int = 100, after_created: float = 0.0):
        return self.store.list_missions(limit=limit, after_created=after_created)

    def mission_workflow_plans(self, mission_id: str):
        return self.store.list_workflow_mission_plans(mission_id)

    def workflow_dispatch_reconciliation(self, plan_id: str):
        return self.store.get_workflow_dispatch_reconciliation(plan_id)

    def workflow_readiness(self, plan_id: str):
        return self.store.get_workflow_readiness(plan_id)

    def workflow_evidence(self, plan_id: str, *, limit: int = 100):
        """Return real, cross-checked workflow-to-tool evidence for reporting."""
        return self.store.get_workflow_evidence(plan_id, limit=limit)

    def workflow_report(self, plan_id: str, *, limit: int = 100):
        """Build a read-only report exclusively from one plan's persisted evidence.

        Partial, failed, missing, or unsealed attempts remain visible but can
        never receive a complete/success status.
        """
        store = getattr(self, "store", None)
        snapshot_reader = getattr(store, "get_workflow_report_snapshot", None)
        report_snapshot = (
            snapshot_reader(plan_id, limit=limit)
            if callable(snapshot_reader) else None
        )
        if isinstance(report_snapshot, dict):
            evidence = report_snapshot["evidence"]
            readiness = report_snapshot["readiness"]
            progress = report_snapshot["progress"]
        else:
            evidence = self.workflow_evidence(plan_id, limit=limit)
            readiness = self.workflow_readiness(plan_id)
            progress = self.workflow_progress(plan_id)
        attempts = evidence["attempts"]
        # Keep conservative checks even for snapshot-backed sources. They
        # protect compatibility stores and malformed injected test doubles.
        progress_attempts = progress.get("attempts")
        truncated = evidence.get("truncated") is True or (
            type(progress_attempts) is int
            and progress_attempts >= 0
            and len(attempts) < progress_attempts
        )
        progress_counts = progress.get("counts")
        progress_total = progress.get("total_tasks")
        progress_all_succeeded = (
            isinstance(progress_counts, dict)
            and type(progress_total) is int
            and progress_total >= 0
            and progress_counts.get("succeeded") == progress_total
            and all(
                isinstance(status, str) and type(count) is int and count >= 0
                for status, count in progress_counts.items()
            )
        )
        complete = bool(
            readiness["ready_to_report_success"]
            and progress.get("complete") is True
            and progress.get("cancellation_requested") is not True
            and progress_all_succeeded
            and evidence["all_evidence_recorded"]
            and evidence["all_evidence_integrity_verified"]
            and attempts
            and not truncated
        )
        findings = [
            {**finding, "task_key": attempt["task_key"],
             "target": attempt["target"], "job_id": attempt["job_id"]}
            for attempt in attempts
            if attempt["evidence_status"] == "recorded"
            and attempt["integrity_status"] == "verified"
            for finding in attempt["findings"]
        ]
        persisted_tasks = (
            report_snapshot.get("tasks")
            if isinstance(report_snapshot, dict) else None
        )
        task_reader = getattr(store, "list_workflow_tasks", None)
        if persisted_tasks is None and callable(task_reader):
            try:
                persisted_tasks = task_reader(plan_id)
            except (AttributeError, TypeError, ValueError, RuntimeError):
                persisted_tasks = None
            if isinstance(persisted_tasks, list):
                verifier_capabilities = {
                    "tool.verify_sqli", "tool.verify_xss",
                    "tool.verify_http_observation", "tool.retest_sqli",
                    "tool.retest_xss", "tool.retest_http_observation",
                }
                allowed_outcome_statuses = {
                    "not_requested", "pending", "in_progress", "recorded",
                    "failed", "blocked", "cancelled", "uncertain",
                    "evidence_missing", "multiple_requests", "unknown",
                }
                allowed_verification_statuses = {
                    "verified", "candidate", "inconclusive", "refuted",
                    "still_vulnerable", "fixed",
                }
                attempts_by_task: dict[str, list[dict]] = {}
                for attempt in attempts:
                    task_key = attempt.get("task_key")
                    if isinstance(task_key, str):
                        attempts_by_task.setdefault(task_key, []).append(attempt)
                outcomes_by_source: dict[tuple[str, int], list[dict]] = {}
                for task in persisted_tasks:
                    if (
                        not isinstance(task, dict)
                        or task.get("capability_id") not in verifier_capabilities
                    ):
                        continue
                    inputs = task.get("inputs")
                    if not isinstance(inputs, dict):
                        continue
                    source_job_id = inputs.get("source_job_id")
                    source_seq = inputs.get("finding_seq")
                    if (
                        not isinstance(source_job_id, str) or not source_job_id
                        or type(source_seq) is not int or source_seq < 0
                    ):
                        continue
                    task_key = task.get("id")
                    task_status = task.get("status")
                    related_attempts = (
                        attempts_by_task.get(task_key, [])
                        if isinstance(task_key, str) else []
                    )
                    attempt_statuses = [
                        status for status in (
                            attempt.get("attempt_status") for attempt in related_attempts
                        )
                        if status in {
                            "pending", "running", "succeeded", "failed",
                            "blocked", "cancelled", "uncertain",
                        }
                    ]
                    outcome: dict[str, Any] = {
                        "status": "unknown",
                    }
                    if isinstance(task_key, str):
                        outcome["task_key"] = task_key
                    if attempt_statuses:
                        outcome["attempt_statuses"] = attempt_statuses
                    if task_status in {"pending", "queued"}:
                        outcome["status"] = "pending"
                    elif task_status == "running":
                        outcome["status"] = "in_progress"
                    elif task_status in {"failed", "blocked", "cancelled", "uncertain"}:
                        outcome["status"] = task_status
                    elif task_status == "succeeded":
                        recorded = [
                            (attempt, verifier_finding)
                            for attempt in related_attempts
                            if attempt.get("attempt_status") == "succeeded"
                            and attempt.get("evidence_status") == "recorded"
                            and attempt.get("integrity_status") == "verified"
                            for verifier_finding in attempt.get("findings", [])
                            if verifier_finding.get("source_observation") == {
                                "job_id": source_job_id,
                                "finding_seq": source_seq,
                            }
                        ]
                        if recorded:
                            latest_attempt, verifier_finding = recorded[-1]
                            outcome["status"] = "recorded"
                            verification_status = verifier_finding.get(
                                "verification_status",
                            )
                            outcome["verification_status"] = (
                                verification_status
                                if verification_status in allowed_verification_statuses
                                else "unknown"
                            )
                            if isinstance(latest_attempt.get("job_id"), str):
                                outcome["job_id"] = latest_attempt["job_id"]
                        else:
                            outcome["status"] = "evidence_missing"
                    if outcome["status"] not in allowed_outcome_statuses:
                        outcome["status"] = "unknown"
                    outcomes_by_source.setdefault(
                        (source_job_id, source_seq), [],
                    ).append(outcome)

                for finding in findings:
                    source_job_id = finding.get("job_id")
                    source_seq = finding.get("seq")
                    if (
                        not isinstance(source_job_id, str) or not source_job_id
                        or type(source_seq) is not int or source_seq < 0
                    ):
                        continue
                    requests = outcomes_by_source.get((source_job_id, source_seq), [])
                    if not requests and finding.get("source") == "engine-v2-verifier":
                        recorded_status = finding.get("verification_status")
                        finding["verification_outcome"] = {
                            "status": "recorded",
                            "verification_status": (
                                recorded_status
                                if recorded_status in allowed_verification_statuses
                                else "unknown"
                            ),
                            "job_id": finding["job_id"],
                        }
                    elif not requests:
                        finding["verification_outcome"] = {
                            "status": "not_requested",
                        }
                    elif len(requests) == 1:
                        finding["verification_outcome"] = requests[0]
                    else:
                        finding["verification_outcome"] = {
                            "status": "multiple_requests",
                            "requests": requests,
                        }
        task_status_counts = progress.get("counts")
        if not isinstance(task_status_counts, dict):
            task_status_counts = {}
        task_status_counts = {
            status: count for status, count in task_status_counts.items()
            if isinstance(status, str) and type(count) is int and count >= 0
        }
        verification_outcome_counts: dict[str, int] = {}
        for finding in findings:
            verification_outcome = finding.get("verification_outcome")
            outcome_status = (
                verification_outcome.get("status")
                if isinstance(verification_outcome, dict) else None
            )
            if isinstance(outcome_status, str):
                verification_outcome_counts[outcome_status] = (
                    verification_outcome_counts.get(outcome_status, 0) + 1
                )
        skip_counts: dict[str, int] = {}
        for attempt in attempts:
            for outcome in attempt.get("coverage_outcomes", []):
                if not isinstance(outcome, dict) or outcome.get("status") != "skipped":
                    continue
                kind = outcome.get("kind")
                kind = kind if isinstance(kind, str) else "unknown"
                skip_counts[kind] = skip_counts.get(kind, 0) + 1
        persisted_attempt_count = evidence.get("attempt_count")
        if type(persisted_attempt_count) is not int or persisted_attempt_count < 0:
            persisted_attempt_count = progress.get("attempts")
        planned_task_count = (
            len(persisted_tasks) if isinstance(persisted_tasks, list)
            else progress.get("total_tasks")
        )
        omitted_dispositions: list[dict[str, str]] = []
        declared_coverage = _project_declared_coverage()
        coverage_contract_present = False
        plan_metadata: dict[str, Any] | None = None
        requested_checks: list[str] | None = None
        included_checks: list[str] | None = None
        unrequested_checks: list[str] | None = None
        persisted_plan = (
            report_snapshot.get("plan")
            if isinstance(report_snapshot, dict) else None
        )
        plan_details_reader = getattr(self, "workflow_plan_details", None)
        if persisted_plan is None and callable(plan_details_reader):
            try:
                plan_details = plan_details_reader(plan_id)
                persisted_plan = plan_details["plan"]
            except (AttributeError, KeyError, TypeError, ValueError, RuntimeError):
                persisted_plan = None
        if persisted_plan is not None:
            try:
                from .workflow import WorkflowPlan

                parsed_plan = WorkflowPlan.from_dict(persisted_plan)
                if parsed_plan.digest == evidence.get("plan_digest"):
                    plan_metadata = parsed_plan.metadata
                    coverage_contract_present = (
                        "coverage_contract" in plan_metadata
                    )
                    declared_coverage = _project_declared_coverage(
                        plan_metadata.get(
                            "coverage_contract", _COVERAGE_CONTRACT_ABSENT,
                        ),
                    )
                    for field_name in ("requested_checks", "included_checks"):
                        raw_checks = plan_metadata.get(field_name)
                        if (
                            isinstance(raw_checks, (list, tuple))
                            and len(raw_checks) <= 128
                            and all(
                                isinstance(item, str) and item
                                and item == item.strip()
                                and len(item) <= 128 for item in raw_checks
                            )
                            and len(set(raw_checks)) == len(raw_checks)
                        ):
                            if field_name == "requested_checks":
                                requested_checks = list(raw_checks)
                            else:
                                included_checks = list(raw_checks)
                    if (
                        plan_metadata.get("proposal_type") == "passive_recon"
                        and requested_checks is not None
                    ):
                        from .workflow_proposals import PASSIVE_RECON_CHECKS

                        unrequested_checks = [
                            check for check in PASSIVE_RECON_CHECKS
                            if check not in requested_checks
                        ]
                    raw_omissions = plan_metadata.get("omitted_checks", [])
                    if isinstance(raw_omissions, (list, tuple)):
                        for omission in raw_omissions:
                            if not isinstance(omission, dict):
                                continue
                            check = omission.get("check")
                            disposition = omission.get("disposition")
                            if (
                                disposition is None
                                and omission.get("reason")
                                == "legacy-only; no admitted V2 provider"
                            ):
                                # Preserve the exact legacy planner record
                                # without treating arbitrary free-form reasons
                                # as a typed disposition.
                                disposition = "unsupported"
                            if (
                                isinstance(check, str) and check
                                and len(check) <= 128
                                and disposition in {
                                    "unsupported", "provider_unavailable", "inaccessible",
                                }
                            ):
                                omitted_dispositions.append({
                                    "check": check,
                                    "disposition": disposition,
                                })
            except (AttributeError, KeyError, TypeError, ValueError, RuntimeError):
                omitted_dispositions = []
                declared_coverage = _project_declared_coverage({})
        if coverage_contract_present and plan_metadata is not None:
            if declared_coverage["status"] != "recorded":
                requested_checks = None
                included_checks = None
                unrequested_checks = None
                omitted_dispositions = []
            elif plan_metadata.get("proposal_type") == "passive_recon":
                contract_omissions = sorted(
                    (item["check_id"], item["disposition"])
                    for item in declared_coverage["omissions"]
                )
                legacy_omissions = sorted(
                    (item["check"], item["disposition"])
                    for item in omitted_dispositions
                )
                if (
                    requested_checks != declared_coverage["requested"]
                    or included_checks != declared_coverage["included"]
                    or unrequested_checks != declared_coverage["unrequested"]
                    or legacy_omissions != contract_omissions
                ):
                    declared_coverage = _project_declared_coverage({})
                    requested_checks = None
                    included_checks = None
                    unrequested_checks = None
                    omitted_dispositions = []
            else:
                # Generic contracts are authoritative outside the passive
                # recon compatibility projection.
                requested_checks = None
                included_checks = None
                unrequested_checks = None
                omitted_dispositions = []
        coverage = {
            "basis": "persisted workflow plan, task, attempt, and evidence records",
            "planned_tasks": planned_task_count,
            "task_status_counts": task_status_counts,
            "persisted_attempts": persisted_attempt_count,
            "returned_attempts": len(attempts),
            "attempt_history_truncated": truncated,
            "declared_coverage": declared_coverage,
            "requested_checks": requested_checks,
            "included_checks": included_checks,
            "unrequested_checks": unrequested_checks,
            "recorded_skips": skip_counts,
            "finding_verification_outcomes": verification_outcome_counts,
            "unrequested_verification_findings": verification_outcome_counts.get(
                "not_requested", 0,
            ),
            "unsupported_or_inaccessible_work": {
                "status": "recorded" if omitted_dispositions else "not_recorded",
                "count": len(omitted_dispositions) if omitted_dispositions else None,
                "items": omitted_dispositions,
            },
            "completeness_claim": False,
        }
        return {
            "schema_version": "whaxon.workflow-report.v1",
            "plan_id": evidence["plan_id"],
            "mission_id": evidence["mission_id"],
            "plan_digest": evidence["plan_digest"],
            "status": "complete" if complete else "partial",
            "readiness": readiness,
            "truncated": truncated,
            "coverage": coverage,
            "evidence": evidence,
            "summary": {
                "planned_tasks": progress.get("total_tasks"),
                "task_status_counts": task_status_counts,
                "pending_tasks": task_status_counts.get("pending", 0),
                "task_attempts": len(attempts),
                "recorded_attempts": sum(
                    attempt["evidence_status"] == "recorded" for attempt in attempts
                ),
                "verified_seals": sum(
                    attempt["integrity_status"] == "verified" for attempt in attempts
                ),
                "findings": len(findings),
            },
            "findings": findings,
            "limitations": [
                "This report contains only evidence linked to the named workflow plan.",
                "A partial report is not a successful completion or a release acceptance record.",
                "Unrequested verification is counted only for persisted findings; work omitted from the plan is unknown.",
                "Unsupported or inaccessible work is not classified unless a persisted record explicitly identifies it.",
                "Coverage totals are not heuristic recall, endpoint completeness, or proof that all relevant checks ran.",
            ],
        }

    def workflow_mission_report(
        self, mission_id: str, *, plan_ids: list[str] | None = None, limit: int = 100,
    ):
        """Aggregate a sequenced release chain from plan-scoped sealed reports.

        Each immutable plan declares ``metadata.release_stage``. Scope is
        checked for every plan against its exact persisted tasks; the mission
        report supplies the report stage and never accepts job IDs or invents
        evidence.
        """
        plan_stages = ("recon", "enumeration", "initial_access", "verification", "retest")
        stages = ("scope", *plan_stages[:4], "report", "retest")
        recorded = self.mission_workflow_plans(mission_id)
        recorded_ids = [row["id"] for row in recorded]
        selected_ids = recorded_ids if plan_ids is None else list(plan_ids)
        if not selected_ids or len(selected_ids) != len(set(selected_ids)):
            raise ValueError("mission report requires unique plan IDs")
        unknown = set(selected_ids) - set(recorded_ids)
        if unknown:
            raise ValueError("mission report plan IDs must belong to the named mission")

        stage_reports = []
        stage_positions = []
        scope_plans = []
        bound_target = None
        target_binding_ok = True
        mismatched_target_plans = []
        stage_capabilities = {
            "recon": {"tool.nmap", "network.services.discover"},
            "enumeration": {
                "tool.gobuster", "tool.ffuf", "web.directories.enumerate",
                "web.paths.fuzz",
            },
            "initial_access": {"lab.initial_access.samba_usermap"},
            "verification": {
                "tool.verify_sqli", "tool.verify_xss",
                "tool.verify_http_observation",
            },
            "retest": {
                "tool.retest_sqli", "tool.retest_xss",
                "tool.retest_http_observation",
            },
        }
        for plan_id in selected_ids:
            details = self.workflow_plan_details(plan_id)
            plan = details["plan"]
            if plan.get("mission_id") != mission_id:
                raise ValueError("mission report plan belongs to a different mission")
            from .workflow import WorkflowPlan

            try:
                canonical_plan = WorkflowPlan.from_dict(plan)
                task_targets = {
                    self._workflow_target_identity(task.target)
                    for task in canonical_plan.tasks
                }
            except (KeyError, TypeError, ValueError):
                task_targets = {None}
            if len(task_targets) != 1 or None in task_targets:
                target_binding_ok = False
                mismatched_target_plans.append({
                    "plan_id": plan_id,
                    "targets": sorted(str(target) for target in task_targets),
                })
            else:
                plan_target = next(iter(task_targets))
                if bound_target is None:
                    bound_target = plan_target
                elif plan_target != bound_target:
                    target_binding_ok = False
                    mismatched_target_plans.append({
                        "plan_id": plan_id, "targets": [plan_target],
                    })
            stage = (plan.get("metadata") or {}).get("release_stage")
            if stage not in plan_stages:
                stage_reports.append({
                    "plan_id": plan_id, "stage": stage, "status": "partial",
                    "reason": "missing or unsupported release_stage metadata",
                })
                stage_positions.append(-1)
                continue
            stage_positions.append(plan_stages.index(stage))
            report = self.workflow_report(plan_id, limit=limit)
            attempts = report.get("evidence", {}).get("attempts", [])
            findings = report.get("findings", [])
            capabilities = {item.get("capability_id") for item in attempts}
            stage_evidence_ok = bool(capabilities & stage_capabilities[stage])
            if stage == "initial_access":
                stage_evidence_ok = stage_evidence_ok and any(
                    finding.get("kind") == "msf_session" for finding in findings
                )
            elif stage in {"verification", "retest"}:
                # Workflow report findings intentionally omit raw data. Read
                # the full persisted rows from the same sealed jobs instead of
                # interpreting the privacy-limited report projection.
                persisted_findings = []
                for attempt in attempts:
                    job_id = attempt.get("job_id")
                    if not isinstance(job_id, str) or not job_id:
                        continue
                    try:
                        rows = self.store.get_findings(job_id) or []
                    except (AttributeError, TypeError, ValueError, RuntimeError):
                        rows = []
                    for finding in rows:
                        if isinstance(finding, dict):
                            persisted_findings.append((attempt, finding))

                if stage == "verification":
                    accepted_statuses = {"verified"}
                    accepted_capabilities = {
                        "tool.verify_sqli", "tool.verify_xss",
                        "tool.verify_http_observation",
                    }
                else:
                    accepted_statuses = {"still_vulnerable", "fixed"}
                    accepted_capabilities = {
                        "tool.retest_sqli", "tool.retest_xss",
                        "tool.retest_http_observation",
                    }
                stage_evidence_ok = stage_evidence_ok and any(
                    attempt.get("capability_id") in accepted_capabilities
                    and finding.get("source") == "engine-v2-verifier"
                    and finding.get("kind") in {
                        "sqli", "sql_injection", "xss",
                        "http_header_missing", "cookie_insecure",
                    }
                    and finding.get("verification_status") in accepted_statuses
                    and finding.get("verified_by") == "engine-v2"
                    and isinstance(finding.get("data"), dict)
                    and finding["data"].get("operation") == attempt.get("capability_id")
                    and finding["data"].get("status") in accepted_statuses
                    and isinstance(finding["data"].get("source_job_id"), str)
                    and bool(finding["data"].get("source_job_id"))
                    and type(finding["data"].get("source_finding_seq")) is int
                    and finding["data"].get("source_finding_seq") >= 0
                    for attempt, finding in persisted_findings
                )
            # Re-evaluate scope and exact plan-bound authorization at report
            # time. This is fail-closed if scope, provider binding, plan digest,
            # or a required approval has changed since the attempt.
            try:
                task_authorization = [
                    {
                        "task_id": task.id,
                        "authorized": self.authorize_workflow_task_for_plan(
                            plan_id, task,
                        ) is True,
                    }
                    for task in canonical_plan.tasks
                ]
            except (KeyError, TypeError, ValueError):
                task_authorization = []
            authorized = bool(task_authorization) and all(
                item["authorized"] for item in task_authorization
            )
            readiness = report.get("readiness", {})
            ready = readiness.get("ready_to_report_success") is True
            sealed = bool(
                attempts
                and report.get("evidence", {}).get("all_evidence_recorded") is True
                and report.get("evidence", {}).get("all_evidence_integrity_verified") is True
                and all(
                    item.get("evidence_status") == "recorded"
                    and item.get("integrity_status") == "verified"
                    for item in attempts
                )
                and not report.get("truncated", False)
            )
            plan_scope_complete = authorized and ready and sealed
            scope_plans.append({
                "plan_id": plan_id,
                "plan_digest": report.get("plan_digest"),
                "plan_bound_authorization": authorized,
                "task_authorization": task_authorization,
                "readiness": readiness,
                "sealed_attempts": sealed,
            })
            stage_reports.append({
                "plan_id": plan_id, "stage": stage,
                "status": "complete" if report["status"] == "complete"
                and stage_evidence_ok and plan_scope_complete
                else "partial",
                "evidence_contract_satisfied": stage_evidence_ok,
                "plan_bound_authorization": authorized,
                "readiness": readiness,
                "sealed_attempts": sealed,
                "report": report,
            })

        from itertools import pairwise

        ordered = all(left < right for left, right in pairwise(stage_positions))
        scope_complete = bool(scope_plans) and all(
            item["plan_bound_authorization"]
            and item["readiness"].get("ready_to_report_success") is True
            and item["sealed_attempts"] for item in scope_plans
        )
        plan_stage_present = [item.get("stage") for item in stage_reports]
        plan_stages_ordered = plan_stage_present == list(plan_stages)
        plan_stage_complete = plan_stages_ordered and all(
            item["status"] == "complete" for item in stage_reports
        )
        report_complete = bool(
            ordered and scope_complete
            and all(
                item["status"] == "complete"
                for item in stage_reports if item.get("stage") != "retest"
            )
        )
        synthesized_stages: list[dict[str, Any]] = [
            {
                "stage": "scope",
                "status": "complete" if scope_complete else "partial",
                "plan_evidence": scope_plans,
            },
            *[item for item in stage_reports if item.get("stage") != "retest"],
            {
                "stage": "report",
                "status": "complete" if report_complete else "partial",
                "source": "this mission aggregate",
                "sealed_source_plans": [
                    item["plan_id"] for item in stage_reports
                    if item.get("stage") in plan_stages[:4]
                    and item.get("status") == "complete"
                ],
            },
            *[item for item in stage_reports if item.get("stage") == "retest"],
        ]
        complete = bool(
            ordered and scope_complete and plan_stage_complete and report_complete
            and target_binding_ok
            and all(item["status"] == "complete" for item in synthesized_stages)
        )
        return {
            "schema_version": "whaxon.workflow-mission-report.v1",
            "mission_id": mission_id,
            "status": "complete" if complete else "partial",
            "required_stages": list(stages),
            "stage_order_valid": ordered and plan_stages_ordered,
            "target_binding": {
                "status": "complete" if target_binding_ok else "partial",
                "target": bound_target,
                "mismatched_plans": mismatched_target_plans,
                "rule": "every task in every plan must resolve to the same single target",
            },
            "missing_stages": [
                stage for stage in stages
                if stage not in {item.get("stage") for item in synthesized_stages}
            ],
            "stages": synthesized_stages,
            "limitations": [
                "Only plans persisted under the named mission are eligible.",
                "Each stage report is derived from that plan's sealed persisted evidence.",
                "A complete mission report is not production deployment approval.",
            ],
        }

    @staticmethod
    def _workflow_target_identity(target: str) -> str | None:
        """Normalize an IP, URL or host:port to its mission-chain target."""
        import ipaddress
        from urllib.parse import urlsplit

        value = str(target or "").strip()
        if not value:
            return None
        if "://" not in value and "/" in value:
            try:
                network = ipaddress.ip_network(value, strict=False)
            except ValueError:
                return None
            return network.network_address.compressed if network.num_addresses == 1 else None
        parsed = urlsplit(value if "://" in value else f"//{value}")
        host = parsed.hostname
        if host is None:
            return None
        try:
            return ipaddress.ip_address(host).compressed
        except ValueError:
            return host.rstrip(".").lower()

    def workflow_resource_summary(self, plan_id: str):
        return self.store.get_workflow_resource_summary(plan_id)

    def workflow_audit_integrity(self, plan_id: str):
        return self.store.get_workflow_audit_integrity(plan_id)

    def workflow_audit_snapshot(self, plan_id: str):
        """Read-only lifecycle digest; external anchoring is operator-owned."""
        return self.store.get_workflow_audit_snapshot(plan_id)

    def verify_workflow_audit_snapshot(self, plan_id: str, expected_digest: str):
        """Compare current lifecycle state against an externally retained digest."""
        return self.store.verify_workflow_audit_snapshot(plan_id, expected_digest)

    def workflow_attempts(
        self, plan_id: str, *, after_started: float = 0.0, limit: int = 100,
    ):
        """Expose read-only attempt diagnostics through the shared Core service."""
        return self.store.list_workflow_attempts(
            plan_id, after_started=after_started, limit=limit,
        )

    def workflow_progress(self, plan_id: str):
        """Expose durable task/attempt progress to CLI, API and headless clients."""
        return self.store.get_workflow_progress(plan_id)

    def cancel_workflow_plan(self, plan_id: str) -> int:
        """Cancel a plan and its bounded source-linked follow-up tree.

        Source-plan authorization remains a dispatch fence if the tree is larger
        than the cancellation batch or a descendant was saved concurrently.
        """
        root = self.store.get_workflow_plan(plan_id)
        if root is None:
            # Preserve the store's stable unknown-plan error.
            return self.store.request_workflow_cancellation(plan_id)

        # Stop the source first. The authorization boundary below then fences
        # every linked descendant, including plans saved during this scan.
        cancelled = self.store.request_workflow_cancellation(plan_id)
        self.workflow_requests.cancel_queued(plan_id)
        max_plans = 1000
        mission_plans = self.store.list_workflow_mission_plans(
            root["mission_id"], limit=max_plans,
        )
        children: dict[str, list[str]] = {}
        for candidate in mission_plans[:max_plans]:
            child_id = candidate.get("id")
            if not isinstance(child_id, str) or child_id == plan_id:
                continue
            child = self.store.get_workflow_plan(child_id)
            if child is None:
                continue
            plan_data = child.get("plan")
            metadata = plan_data.get("metadata") if isinstance(plan_data, dict) else None
            source_id = metadata.get("source_plan") if isinstance(metadata, dict) else None
            if isinstance(source_id, str) and source_id:
                children.setdefault(source_id, []).append(child_id)

        pending = list(children.get(plan_id, ()))
        visited = {plan_id}
        while pending and len(visited) < max_plans:
            current = pending.pop(0)
            if current in visited:
                continue
            visited.add(current)
            cancelled += self.store.request_workflow_cancellation(current)
            self.workflow_requests.cancel_queued(current)
            pending.extend(children.get(current, ()))
        return cancelled

    def save_workflow_plan(self, plan_id: str, plan):
        """Validate and persist a versioned mission DAG."""
        return self.store.save_workflow_plan(plan_id, plan)

    def workflow_plan_details(self, plan_id: str):
        """Return the same persisted plan/task snapshot to CLI and API."""
        plan = self.store.get_workflow_plan(plan_id)
        if plan is None:
            raise ValueError(f"unknown workflow plan: {plan_id}")
        return {
            "plan": plan["plan"],
            "tasks": self.store.list_workflow_tasks(plan_id),
        }

    def enqueue_workflow_run(self, plan_id: str, *, max_tasks: int = 100,
                             max_attempts: int = 2, max_concurrency: int = 4):
        """Persist an execution request before acknowledging any client."""
        return self.workflow_requests.enqueue(plan_id, limits={
            "max_tasks": max_tasks, "max_attempts": max_attempts,
            "max_concurrency": max_concurrency,
        })

    def workflow_run_queue_summary(self):
        """Shared read-only queue diagnostics for API, CLI and headless."""
        return self.workflow_requests.summary()

    def workflow_run_request(self, request_id: str):
        return self.workflow_requests.get(request_id)

    def cancel_workflow_run_request(self, request_id: str):
        """Cancel only a still-active request through its plan stop barrier.

        The request status check and plan stop intent are persisted atomically.
        A terminal request ID cannot cancel a later request for the same plan.
        A running external effect is not asserted to have stopped.
        """
        result = self.workflow_requests.cancel_active(request_id)
        cancelled = (
            self.cancel_workflow_plan(result["plan_id"])
            if result["cancellation_requested"] else 0
        )
        return {
            "run_request_id": request_id,
            "plan_id": result["plan_id"],
            "cancellation_requested": result["cancellation_requested"],
            "tasks_cancelled": cancelled,
            "external_effects_stopped": False,
            "request": self.workflow_run_request(request_id),
        }

    def workflow_run_snapshot(self, request_id: str):
        """Reconnect-safe request and task progress from one SQLite snapshot."""
        return self.workflow_requests.snapshot(request_id)

    async def drain_workflow_run_requests(self, *, max_runs: int = 20,
                                          initialized: bool = False,
                                          stop_event=None) -> int:
        """Claim persistent V2 run requests; never replay uncertain executions.

        A CLI, headless daemon or web service can call this after restart.
        The scheduler continues to own task leases, policy and evidence.
        """
        import asyncio
        import uuid

        if type(max_runs) is not int or not 1 <= max_runs <= 100:
            raise ValueError("max_runs must be between 1 and 100")
        if stop_event is not None and not callable(getattr(stop_event, "is_set", None)):
            raise TypeError("stop_event must expose is_set()")
        if not initialized:
            await self.initialize(drain=False)
        # Reconcile the full bounded backlog before claiming fresh work.
        # Each pass holds a short transaction (at most 128 lost leases).
        # A single pass would leave older lost leases indefinitely if the
        # service exits after draining all newly queued work.
        while self.workflow_requests.reconcile_stale():
            if stop_event is not None and stop_event.is_set():
                return 0
        owner = "workflow-run-worker-" + uuid.uuid4().hex
        processed = 0
        for _ in range(max_runs):
            # Stop admits no additional request after a graceful shutdown
            # signal, even inside a multi-request batch. An already claimed
            # external effect is allowed to finish or become uncertain.
            if stop_event is not None and stop_event.is_set():
                break
            # Claim quarantines at most 64 poisoned heads per transaction.
            # One-shot CLI drains must not mistake that bounded yield for
            # an empty queue and strand valid work behind corrupted heads.
            # Cap retries to prevent a continuously poisoned producer from
            # monopolizing the worker forever.
            request = None
            for _claim_pass in range(16):
                if stop_event is not None and stop_event.is_set():
                    break
                request = self.workflow_requests.claim(owner)
                if request is not None:
                    break
                if self.workflow_requests.queued_count() == 0:
                    break
            if request is None:
                break
            token = request["lease_token"]
            request_id = request["id"]
            lease_lost = asyncio.Event()

            async def heartbeat(
                active_id=request_id, active_token=token, lost_signal=lease_lost,
            ):
                while True:
                    await asyncio.sleep(5)
                    try:
                        renewed = await asyncio.to_thread(
                            self.workflow_requests.heartbeat, active_id, active_token,
                        )
                    except Exception:
                        # A failed heartbeat cannot establish continuing authority.
                        renewed = False
                    if not renewed:
                        lost_signal.set()
                        return

            pulse = asyncio.create_task(heartbeat())
            work = None
            ownership_watch = None
            status = "uncertain"
            error = ""
            try:
                work = asyncio.create_task(self.run_workflow_plan(
                    request["plan_id"], worker_id=owner, **request["limits"],
                ))
                ownership_watch = asyncio.create_task(lease_lost.wait())
                done, _ = await asyncio.wait(
                    (work, ownership_watch), return_when=asyncio.FIRST_COMPLETED,
                )
                if ownership_watch in done or lease_lost.is_set():
                    # The request lease is the authority for the entire DAG.
                    # Do not allow a lost owner to claim/dispatch further tasks.
                    work.cancel()
                    await asyncio.gather(work, return_exceptions=True)
                    error = "run request lease lost; reconcile effects before retry"
                else:
                    result = work.result()
                    status = "completed" if result["complete"] else "incomplete"
            except Exception as exc:
                # Dispatch may have produced an external effect before failure.
                # Never automatically retry this request.
                error = f"worker error after claim: {type(exc).__name__}"
            finally:
                # Cancellation of the drainer must also stop its child scheduler.
                if work is not None and not work.done():
                    work.cancel()
                    await asyncio.gather(work, return_exceptions=True)
                if ownership_watch is not None:
                    ownership_watch.cancel()
                    await asyncio.gather(ownership_watch, return_exceptions=True)
                pulse.cancel()
                await asyncio.gather(pulse, return_exceptions=True)
                # The finish operation is token-fenced and refuses a stale
                # owner. Never overwrite another worker's reconciliation.
                self.workflow_requests.finish(
                    request_id, token, status=status, error=error,
                )
            processed += 1
        return processed

    async def serve_workflow_run_requests(
        self, stop_event, *, poll_interval_s: float = 1.0,
        max_runs_per_batch: int = 20,
    ) -> int:
        """Continuously service durable V2 intents until graceful stop.

        stop_event is a threading.Event, so foreground services can handle
        SIGTERM/SIGINT without assuming they own the asyncio event loop.
        A stop signal prevents new claims within the current batch, without
        falsely claiming that an in-flight external operation stopped.
        """
        import asyncio
        import math
        import uuid

        if isinstance(poll_interval_s, bool) or not isinstance(
            poll_interval_s, (int, float)
        ) or not math.isfinite(poll_interval_s) or not 0.05 <= poll_interval_s <= 3600:
            raise ValueError("poll interval must be finite and in [0.05, 3600]")
        if type(max_runs_per_batch) is not int or not 1 <= max_runs_per_batch <= 100:
            raise ValueError("max_runs_per_batch must be in range 1..100")
        if not callable(getattr(stop_event, "is_set", None)):
            raise TypeError("stop_event must expose is_set()")
        worker_id = "workflow-run-worker-" + uuid.uuid4().hex
        self.workflow_requests.set_worker_status("starting", worker_id=worker_id)
        try:
            await self.initialize(drain=False)
            # Queue lease recovery is a prerequisite for advertising an
            # externally supervised worker as ready. Do the bounded passes
            # before readiness so health probes cannot route work to a worker
            # that has not yet quarantined lost run requests.
            while self.workflow_requests.reconcile_stale():
                if stop_event.is_set():
                    break
        except Exception:
            self.workflow_requests.set_worker_status("stopped", worker_id=worker_id)
            raise
        if stop_event.is_set():
            self.workflow_requests.set_worker_status("stopped", worker_id=worker_id)
            return 0
        self.workflow_requests.set_worker_status("ready", worker_id=worker_id)
        total = 0
        loop = asyncio.get_running_loop()

        async def refresh_worker_heartbeat():
            while not stop_event.is_set():
                await asyncio.sleep(2.0)
                if not stop_event.is_set():
                    self.workflow_requests.set_worker_status("ready", worker_id=worker_id)

        heartbeat = asyncio.create_task(refresh_worker_heartbeat())
        try:
            while not stop_event.is_set():
                total += await self.drain_workflow_run_requests(
                    max_runs=max_runs_per_batch, initialized=True,
                    stop_event=stop_event,
                )
                # Poll deadlines use a monotonic clock: repeated fractional
                # subtraction can drift under scheduler pauses and postpone new
                # durable requests. A stop signal remains responsive.
                deadline = loop.time() + float(poll_interval_s)
                while not stop_event.is_set():
                    now = loop.time()
                    remaining = deadline - now
                    if remaining <= 0:
                        break
                    await asyncio.sleep(min(remaining, 0.25))
        finally:
            heartbeat.cancel()
            try:
                await heartbeat
            except asyncio.CancelledError:
                pass
            self.workflow_requests.set_worker_status("stopped", worker_id=worker_id)
        return total

    def propose_workflow_followups(self, source_plan_id: str, *, max_tasks: int = 16):
        """Compile reviewable follow-ups from sealed, persisted evidence."""
        from .followups import EvidenceFollowupPlanner

        return EvidenceFollowupPlanner(
            store=self.store, providers=self.providers, scope=self.scope,
        ).propose(source_plan_id, max_tasks=max_tasks)

    def capability_portfolio_audit(self):
        """Expose catalog/adapter gaps without registering execution routes."""
        return self.providers.portfolio_audit()

    def capability_inventory(self):
        """Return truthful live provider readiness without changing manifests."""
        return self.providers.inventory()

    def authorize_workflow_task(self, task) -> bool:
        """Fail-closed policy for scoped capabilities with exact plan approval."""
        import os

        from .capabilities import CapabilityUnavailable

        try:
            from .capabilities import CapabilityRequirements
            from .providers import _target_type

            bound = getattr(self, "providers", None)
            if bound is not None:
                # The production policy and execution must bind the same
                # in-process adapter manifest, not a persisted-only claim.
                manifest = bound.resolve_task(
                    task, require_installed=True,
                ).manifest
            else:
                # Small policy-only tests instantiate Core without providers.
                candidates = self.capabilities.list(task.capability_id)
                target_type = _target_type(task.target) if any(
                    item.target_types for item in candidates
                ) else ""
                manifest = self.capabilities.resolve(
                    task.capability_id,
                    CapabilityRequirements(
                        target_type=target_type,
                        required_permissions=tuple(task.permissions),
                        transport="local_process",
                        allowed_versions=("catalog-v1",) if task.capability_id.startswith("tool.") else (),
                    ),
                ).manifest
        except (CapabilityUnavailable, ValueError, TypeError, RuntimeError):
            return False
        impact_rank = {
            "read_only": 0, "low": 1, "moderate": 2, "high": 3, "critical": 4,
        }
        if task.impact not in impact_rank or manifest.impact not in impact_rank:
            return False
        if task.impact != manifest.impact or set(task.permissions) != set(manifest.permissions):
            return False
        if impact_rank[task.impact] > impact_rank["moderate"]:
            # A single narrowly bound critical exception exists for the
            # explicitly enabled repository Metasploitable2 lab. Provider
            # resolution has already checked its fixed IP/module/input
            # contract; plan authorization below still requires exact consent.
            if not (
                task.capability_id == "lab.initial_access.samba_usermap"
                and task.impact == "critical"
                and os.environ.get("WHAXON_ENABLE_V2_LAB_INITIAL_ACCESS") == "1"
                and task.target == "172.28.0.10"
            ):
                return False
        # Provider scope mode selects the actual network authorization
        # boundary: unpinned providers may connect only to literal IPs while
        # scope is enabled; pinned providers resolve and authorize inside the
        # supervised transport; DNS-query providers authorize the query name.
        try:
            # Scope may be revoked by another CLI/server process. Refresh the
            # persisted policy at each decision; malformed updates fail closed.
            reload_scope = getattr(self.scope, "load", None)
            if callable(reload_scope):
                reload_scope()
            scope_mode = getattr(manifest, "scope_mode", "network")
            if scope_mode == "dns_query":
                # DNS query providers authorize the query name without
                # connecting to its resolved address. Providers repeat query
                # name checks inside their bounded child process.
                return self.scope.check_for_dns_query(task.target).allowed is True
            if scope_mode == "pinned_network":
                pinned_check = getattr(self.scope, "check_for_pinned_execution", None)
                if not callable(pinned_check):
                    return False
                return pinned_check(task.target).allowed is True
            if scope_mode != "network":
                return False
            unpinned_check = getattr(
                self.scope, "check_for_unpinned_execution", None,
            )
            if not callable(unpinned_check):
                return False
            return unpinned_check(task.target).allowed is True
        except Exception:
            return False

    def _workflow_followup_provenance_valid(self, plan, task) -> bool:
        """Revalidate the exact sealed finding behind an E4 follow-up node."""
        import hashlib
        import json

        if plan.metadata.get("followup_schema") != "whaxon.followup.v1":
            return True
        refs = plan.metadata.get("provenance")
        source_plan_id = plan.metadata.get("source_plan")
        source_digest = plan.metadata.get("source_digest")
        if not isinstance(refs, (list, tuple)) or not isinstance(source_plan_id, str):
            return False
        matching = [
            ref for ref in refs
            if isinstance(ref, dict) and ref.get("task_id") == task.id
        ]
        if len(matching) != 1:
            return False
        ref = matching[0]
        source_task = ref.get("source_task")
        source_job = ref.get("source_job")
        source_attempt = ref.get("source_attempt")
        finding_seq = ref.get("finding_seq")
        finding_digest = ref.get("finding_digest")
        if (
            not isinstance(source_task, str) or not source_task
            or not isinstance(source_job, str) or not source_job
            or not isinstance(source_attempt, str) or not source_attempt
            or not isinstance(source_digest, str) or not source_digest
            or not isinstance(finding_digest, str)
            or type(finding_seq) is not int or finding_seq < 0
            or len(finding_digest) != 64
            or any(char not in "0123456789abcdef" for char in finding_digest)
        ):
            return False
        bindings = plan.metadata.get("provider_bindings")
        binding = bindings.get(task.id) if isinstance(bindings, dict) else None
        if (
            not isinstance(binding, dict)
            or binding.get("manifest_fingerprint") != ref.get("provider_fingerprint")
        ):
            return False
        try:
            evidence = self.store.get_workflow_evidence(source_plan_id, limit=1000)
        except (ValueError, TypeError, RuntimeError):
            return False
        if (
            not isinstance(evidence, dict)
            or evidence.get("plan_id") != source_plan_id
            or evidence.get("mission_id") != plan.mission_id
            or evidence.get("plan_digest") != source_digest
            or evidence.get("all_evidence_recorded") is not True
            or evidence.get("all_evidence_integrity_verified") is not True
        ):
            return False
        attempts = evidence.get("attempts")
        if not isinstance(attempts, list):
            return False
        source_rows = [
            row for row in attempts
            if isinstance(row, dict)
            and row.get("task_key") == source_task
            and row.get("job_id") == source_job
            and row.get("attempt_id") == source_attempt
            and row.get("attempt_status") == "succeeded"
            and row.get("evidence_status") == "recorded"
            and row.get("integrity_status") == "verified"
        ]
        if len(source_rows) != 1:
            return False
        findings = source_rows[0].get("findings")
        if not isinstance(findings, list):
            return False
        source_findings = [
            finding for finding in findings
            if isinstance(finding, dict) and finding.get("seq") == finding_seq
        ]
        if len(source_findings) != 1:
            return False
        actual = hashlib.sha256(json.dumps(
            source_findings[0], sort_keys=True, separators=(",", ":"),
            ensure_ascii=False, allow_nan=False,
        ).encode("utf-8")).hexdigest()
        return actual == finding_digest

    def authorize_workflow_task_for_plan(self, plan_id: str, task) -> bool:
        """Require exact consent for moderate-impact or network-effect tasks.

        An approval is never a substitute for scope/provider policy. Revocation,
        expiry, changed task bindings and missing approval all fail closed.
        """
        from .capabilities import CapabilityManifest, requires_network_approval
        from .workflow import WorkflowPlan, WorkflowTask

        # Never authorize an unpersisted or modified task using approval/scope
        # from a different plan. This applies to low-impact nodes too.
        if not isinstance(task, WorkflowTask):
            return False
        try:
            row = self.store.get_workflow_plan(plan_id)
            if row is None or row["status"] == "cancel_requested":
                return False
            plan = WorkflowPlan.from_dict(row["plan"])
            if plan.digest != row["digest"] or plan.mission_id != row["mission_id"]:
                return False
            # Evidence-derived follow-up plans inherit cancellation from their
            # source chain. This is checked on every authorization pass, so an
            # already-approved child cannot run after any ancestor is stopped.
            source_id = plan.metadata.get("source_plan")
            if "source_plan" in plan.metadata:
                expected_source_digest = plan.metadata.get("source_digest")
                seen_sources = {plan_id}
                for _ in range(1000):
                    if (
                        not isinstance(source_id, str) or not source_id
                        or source_id in seen_sources
                        or not isinstance(expected_source_digest, str)
                    ):
                        return False
                    seen_sources.add(source_id)
                    source = self.store.get_workflow_plan(source_id)
                    if (
                        source is None
                        or source["status"] == "cancel_requested"
                        or source["digest"] != expected_source_digest
                    ):
                        return False
                    self.store.verify_workflow_plan_integrity(source_id)
                    source_plan = WorkflowPlan.from_dict(source["plan"])
                    if "source_plan" not in source_plan.metadata:
                        break
                    expected_source_digest = source_plan.metadata.get("source_digest")
                    source_id = source_plan.metadata.get("source_plan")
                else:
                    return False
            if not any(candidate == task for candidate in plan.tasks):
                return False
            if not self._workflow_followup_provenance_valid(plan, task):
                return False
            self.store.verify_workflow_plan_integrity(plan_id)
            provider = getattr(self, "providers", None)
            check_binding = getattr(provider, "plan_binding_valid", None)
            if callable(check_binding) and check_binding(task, plan.metadata) is not True:
                return False
            if not self.authorize_workflow_task(task):
                return False
            manifest_lookup = getattr(provider, "manifest_for", None)
            manifests: tuple[CapabilityManifest, ...]
            if callable(manifest_lookup):
                manifest = manifest_lookup(task.capability_id)
                if not isinstance(manifest, CapabilityManifest):
                    return False
                manifests = (manifest,)
            else:
                manifests = tuple(self.capabilities.list(task.capability_id))
            if not manifests or any(
                manifest.capability_id != task.capability_id for manifest in manifests
            ):
                return False
            network_effect = requires_network_approval(
                task.permissions,
                (
                    effect
                    for manifest in manifests
                    for effect in manifest.side_effects
                ),
            )
            approval_required = (
                task.impact in ("moderate", "high", "critical")
                or network_effect
            )
            # Carry the consent requirement to the atomic dispatch marker.
            # The scheduler checks approval once more there, inside the same
            # write transaction that serializes dispatch against revocation.
            object.__setattr__(task, "_workflow_approval_required", approval_required)
            if approval_required:
                return self.store.has_valid_workflow_approval(plan_id, task.id) is True
            return True
        except (ValueError, TypeError, RuntimeError, KeyError):
            return False

    def provider_authorization_context(self, task):
        """Create a runtime-only broker reference after the durable dispatch gate."""
        from .provider_authorization import ProviderAuthorizationContext
        from .workflow import WorkflowPlan, WorkflowTask

        if not isinstance(task, WorkflowTask):
            raise PermissionError("workflow task is required")
        plan_id = getattr(task, "_plan_id", None)
        attempt_id = getattr(task, "_attempt_id", None)
        if not isinstance(plan_id, str) or not isinstance(attempt_id, str):
            raise PermissionError("scheduler-owned plan and attempt context is required")
        row = self.store.get_workflow_plan(plan_id)
        if row is None or row.get("status") == "cancel_requested":
            raise PermissionError("workflow plan is unavailable or stopped")
        plan = WorkflowPlan.from_dict(row["plan"])
        if plan.digest != row.get("digest") or not any(
            candidate == task for candidate in plan.tasks
        ):
            raise PermissionError("workflow task does not match persisted plan")
        if (
            not self.store.workflow_attempt_owned(attempt_id)
            or self.store.get_workflow_attempt_status(attempt_id) != "running"
        ):
            raise PermissionError("workflow attempt is not active")
        attempts = self.store.list_workflow_attempts(plan_id, limit=1000)
        if not any(
            row.get("id") == attempt_id and row.get("task_key") == task.id
            for row in attempts
        ):
            raise PermissionError("workflow attempt does not belong to this task")
        if not any(
            event.get("event_type") == "dispatch_started"
            and event.get("attempt_id") == attempt_id
            for event in self.store.list_workflow_events(plan_id, limit=1000)
        ):
            raise PermissionError("durable dispatch has not started")
        return ProviderAuthorizationContext(plan_id, task.id, attempt_id)

    def derive_provider_capability_claims(self, task, request, issuer, audience):
        """Mint a runtime-only provider context from persisted active approval.

        This path accepts a request object, but derives every authorization
        claim from the persisted plan, exact task, current scope, provider
        manifest, active attempt, dispatch event, and persisted approval.
        Planner calls without that runtime workflow context cannot use it.
        """
        import hashlib
        import json
        import time
        from urllib.parse import urlsplit

        from .provider_authorization import (
            ProviderCapabilityClaims,
            create_provider_capability_nonce,
            provider_request_fingerprint,
        )
        from .workflow import WorkflowPlan, WorkflowTask

        if not isinstance(task, WorkflowTask):
            raise PermissionError("trusted persisted workflow task is required")
        plan_id = getattr(task, "_plan_id", None)
        attempt_id = getattr(task, "_attempt_id", None)
        if not isinstance(plan_id, str) or not isinstance(attempt_id, str):
            raise PermissionError("provider grant requires scheduler-owned runtime context")
        row = self.store.get_workflow_plan(plan_id)
        if row is None or row.get("status") == "cancel_requested":
            raise PermissionError("provider grant plan is unavailable or stopped")
        plan = WorkflowPlan.from_dict(row["plan"])
        if plan.digest != row.get("digest"):
            raise PermissionError("persisted plan integrity check failed")
        matches = [candidate for candidate in plan.tasks if candidate.id == task.id and candidate == task]
        if len(matches) != 1:
            raise PermissionError("provider task is not the exact persisted task")
        self.store.verify_workflow_plan_integrity(plan_id)
        if not self.authorize_workflow_task_for_plan(plan_id, task):
            raise PermissionError("full workflow authorization gate denied provider grant")
        self.scope.load()
        scope = self.scope.summary()
        scope_payload = {
            "enabled": scope["enabled"], "engagement": scope["engagement"],
            "in_scope": scope["in_scope"], "out_of_scope": scope["out_of_scope"],
        }
        scope_digest = hashlib.sha256(json.dumps(
            scope_payload, sort_keys=True, separators=(",", ":"),
            ensure_ascii=False, allow_nan=False,
        ).encode("utf-8")).hexdigest()
        if not self.scope.check_for_execution(task.target).allowed:
            raise PermissionError("provider task target is outside current scope")
        manifest_lookup = getattr(self.providers, "manifest_for", None)
        if not callable(manifest_lookup):
            raise PermissionError("provider manifest lookup is unavailable")
        manifest = manifest_lookup(task.capability_id)
        if manifest is None or not isinstance(getattr(manifest, "fingerprint", None), str):
            raise PermissionError("provider manifest is unavailable")
        if not self.store.workflow_attempt_owned(attempt_id) or (
            self.store.get_workflow_attempt_status(attempt_id) != "running"
        ):
            raise PermissionError("provider workflow attempt is not active")
        attempts = self.store.list_workflow_attempts(plan_id, limit=1000)
        if not any(
            item.get("id") == attempt_id and item.get("task_key") == task.id
            for item in attempts
        ):
            raise PermissionError("provider attempt does not belong to this task")
        events = self.store.list_workflow_events(plan_id, limit=1000)
        if not any(
            event.get("event_type") == "dispatch_started"
            and event.get("attempt_id") == attempt_id
            for event in events
        ):
            raise PermissionError("provider dispatch has not crossed the durable gate")
        approval = next((
            item for item in self.store.list_workflow_approvals(plan_id)
            if item.get("task_key") == task.id
            and item.get("revoked_at") is None
            and float(item.get("expires_at", 0)) > time.time()
        ), None)
        if approval is None or not self.store.has_valid_workflow_approval(plan_id, task.id):
            raise PermissionError("persisted task approval is missing, expired, or revoked")

        expected_origin = task.inputs.get("provider_origin")
        expected_method = task.inputs.get("provider_method")
        expected_path = task.inputs.get("provider_path")
        expected_request_digest = task.inputs.get("provider_request_digest")
        if not all(isinstance(value, str) and value for value in (
            expected_origin, expected_method, expected_path, expected_request_digest,
        )):
            raise PermissionError("approved task lacks an explicit provider request binding")
        parsed = urlsplit(request.full_url)
        host = parsed.hostname
        if not host or parsed.username is not None or parsed.password is not None or parsed.fragment:
            raise PermissionError("provider request URL is malformed")
        host_part = f"[{host}]" if ":" in host else host
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        origin = f"{parsed.scheme}://{host_part}"
        if port != (443 if parsed.scheme == "https" else 80):
            origin += f":{port}"
        path = parsed.path or "/"
        if parsed.query:
            path += "?" + parsed.query
        body = request.data or b""
        headers = dict(request.header_items())
        request_digest = provider_request_fingerprint(
            request.full_url, request.get_method(), headers, body,
        )
        if (
            origin != expected_origin
            or request.get_method() != expected_method
            or path != expected_path
            or request_digest != expected_request_digest
        ):
            raise PermissionError("provider request differs from approved task binding")
        now = int(time.time())
        expires = min(now + 30, int(float(approval["expires_at"])))
        if expires <= now:
            raise PermissionError("provider approval expired")
        epoch_info = self.store.get_workflow_auth_epoch(plan_id)
        if epoch_info.get("revocation_in_flight"):
            raise PermissionError("provider approval revocation is in flight")
        auth_epoch = epoch_info.get("auth_epoch", 1)
        claims = ProviderCapabilityClaims(
            issuer=issuer,
            audience=audience,
            plan_id=plan_id,
            plan_digest=plan.digest,
            task_id=task.id,
            attempt_id=attempt_id,
            approval_id=approval["approval_id"],
            provider_id=manifest.provider_id,
            provider_version=manifest.provider_version,
            manifest_fingerprint=manifest.fingerprint,
            target=task.target,
            target_digest=hashlib.sha256(task.target.encode("utf-8")).hexdigest(),
            request_digest=request_digest,
            scope_digest=scope_digest,
            origin=origin,
            method=request.get_method(),
            path=path,
            port=port,
            protocol=parsed.scheme,
            issued_at=now,
            expires_at=expires,
            nonce=create_provider_capability_nonce(),
            auth_epoch=auth_epoch,
        )
        return claims

    def revalidate_provider_capability(self, claims) -> bool:
        """Revalidate broker claims against persisted V2 state at request time.

        Only persisted, exact plan tasks with an active dispatch marker and
        current task approval can authorize a provider socket. Request identity
        (origin, method/path/port/protocol and request digest) must also be
        explicitly present in the immutable approved task inputs.
        """
        import hashlib
        import json
        import time
        from urllib.parse import urlsplit

        from .provider_authorization import ProviderCapabilityClaims
        from .workflow import WorkflowPlan

        try:
            if not isinstance(claims, ProviderCapabilityClaims):
                return False
            row = self.store.get_workflow_plan(claims.plan_id)
            if (
                row is None or row.get("status") == "cancel_requested"
                or row.get("digest") != claims.plan_digest
            ):
                return False
            self.store.verify_workflow_plan_integrity(claims.plan_id)
            plan = WorkflowPlan.from_dict(row["plan"])
            if plan.digest != claims.plan_digest:
                return False
            tasks = [task for task in plan.tasks if task.id == claims.task_id]
            if len(tasks) != 1:
                return False
            task = tasks[0]
            if self.authorize_workflow_task_for_plan(claims.plan_id, task) is not True:
                return False
            if task.target != claims.target:
                return False
            if hashlib.sha256(task.target.encode("utf-8")).hexdigest() != claims.target_digest:
                return False
            if (
                task.inputs.get("provider_origin") != claims.origin
                or task.inputs.get("provider_method") != claims.method
                or task.inputs.get("provider_path") != claims.path
                or task.inputs.get("provider_request_digest") != claims.request_digest
            ):
                return False
            parsed_origin = urlsplit(claims.origin)
            expected_port = parsed_origin.port or (443 if parsed_origin.scheme == "https" else 80)
            if (
                parsed_origin.scheme != claims.protocol
                or expected_port != claims.port
                or task.inputs.get("provider_port", expected_port) != claims.port
            ):
                return False
            provider_id = getattr(self.providers, "manifest_for", None)
            if not callable(provider_id):
                return False
            manifest = provider_id(task.capability_id)
            if (
                getattr(manifest, "provider_id", None) != claims.provider_id
                or getattr(manifest, "provider_version", None) != claims.provider_version
                or getattr(manifest, "fingerprint", None) != claims.manifest_fingerprint
            ):
                return False
            # The broker may be a separate process from the worker that
            # originally loaded scope. Reload the persisted file at every
            # socket-boundary revalidation so revocation/scope edits are visible.
            self.scope.load()
            scope = self.scope.summary()
            scope_payload = {
                "enabled": scope["enabled"],
                "engagement": scope["engagement"],
                "in_scope": scope["in_scope"],
                "out_of_scope": scope["out_of_scope"],
            }
            scope_digest = hashlib.sha256(json.dumps(
                scope_payload, sort_keys=True, separators=(",", ":"),
                ensure_ascii=False, allow_nan=False,
            ).encode("utf-8")).hexdigest()
            if scope_digest != claims.scope_digest:
                return False
            if not self.scope.check_for_execution(task.target).allowed:
                return False
            if (
                self.store.workflow_attempt_owned(claims.attempt_id) is not True
                or self.store.get_workflow_attempt_status(claims.attempt_id) != "running"
            ):
                return False
            events = []
            cursor = 0
            while True:
                page = self.store.list_workflow_events(
                    claims.plan_id, after_id=cursor, limit=1000,
                )
                if not page:
                    break
                events.extend(page)
                cursor = page[-1]["id"]
                if len(page) < 1000:
                    break
            dispatches = [
                event for event in events
                if event.get("event_type") == "dispatch_started"
                and event.get("attempt_id") == claims.attempt_id
            ]
            if len(dispatches) != 1:
                return False
            approvals = [
                item for item in self.store.list_workflow_approvals(claims.plan_id)
                if item.get("approval_id") == claims.approval_id
                and item.get("task_key") == claims.task_id
                and item.get("revoked_at") is None
                and float(item.get("expires_at", 0)) > time.time()
            ]
            if len(approvals) != 1:
                return False
            if not self.store.verify_workflow_auth_epoch(
                claims.plan_id, getattr(claims, "auth_epoch", None)
            ):
                return False
            return self.store.has_valid_workflow_approval(
                claims.plan_id, claims.task_id,
            ) is True
        except Exception:
            # Storage, scope, manifest, or audit failures deny the provider socket.
            return False

    def workflow_scheduler(
        self, *, plan_id: str | None = None, authorize=None, dispatch=None,
        worker_id: str = "workflow-worker",
    ):
        """Default to plan-bound authorization, never unbound scope approval.

        Custom callbacks are explicit injection hooks for controlled callers;
        production callers should use run_workflow_plan instead.
        """
        from .scheduler import WorkflowScheduler

        if authorize is None:
            if not plan_id:
                raise ValueError("plan_id required for default workflow authorization")

            def authorize(task):
                return self.authorize_workflow_task_for_plan(plan_id, task)

        if dispatch is None:
            import inspect

            async def dispatch_with_runtime_provider_context(task):
                # The scheduler invokes dispatch only after the atomic durable
                # dispatch marker. Bind the runtime identity for trusted
                # in-plan provider transports; it is never serialized or passed
                # to child scanner processes.
                context = self.provider_authorization_context(task)
                object.__setattr__(task, "_provider_authorization_context", context)
                result = self.providers.dispatch(task)
                return await result if inspect.isawaitable(result) else result

            dispatch = dispatch_with_runtime_provider_context
        return WorkflowScheduler(
            self.store, authorize=authorize, dispatch=dispatch,
            worker_id=worker_id,
        )

    async def run_workflow_plan(
        self, plan_id: str, *, authorize=None, dispatch=None,
        worker_id: str = "workflow-worker", max_tasks: int = 100, max_attempts: int = 2,
        max_concurrency: int = 4,
    ):
        """Run a persisted plan; all authorization and dispatch stay injected."""
        discover_followups = authorize is None and dispatch is None
        if authorize is None:
            def authorize(task):
                return self.authorize_workflow_task_for_plan(plan_id, task)
        scheduler = self.workflow_scheduler(
            plan_id=plan_id, authorize=authorize, dispatch=dispatch, worker_id=worker_id,
        )
        result = await scheduler.run(
            plan_id, max_tasks=max_tasks, max_attempts=max_attempts,
            max_concurrency=max_concurrency,
        )
        # E4 only proposes and persists a NEW plan from sealed evidence. It
        # cannot approve or execute it. Existing E3 scheduling stays unchanged.
        if (
            discover_followups
            and result.get("complete")
            and any(item["status"] == "succeeded" for item in result["tasks"])
        ):
            try:
                proposal = self.propose_workflow_followups(plan_id)
                if proposal.plan is not None:
                    self.save_workflow_plan(proposal.plan_id, proposal.plan)
                result["followup"] = proposal.to_dict()
            except Exception as exc:
                # Follow-up discovery is a secondary, review-only activity.
                # A planner failure cannot reclassify a completed source
                # workflow as an uncertain external execution.
                result["followup_error"] = type(exc).__name__
        return result

    async def initialize(self, drain: bool = True) -> None:
        """Initialize persisted state and reconcile stale durable work.

        The drain argument remains accepted for caller compatibility, but
        neither mode dispatches legacy JobStore rows. Engine V2 requests are
        serviced by their dedicated durable worker.
        """
        self.bus.bind_loop(asyncio.get_running_loop())
        if self.catalog.path.exists():
            self.catalog.load()
        # Reconcile work left by a prior process before the host reports ready.
        try:
            self.store.reconcile_stale()
            # Do not steal a live worker's attempt when another CLI/daemon
            # process starts. Workflow workers renew this lease while executing.
            # Reconcile every stale page before readiness. Each transaction
            # is bounded by JobStore; repeating until empty avoids stranding
            # older attempts behind a fixed startup batch size.
            while self.store.reconcile_workflow_attempts(stale_after_s=60.0):
                pass
        except Exception as exc:
            # Recovery is part of the durable execution boundary. Starting
            # after silently skipping it can strand claims or report false
            # readiness, so fail closed and let the supervisor retry.
            raise RuntimeError("workflow recovery failed; execution is not ready") from exc

    def dashboard_summary(self) -> dict[str, Any]:
        """Consolidated real-time operational state for V2 dashboard and clients."""
        import time

        now = time.time()
        try:
            missions_list = self.missions(limit=10)
            missions_count = len(self.missions(limit=1000))
        except Exception:
            missions_list = []
            missions_count = 0

        try:
            queue_summary = self.workflow_run_queue_summary()
        except Exception:
            queue_summary = {
                "schema_version": "whaxon.workflow-run-queue-summary.v1",
                "counts": {
                    "queued": 0, "running": 0, "uncertain": 0, "completed": 0,
                    "incomplete": 0, "failed": 0, "cancelled": 0,
                },
                "active_requests": [],
                "total": 0,
                "stale_running_count": 0,
                "uncertain_count": 0,
                "requires_reconciliation_count": 0,
                "worker_liveness_verified": False,
            }

        worker_ready = False
        try:
            worker_ready = bool(self.workflow_requests.worker_is_ready())
        except Exception:
            pass

        auth_epoch = None
        try:
            epoch_meta = self.store.get_workflow_auth_epoch("default")
            auth_epoch = epoch_meta.get("auth_epoch", 1)
        except Exception:
            pass

        scope_info = {
            "enabled": bool(getattr(self.scope, "enabled", False)),
            "engagement": str(getattr(self.scope, "engagement", "default")),
            "in_scope_count": len(getattr(self.scope, "in_scope", []) or []),
            "out_scope_count": len(getattr(self.scope, "out_scope", []) or []),
        }

        outbox_info = {"total_events": 0, "unacknowledged_events": 0}
        try:
            conn = self.store._conn()
            try:
                row = conn.execute("SELECT COUNT(*) AS total FROM workflow_events").fetchone()
                outbox_info["total_events"] = int(row["total"]) if row else 0
            finally:
                conn.close()
        except Exception:
            pass

        total_findings = 0
        verified_findings = 0
        false_positives = 0
        severity_counts: dict[str, int] = {
            "critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0,
        }
        try:
            conn = self.store._conn()
            try:
                status_rows = conn.execute(
                    "SELECT LOWER(verification_status) AS status, COUNT(*) AS cnt "
                    "FROM findings GROUP BY LOWER(verification_status)"
                ).fetchall()
                for r in status_rows:
                    st = r["status"]
                    cnt = int(r["cnt"])
                    total_findings += cnt
                    if st == "verified":
                        verified_findings += cnt
                    elif st in ("refuted", "false_positive"):
                        false_positives += cnt

                sev_rows = conn.execute(
                    "SELECT LOWER(severity) AS sev, COUNT(*) AS cnt "
                    "FROM findings GROUP BY LOWER(severity)"
                ).fetchall()
                for r in sev_rows:
                    sev = r["sev"]
                    if sev in severity_counts:
                        severity_counts[sev] = int(r["cnt"])
            finally:
                conn.close()
        except Exception:
            pass

        findings_summary = {
            "total": total_findings,
            "verified": verified_findings,
            "false_positives": false_positives,
            "severity_counts": severity_counts,
        }


        try:
            active_jobs = self.store.active_jobs()
        except Exception:
            active_jobs = []

        return {
            "schema_version": "whaxon.engine-v2.dashboard-summary.v1",
            "snapshot_at": now,
            "release_gate_status": "HOLD",
            "missions": {
                "total": missions_count,
                "recent": missions_list,
            },
            "workflow_runs": queue_summary,
            "worker": {
                "ready": worker_ready,
                "liveness_verified": queue_summary.get("worker_liveness_verified", False),
            },
            "authorization": {
                "current_epoch": auth_epoch,
                "scope": scope_info,
            },
            "outbox": outbox_info,
            "findings": findings_summary,
            "active_jobs": active_jobs,
        }



_COVERAGE_CONTRACT_ABSENT = object()
_DECLARED_COVERAGE_DISPOSITIONS = frozenset({
    "unsupported", "provider_unavailable", "inaccessible",
})


def _project_declared_coverage(
    contract: Any = _COVERAGE_CONTRACT_ABSENT,
) -> dict[str, Any]:
    """Project a strict, plan-digest-bound declaration of planning coverage.

    This describes only what a plan declared at planning time. Runtime skipped
    and failed outcomes come from persisted task, attempt, and skip records.
    """
    result: dict[str, Any] = {
        "status": "not_recorded",
        "schema_version": None,
        "checklist": [],
        "requested": [],
        "included": [],
        "unrequested": [],
        "omissions": [],
    }
    if contract is _COVERAGE_CONTRACT_ABSENT:
        return result

    result["status"] = "invalid"
    required = {
        "schema_version", "checklist", "requested", "included", "dispositions",
    }
    if (
        not isinstance(contract, dict)
        or set(contract) != required
        or type(contract.get("schema_version")) is not int
        or contract.get("schema_version") != 1
    ):
        return result

    def normalized_ids(value: Any) -> list[str] | None:
        if not isinstance(value, list) or len(value) > 256:
            return None
        if any(
            not isinstance(item, str) or not item or item != item.strip()
            or len(item) > 128
            or any(ord(char) < 32 for char in item)
            for item in value
        ):
            return None
        if len(set(value)) != len(value):
            return None
        return list(value)

    checklist = normalized_ids(contract.get("checklist"))
    requested = normalized_ids(contract.get("requested"))
    included = normalized_ids(contract.get("included"))
    dispositions = contract.get("dispositions")
    if (
        checklist is None or requested is None or included is None
        or not isinstance(dispositions, list) or len(dispositions) > 256
    ):
        return result

    omission_items: list[dict[str, str]] = []
    omission_ids: set[str] = set()
    for item in dispositions:
        if (
            not isinstance(item, dict)
            or set(item) != {"check_id", "disposition"}
            or not isinstance(item.get("check_id"), str)
            or not item["check_id"] or item["check_id"] != item["check_id"].strip()
            or len(item["check_id"]) > 128
            or any(ord(char) < 32 for char in item["check_id"])
            or item.get("disposition") not in _DECLARED_COVERAGE_DISPOSITIONS
            or item["check_id"] in omission_ids
        ):
            return result
        omission_ids.add(item["check_id"])
        omission_items.append({
            "check_id": item["check_id"],
            "disposition": item["disposition"],
        })

    checklist_set = set(checklist)
    requested_set = set(requested)
    included_set = set(included)
    omitted_requested = requested_set - included_set
    if (
        not requested_set.issubset(checklist_set)
        or not included_set.issubset(requested_set)
        or not omission_ids.issubset(omitted_requested)
        or omission_ids != omitted_requested
    ):
        return result

    result.update({
        "status": "recorded",
        "schema_version": 1,
        "checklist": checklist,
        "requested": requested,
        "included": included,
        "unrequested": [
            check_id for check_id in checklist if check_id not in requested_set
        ],
        "omissions": omission_items,
    })
    return result
