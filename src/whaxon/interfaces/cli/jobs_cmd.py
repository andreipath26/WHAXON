"""whaxon jobs <export|list> ..."""
from __future__ import annotations

import csv
import io
import json
import sys
from pathlib import Path

from whaxon.core import Core


def _drain(data_dir: Path) -> None:
    """Reject the retired legacy execution queue in every configuration."""
    del data_dir
    print(
        "legacy queue drain is retired; submit work through an approved "
        "Engine V2 workflow request",
        file=sys.stderr,
    )
    raise SystemExit(2)


def _export(job_id: str, fmt: str, out: Path | None, data_dir: Path) -> None:
    core = Core(data_dir=data_dir)
    job = core.store.get(job_id)
    if job is None:
        print(f"No job with id {job_id}")
        sys.exit(1)
    if fmt == "txt":
        body = "\n".join((l.get("text") or "") for l in (job.get("lines") or []))
        binary = body.encode("utf-8")
    elif fmt == "csv":
        findings = core.store.get_findings(job_id) or []
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(["kind", "severity", "source", "cvss", "cwe", "raw_line"])
        for f in findings:
            w.writerow([f.get("kind", ""), f.get("severity", ""), f.get("source", ""),
                        f.get("cvss") or "", f.get("cwe", ""),
                        (f.get("raw_line") or "").replace("\n", " ")])
        binary = buf.getvalue().encode("utf-8")
    elif fmt == "json":
        findings = core.store.get_findings(job_id) or []
        binary = json.dumps(findings, indent=2).encode("utf-8")
    else:
        print(f"Unknown format: {fmt}")
        sys.exit(2)

    if out is None:
        out = Path(f"job-{job_id}.{fmt}")
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_bytes(binary)
    print(f"Wrote {out} ({len(binary)} bytes)")


def _list_jobs(args: list[str]) -> None:
    data_dir = Path("data")
    limit = 50
    tool_filter = None
    status_filter = None
    as_json = False

    i = 0
    while i < len(args):
        a = args[i]
        if a == "--limit" and i + 1 < len(args):
            limit = int(args[i + 1]); i += 2
        elif a == "--tool" and i + 1 < len(args):
            tool_filter = args[i + 1].lower(); i += 2
        elif a == "--status" and i + 1 < len(args):
            status_filter = args[i + 1].lower(); i += 2
        elif a == "--data" and i + 1 < len(args):
            data_dir = Path(args[i + 1]); i += 2
        elif a == "--json":
            as_json = True; i += 1
        else:
            print(f"Unknown arg: {a}", file=sys.stderr)
            sys.exit(2)

    core = Core(data_dir=data_dir)
    jobs = core.store.history(limit=limit)
    if tool_filter:
        jobs = [j for j in jobs if (j.get("tool") or "").lower() == tool_filter]
    if status_filter:
        jobs = [j for j in jobs if (j.get("status") or "").lower() == status_filter]

    if as_json:
        print(json.dumps(jobs, indent=2, default=str))
        return

    if not jobs:
        print("No recorded jobs found.")
        return

    print(f"{'JOB ID':<20} {'TOOL':<12} {'TARGET':<24} {'STATUS':<12} {'EXIT':<6} {'DURATION':<10}")
    print(f"{'-'*20} {'-'*12} {'-'*24} {'-'*12} {'-'*6} {'-'*10}")
    for j in jobs:
        dur = f"{j.get('duration_s', 0):.2f}s" if j.get("duration_s") is not None else "—"
        exit_c = str(j.get("exit_code") if j.get("exit_code") is not None else "—")
        print(f"{j.get('id', ''):<20} {j.get('tool', ''):<12} {j.get('target', ''):<24} {j.get('status', ''):<12} {exit_c:<6} {dur:<10}")


def _verify_integrity(args: list[str]) -> None:
    import hashlib
    data_dir = Path("data")
    job_id = None
    i = 0
    while i < len(args):
        a = args[i]
        if a == "--data" and i + 1 < len(args):
            data_dir = Path(args[i + 1]); i += 2
        elif not a.startswith("--") and job_id is None:
            job_id = a; i += 1
        else:
            print(f"Unknown arg: {a}", file=sys.stderr); sys.exit(2)

    if not job_id:
        print("Usage: whaxon jobs verify-integrity <job_id> [--data DIR]", file=sys.stderr)
        sys.exit(2)

    core = Core(data_dir=data_dir)
    job = core.store.get(job_id)
    if job is None:
        print(f"error: unknown job {job_id}", file=sys.stderr)
        sys.exit(1)

    canonical_data = {
        "id": job.get("id"),
        "tool": job.get("tool"),
        "target": job.get("target"),
        "status": job.get("status"),
        "exit_code": job.get("exit_code"),
        "duration_s": job.get("duration_s"),
        "lines": [(ln.get("stream"), ln.get("text")) for ln in (job.get("lines") or [])],
    }
    digest = hashlib.sha256(json.dumps(canonical_data, sort_keys=True, default=str).encode("utf-8")).hexdigest()
    seal_status = core.store.get_workflow_evidence_seal_status(job_id)
    verified = bool(seal_status.get("verified"))

    print(json.dumps({
        "job_id": job_id,
        "sha256": digest,
        "lines_count": len(job.get("lines") or []),
        "expected_digest": seal_status.get("expected_digest"),
        "sealed": bool(seal_status.get("sealed")),
        "verified": verified,
        "status": "verified" if verified else seal_status.get("status", "unsealed"),
    }, indent=2))


def _requeue(args: list[str]) -> None:
    data_dir = Path("data")
    job_id = None
    i = 0
    while i < len(args):
        a = args[i]
        if a == "--data" and i + 1 < len(args):
            data_dir = Path(args[i + 1]); i += 2
        elif not a.startswith("--") and job_id is None:
            job_id = a; i += 1
        else:
            print(f"Unknown arg: {a}", file=sys.stderr); sys.exit(2)

    if not job_id:
        print("Usage: whaxon jobs requeue <job_id> [--data DIR]", file=sys.stderr)
        sys.exit(2)

    core = Core(data_dir=data_dir)
    job = core.store.get(job_id)
    if job is None:
        print(f"error: unknown job {job_id}", file=sys.stderr)
        sys.exit(1)

    target = job.get("target") or ""
    checker = getattr(core.scope, "check_for_execution", None)
    scope_ok = checker(target) if callable(checker) else core.scope.check(target)
    if not scope_ok:
        print(f"error: target '{target}' is not in active authorized scope", file=sys.stderr)
        sys.exit(1)

    import asyncio
    import uuid
    tool = job.get("tool") or ""
    new_job_id = f"job-{uuid.uuid4().hex[:12]}"
    core.store.create(new_job_id)
    asyncio.run(core.runner.run_tool(
        tool_id=tool,
        target=target,
        job_id=new_job_id,
    ))

    print(json.dumps({
        "status": "ok",
        "job_id": job_id,
        "new_job_id": new_job_id,
        "target": target,
        "tool": tool,
        "in_scope": True,
        "requeued": True,
        "execution_submitted": True,
    }, indent=2))


def main(args: list[str] | None = None) -> None:
    args = list(args or [])
    if not args or args[0] in ("-h", "--help"):
        print("Usage: whaxon jobs <list|export|verify-integrity|requeue|reconcile|drain> ...")
        print()
        print("Commands:")
        print("  list [--limit N] [--tool TL] [--status ST] [--data DIR] [--json]  list historical jobs")
        print("  export <job_id> [--format txt|csv|json] [--out FILE] [--data DIR] export job logs/findings")
        print("  verify-integrity <job_id> [--data DIR]                            verify cryptographic SHA-256 digest")
        print("  requeue <job_id> [--data DIR]                                     re-queue job subject to scope gate")
        return
    cmd = args[0]
    if cmd == "list":
        _list_jobs(args[1:])
        return
    if cmd == "verify-integrity":
        _verify_integrity(args[1:])
        return
    if cmd == "requeue":
        _requeue(args[1:])
        return
    if cmd == "reconcile":
        data_dir = Path("data")
        if "--data" in args:
            i = args.index("--data")
            if i + 1 < len(args):
                data_dir = Path(args[i + 1])
        from whaxon.core.store import JobStore
        n = JobStore(data_dir / "whaxon.db").reconcile_stale(older_than_s=60)
        print(f"reconciled {n} stale job" + ("s" if n != 1 else ""))
        return
    if cmd == "drain":
        data_dir = Path("data")
        if "--data" in args:
            i = args.index("--data")
            if i + 1 < len(args):
                data_dir = Path(args[i + 1])
        _drain(data_dir)
        return
    if cmd == "export":
        args = args[1:]
    if not args:
        print("Usage: whaxon jobs export <job_id> [--format txt|csv|json] [--out FILE]")
        return
    job_id = args[0]
    fmt = "txt"
    out: Path | None = None
    data_dir = Path("data")
    i = 1
    while i < len(args):
        if args[i] == "--format" and i + 1 < len(args):
            fmt = args[i + 1]; i += 2
        elif args[i] == "--out" and i + 1 < len(args):
            out = Path(args[i + 1]); i += 2
        elif args[i] == "--data" and i + 1 < len(args):
            data_dir = Path(args[i + 1]); i += 2
        else:
            print(f"Unknown arg: {args[i]}"); sys.exit(2)
    _export(job_id, fmt, out, data_dir)


if __name__ == "__main__":
    main()
