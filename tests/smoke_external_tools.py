"""Run harmless scanner integration checks against a loopback-only HTTP fixture.

This script is intended for clean-install CI acceptance, not as a production scan.
All scanner targets bind to and resolve to 127.0.0.1.
"""
from __future__ import annotations

import importlib.util
import json
import os
import shutil
import subprocess
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlsplit

requests: list[str] = []
request_lock = threading.Lock()

_ORACLE_PATH = Path(__file__).resolve().parents[1] / "scripts" / "sqlmap_boolean_oracle.py"
_ORACLE_SPEC = importlib.util.spec_from_file_location("sqlmap_boolean_oracle", _ORACLE_PATH)
if _ORACLE_SPEC is None or _ORACLE_SPEC.loader is None:
    raise RuntimeError("loopback SQLmap oracle is unavailable")
_ORACLE_MODULE = importlib.util.module_from_spec(_ORACLE_SPEC)
_ORACLE_SPEC.loader.exec_module(_ORACLE_MODULE)
_sqlmap_boolean_oracle = _ORACLE_MODULE.sqlmap_boolean_oracle


class FixtureHandler(BaseHTTPRequestHandler):
    def handle_one_request(self) -> None:
        try:
            super().handle_one_request()
        except (BrokenPipeError, ConnectionResetError):
            # Scanner clients may cancel a probe after collecting a response.
            # Treat that expected close as a completed fixture connection.
            self.close_connection = True

    def do_GET(self) -> None:
        with request_lock:
            requests.append(self.path)
        path = urlsplit(self.path).path
        if path == "/hold":
            self.server.hold_observed.set()
            self.server.allow_hold_response.wait(timeout=15)
            body = b"held fixture response\n"
            status = 200
        elif path in {"/admin", "/robots.txt"}:
            body = b"fixture response\n"
            status = 200
        elif path == "/search":
            # A deterministic, harmless boolean oracle for SQLmap. It models
            # a read-only product lookup and never connects to a database or
            # exposes data. Boolean conditions only change a fixed response.
            query = parse_qs(urlsplit(self.path).query, keep_blank_values=True)
            value = unquote(query.get("id", [""])[0]).lower()
            body = _sqlmap_boolean_oracle(value)
            status = 200
        else:
            body = b"not found\n"
            status = 404
        self.send_response(status)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_args: object) -> None:
        pass


def run(argv: list[str], *, timeout: int = 60) -> subprocess.CompletedProcess[str]:
    completed = subprocess.run(
        argv, capture_output=True, text=True, timeout=timeout, check=False
    )
    if completed.returncode != 0:
        raise AssertionError(
            f"command failed ({completed.returncode}): {argv!r}\n"
            f"stdout:\n{completed.stdout[-4000:]}\n"
            f"stderr:\n{completed.stderr[-4000:]}"
        )
    return completed


def main() -> None:
    server = ThreadingHTTPServer(("127.0.0.1", 0), FixtureHandler)
    server.hold_observed = threading.Event()
    server.allow_hold_response = threading.Event()
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    port = server.server_address[1]
    base_url = f"http://127.0.0.1:{port}"
    try:
        with tempfile.TemporaryDirectory(prefix="whaxon-tool-smoke-") as raw:
            root = Path(raw)
            wordlist = root / "words.txt"
            wordlist.write_text("admin\nrobots.txt\nmissing\n", encoding="utf-8")

            nmap = run([
                "nmap", "-sT", "-Pn", "-n", "-p", str(port),
                "--reason", "127.0.0.1",
            ])
            assert f"{port}/tcp open" in nmap.stdout, nmap.stdout

            gobuster = run([
                "gobuster", "dir", "-u", base_url, "-w", str(wordlist),
                "-q", "-t", "1", "--no-error", "--timeout", "3s",
            ])
            assert "admin" in gobuster.stdout, gobuster.stdout

            ffuf_output = root / "ffuf.json"
            run([
                "ffuf", "-w", str(wordlist), "-u", f"{base_url}/FUZZ",
                "-mc", "200", "-of", "json", "-o", str(ffuf_output),
                "-s", "-noninteractive", "-timeout", "3", "-maxtime", "20",
            ])
            ffuf_results = json.loads(ffuf_output.read_text(encoding="utf-8"))["results"]
            assert any(item.get("input", {}).get("FUZZ") == "admin" for item in ffuf_results), ffuf_results

            sqlmap_output = root / "sqlmap-output"
            sqlmap_direct = run([
                "sqlmap", "-u", f"{base_url}/search?id=1",
                "--batch", "--flush-session", "--technique=B",
                "--level=1", "--risk=1", "--threads=1",
                "--timeout=2", "--retries=0",
                "--disable-coloring", "--output-dir", str(sqlmap_output),
            ], timeout=90)
            with request_lock:
                sqlmap_requests = [path for path in requests if path.startswith("/search?")]
            assert sqlmap_requests, "SQLmap did not send an HTTP request to the loopback fixture"
            assert "injectable" in (
                sqlmap_direct.stdout + "\n" + sqlmap_direct.stderr
            ).lower(), (
                "SQLmap contacted the fixture but did not identify its boolean oracle"
            )
            assert "parameter: id (get)" in sqlmap_direct.stdout.lower() and (
                "false positive or unexploitable" not in sqlmap_direct.stdout.lower()
            ), (
                "SQLmap did not retain a confirmed finding after final confirmation; "
                f"stdout={sqlmap_direct.stdout[-5000:]!r}; "
                f"stderr={sqlmap_direct.stderr[-2000:]!r}; "
                f"recent_requests={sqlmap_requests[-50:]!r}"
            )

            # This clean-install smoke runs inside an isolated network namespace.
            # V2 transient services run in the worker user's host service manager
            # and are covered by the live worker-context job instead.
            v2_provider_runs = []

            nuclei = shutil.which("nuclei")
            if os.environ.get("WHAXON_REQUIRE_NUCLEI") == "1" and not nuclei:
                raise AssertionError("Homebrew acceptance requires the installed Nuclei executable")
            if nuclei:
                template = root / "whaxon-loopback-smoke.yaml"
                template.write_text(
                    """id: whaxon-loopback-smoke
info:
  name: WHAXON loopback smoke
  author: whaxon-ci
  severity: info
  description: Confirms a local HTTP fixture responds with the expected status
http:
  - method: GET
    path:
      - "{{BaseURL}}/admin"
    matchers:
      - type: status
        status:
          - 200
""",
                    encoding="utf-8",
                )
                nuclei_output = root / "nuclei.jsonl"
                run([
                    nuclei, "-u", base_url, "-t", str(template),
                    "-duc", "-no-interactsh", "-silent", "-jsonl",
                    "-timeout", "3", "-retries", "0",
                    "-o", str(nuclei_output),
                ], timeout=60)
                output = nuclei_output.read_text(encoding="utf-8")
                assert "whaxon-loopback-smoke" in output, output

            evidence = {
                "schema_version": "whaxon.provider-loopback-smoke.v1",
                "fixture": "ephemeral HTTP server bound to 127.0.0.1",
                "engine_v2_provider_runs": v2_provider_runs,
                "external_egress_isolated_by_workflow": os.environ.get("WHAXON_EGRESS_ISOLATED") == "1",
                "limitations": [
                    "This job runs scanner binaries directly in an isolated loopback namespace; Engine V2 per-task service execution is proven in the separate worker-context job.",
                    "The CI package manager selects tool versions; binary versions and SHA-256 values are retained separately.",
                    "This is isolated loopback evidence, not production or external-target qualification.",
                ],
            }
            Path("provider-smoke-evidence.json").write_text(
                json.dumps(evidence, indent=2, sort_keys=True) + "\n", encoding="utf-8",
            )
            print(
                "Direct loopback scanner smoke passed: Nmap, Gobuster, ffuf and SQLmap."
                + (" Nuclei template matching also passed." if shutil.which("nuclei") else "")
            )
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


if __name__ == "__main__":
    main()
