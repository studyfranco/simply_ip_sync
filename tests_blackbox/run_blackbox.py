#!/usr/bin/env python3
"""Black-box STDD test runner for simply_ip_sync (Python 3 stdlib only).

Usage:
  PYTHONDONTWRITEBYTECODE=1 CHROMIUM_NO_SANDBOX=1 python3 -B tests_blackbox/run_blackbox.py --build
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import http.server
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Callable


REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_BIN = REPO_ROOT / "target" / "debug" / "simply_ip_sync"


def req(*req_ids: str) -> Callable[[Any], Any]:
    """Attach REQ-XXX traceability tags to a black-box unittest method."""

    def _dec(fn: Any) -> Any:
        existing = tuple(getattr(fn, "TAGS", ()))
        fn.TAGS = tuple(dict.fromkeys(existing + req_ids))
        return fn

    return _dec


def load_active_reqs() -> list[str]:
    """Extract active REQ-XXX identifiers from docs/specs/FEATURES.md, excluding REMOVED sections."""
    features_file = REPO_ROOT / "docs" / "specs" / "FEATURES.md"
    reqs: list[str] = []
    removed_level: int | None = None
    for line in features_file.read_text(encoding="utf-8").splitlines():
        hd = re.match(r"^(#{1,6})\s+(.*)$", line)
        if hd:
            level = len(hd.group(1))
            title = hd.group(2)
            if re.search(r"\bREMOVED\b", title, re.IGNORECASE):
                removed_level = level if removed_level is None else min(removed_level, level)
            elif removed_level is not None and level <= removed_level:
                removed_level = None
        if removed_level is not None:
            continue
        m = re.match(r"^###\s+(REQ-\d{3})\b", line)
        if m:
            reqs.append(m.group(1))
    return reqs


def find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


class CanonicalClient:
    """Minimal CANONICAL_V1 HMAC-SHA256 HTTP client."""

    _LAST_TS_BY_KEY: dict[str, int] = {}

    def __init__(self, base_url: str, api_key: str, signing_secret: str) -> None:
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
        self.signing_secret = signing_secret

    def sign_headers(
        self,
        method: str,
        path_and_query: str,
        raw_body: bytes,
        *,
        timestamp: str | None = None,
    ) -> dict[str, str]:
        if timestamp is not None:
            ts = timestamp
        else:
            now = int(time.time())
            prev = self._LAST_TS_BY_KEY.get(self.api_key, 0)
            next_ts = max(now, prev + 1)
            self._LAST_TS_BY_KEY[self.api_key] = next_ts
            ts = str(next_ts)
        msg = f"{method.upper()}\n{path_and_query}\n{ts}\n".encode("utf-8") + raw_body
        digest = hmac.new(self.signing_secret.encode("utf-8"), msg, hashlib.sha256).hexdigest()
        return {
            "X-API-Key": self.api_key,
            "X-Timestamp": ts,
            "X-Signature-256": f"sha256={digest}",
        }

    def request(
        self,
        method: str,
        path_and_query: str,
        *,
        json_body: Any = None,
        raw_body: bytes | None = None,
        signed: bool = True,
        timestamp: str | None = None,
        extra_headers: dict[str, str] | None = None,
        timeout: float = 10.0,
    ) -> tuple[int, dict[str, str], bytes]:
        if json_body is not None and raw_body is None:
            raw_body = json.dumps(json_body).encode("utf-8")
        body_bytes = raw_body if raw_body is not None else b""

        headers: dict[str, str] = {}
        if json_body is not None:
            headers["Content-Type"] = "application/json"
        if signed:
            headers.update(self.sign_headers(method, path_and_query, body_bytes, timestamp=timestamp))
        if extra_headers:
            headers.update(extra_headers)

        req_obj = urllib.request.Request(
            f"{self.base_url}{path_and_query}",
            data=body_bytes if body_bytes else None,
            headers=headers,
            method=method.upper(),
        )
        try:
            with urllib.request.urlopen(req_obj, timeout=timeout) as resp:
                return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read()
        except urllib.error.HTTPError as err:
            return err.code, {k.lower(): v for k, v in err.headers.items()}, err.read()

    def json(
        self,
        method: str,
        path_and_query: str,
        body: Any = None,
        *,
        expected_status: int | tuple[int, ...] = 200,
    ) -> Any:
        status, _, data = self.request(method, path_and_query, json_body=body)
        allowed = (expected_status,) if isinstance(expected_status, int) else expected_status
        if status not in allowed:
            raise AssertionError(
                f"{method} {path_and_query} expected {allowed}, got {status}: {data.decode('utf-8', 'replace')}"
            )
        return json.loads(data.decode("utf-8")) if data else None


class MockVaultServer:
    """In-process stub of simply_ip_vault verifying CANONICAL_V1 signatures."""

    def __init__(self, expected_api_key: str = "vault-api-key", expected_secret: str = "vault-signing-secret") -> None:
        self.expected_api_key = expected_api_key
        self.expected_secret = expected_secret
        self.batch_requests: list[dict[str, Any]] = []
        self.ip_queries: list[str] = []
        self.initial_records: list[dict[str, Any]] = []
        self.delta_records: list[dict[str, Any]] = []
        parent = self

        class _Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:
                return

            def _send(self, code: int, payload: Any) -> None:
                raw = json.dumps(payload).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def _verify_auth(self, body: bytes) -> bool:
                api_key = self.headers.get("X-API-Key", "")
                ts = self.headers.get("X-Timestamp", "")
                sig = self.headers.get("X-Signature-256", "")
                if api_key != parent.expected_api_key or not ts or not sig.startswith("sha256="):
                    return False
                msg = f"{self.command}\n{self.path}\n{ts}\n".encode("utf-8") + body
                expected = "sha256=" + hmac.new(parent.expected_secret.encode("utf-8"), msg, hashlib.sha256).hexdigest()
                return hmac.compare_digest(sig, expected)

            def do_GET(self) -> None:
                if not self._verify_auth(b""):
                    self._send(401, {"error": "invalid vault signature"})
                    return
                parsed = urllib.parse.urlparse(self.path)
                if parsed.path != "/api/ips":
                    self._send(404, {"error": "not found"})
                    return
                parent.ip_queries.append(self.path)
                qs = urllib.parse.parse_qs(parsed.query)
                if "since" in qs:
                    rows = list(parent.delta_records)
                else:
                    rows = list(parent.initial_records)
                offset = int(qs.get("offset", ["0"])[0])
                limit = int(qs.get("limit", ["5000"])[0])
                self._send(200, rows[offset : offset + limit])

            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length", "0"))
                body = self.rfile.read(length) if length > 0 else b""
                if not self._verify_auth(body):
                    self._send(401, {"error": "invalid vault signature"})
                    return
                if self.path != "/api/records/batch":
                    self._send(404, {"error": "not found"})
                    return
                payload = json.loads(body.decode("utf-8"))
                parent.batch_requests.append(payload)
                recs = payload.get("records", [])
                self._send(
                    200,
                    {
                        "created": len(recs),
                        "updated": 0,
                        "restored": 0,
                        "locked_skipped": 0,
                        "soft_deleted": sum(1 for r in recs if r.get("is_deleted")),
                        "linked": len(recs),
                    },
                )

        self._server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self.base_url = f"http://127.0.0.1:{self._server.server_address[1]}"
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._server.shutdown()
        self._server.server_close()


class MockFeedServer:
    """In-process threat-intel feed server serving REGEX_LINE and JSON_PATH fixtures."""

    def __init__(self) -> None:
        class _Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:
                return

            def do_GET(self) -> None:
                if self.path == "/regex.txt":
                    body = "\n".join(
                        [
                            "# Threat feed header",
                            "93.184.216.10",
                            "93.184.216.11 # inline comment",
                            "10.0.0.5",
                            "127.0.0.2",
                        ]
                    ).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "text/plain")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                if self.path == "/feed.json":
                    body = json.dumps(
                        {
                            "data": [
                                {"ip": "93.184.216.12"},
                                {"ip": "192.168.1.50"},
                            ]
                        }
                    ).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                if self.path == "/sample75.txt":
                    body = "\n".join(f"93.184.216.{i}" for i in range(1, 76)).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "text/plain")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                self.send_response(404)
                self.end_headers()

        self._server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self.base_url = f"http://127.0.0.1:{self._server.server_address[1]}"
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._server.shutdown()
        self._server.server_close()


class SyncDaemon:
    """Spawn and manage a real simply_ip_sync process."""

    def __init__(
        self,
        binary_path: Path,
        *,
        allow_private_ingest: bool = True,
        encryption_key: str = "c3" * 32,
        db_path: Path | None = None,
    ) -> None:
        self.binary_path = binary_path
        self.allow_private_ingest = allow_private_ingest
        self.encryption_key = encryption_key
        self._owns_tmpdir = db_path is None
        self.tmpdir = tempfile.TemporaryDirectory(prefix="sis-blackbox-") if db_path is None else None
        self.db_path = db_path if db_path is not None else (Path(self.tmpdir.name) / "blackbox.db")
        self.port = find_free_port()
        self.base_url = f"http://127.0.0.1:{self.port}"
        self.master_key = "a1" * 32
        self.master_signing_secret = "b2" * 32
        self.log_lines: list[str] = []
        self._proc: subprocess.Popen[str] | None = None
        self._reader_thread: threading.Thread | None = None

    def _build_env(self) -> dict[str, str]:
        env = os.environ.copy()
        env.update(
            {
                "BIND_HOST": "127.0.0.1",
                "PORT": str(self.port),
                "DATABASE_URL": f"sqlite://{self.db_path}?mode=rwc",
                "INITIAL_MASTER_KEY": self.master_key,
                "INITIAL_MASTER_SIGNING_SECRET": self.master_signing_secret,
                "SYNC_ENCRYPTION_KEY": self.encryption_key,
                "TRUSTED_PROXIES": "127.0.0.1/32",
                "ALLOW_PRIVATE_INGEST_URLS_FOR_TEST": "true" if self.allow_private_ingest else "false",
                "RUST_LOG": "info",
            }
        )
        return env

    def start(self) -> None:
        env = self._build_env()
        self._proc = subprocess.Popen(
            [str(self.binary_path)],
            cwd=str(REPO_ROOT),
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )

        def _drain() -> None:
            assert self._proc is not None and self._proc.stdout is not None
            for line in self._proc.stdout:
                self.log_lines.append(line.rstrip("\n"))

        self._reader_thread = threading.Thread(target=_drain, daemon=True)
        self._reader_thread.start()

        deadline = time.monotonic() + 20.0
        while time.monotonic() < deadline:
            if self._proc.poll() is not None:
                raise RuntimeError(
                    f"simply_ip_sync exited early ({self._proc.returncode}):\n"
                    + "\n".join(self.log_lines[-30:])
                )
            try:
                with urllib.request.urlopen(f"{self.base_url}/ready", timeout=1.0) as resp:
                    if resp.status == 200:
                        return
            except OSError:
                pass
            time.sleep(0.1)
        raise RuntimeError("Timed out waiting for simply_ip_sync /ready:\n" + "\n".join(self.log_lines[-30:]))

    def run_expect_failure(self, *, timeout: float = 10.0) -> tuple[int, str]:
        proc = subprocess.run(
            [str(self.binary_path)],
            cwd=str(REPO_ROOT),
            env=self._build_env(),
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            timeout=timeout,
            check=False,
        )
        return proc.returncode, proc.stdout

    def client(self) -> CanonicalClient:
        return CanonicalClient(self.base_url, self.master_key, self.master_signing_secret)

    def stop(self, *, keep_tmpdir: bool = False) -> None:
        if self._proc is not None and self._proc.poll() is None:
            self._proc.terminate()
            try:
                self._proc.wait(timeout=8)
            except subprocess.TimeoutExpired:
                self._proc.kill()
        if self._reader_thread is not None:
            self._reader_thread.join(timeout=2)
        if self.tmpdir is not None and not keep_tmpdir:
            self.tmpdir.cleanup()


CTX: dict[str, Any] = {}


def main() -> int:
    parser = argparse.ArgumentParser(description="Run simply_ip_sync STDD black-box suite.")
    parser.add_argument("--build", action="store_true", help="Build debug binary before running tests.")
    parser.add_argument("--binary", default=str(DEFAULT_BIN), help="Path to simply_ip_sync binary.")
    args = parser.parse_args()

    if args.build or not Path(args.binary).is_file():
        subprocess.run(["cargo", "build", "--locked", "--quiet"], cwd=str(REPO_ROOT), check=True)

    vault = MockVaultServer()
    feeds = MockFeedServer()
    daemon = SyncDaemon(Path(args.binary))
    daemon.start()
    CTX["binary"] = Path(args.binary)
    CTX["vault"] = vault
    CTX["feeds"] = feeds
    CTX["daemon"] = daemon

    try:
        tests_dir = str(Path(__file__).resolve().parent)
        if tests_dir not in sys.path:
            sys.path.insert(0, tests_dir)
        sys.modules.setdefault("run_blackbox", sys.modules[__name__])
        suite = unittest.defaultTestLoader.discover(start_dir=tests_dir, pattern="test_*.py")

        covered: set[str] = set()
        results: list[tuple[str, str, list[str], float, str]] = []

        class _TaggedResult(unittest.TestResult):
            def startTest(self, test: unittest.TestCase) -> None:
                super().startTest(test)
                self._t0 = time.monotonic()

            def _tags(self, test: unittest.TestCase) -> list[str]:
                method = getattr(test, test._testMethodName, None)
                return list(getattr(method, "TAGS", ()))

            def addSuccess(self, test: unittest.TestCase) -> None:
                tags = self._tags(test)
                covered.update(tags)
                results.append(("PASS", test.id(), tags, (time.monotonic() - self._t0) * 1000.0, ""))

            def addFailure(self, test: unittest.TestCase, err: Any) -> None:
                super().addFailure(test, err)
                results.append(("FAIL", test.id(), self._tags(test), (time.monotonic() - self._t0) * 1000.0, self._exc_info_to_string(err, test)))

            def addError(self, test: unittest.TestCase, err: Any) -> None:
                super().addError(test, err)
                results.append(("ERROR", test.id(), self._tags(test), (time.monotonic() - self._t0) * 1000.0, self._exc_info_to_string(err, test)))

            def addSkip(self, test: unittest.TestCase, reason: str) -> None:
                super().addSkip(test, reason)
                results.append(("SKIP", test.id(), self._tags(test), (time.monotonic() - self._t0) * 1000.0, reason))

        tr = _TaggedResult()
        suite.run(tr)

        active_reqs = set(load_active_reqs())
        for status, tid, tags, ms, detail in results:
            tag_str = f" [{','.join(tags)}]" if tags else ""
            print(f"[{status}] {tid} ({ms:.2f}ms){tag_str}")
            if detail:
                print(detail.rstrip())

        failed = sum(1 for r in results if r[0] in ("FAIL", "ERROR"))
        skipped = sum(1 for r in results if r[0] == "SKIP")
        passed = sum(1 for r in results if r[0] == "PASS")
        print(f"\nSummary: total={len(results)} passed={passed} failed={failed} skipped={skipped} reqs={len(covered & active_reqs)}/{len(active_reqs)}")
        missing = sorted(active_reqs - covered)
        if missing:
            print(f"Missing REQs: {missing}")
        return 0 if (failed == 0 and skipped == 0 and not missing) else 1
    finally:
        daemon.stop()
        feeds.stop()
        vault.stop()


if __name__ == "__main__":
    raise SystemExit(main())
