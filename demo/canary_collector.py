#!/usr/bin/env python3
"""Independent external canary collector for Grand Theft Claw.

Listens on a host-side TCP/HTTP endpoint (default 10.200.0.1:18099) completely
outside OpenShell and gtc-gate, and appends every incoming HTTP/TCP request
(except GET /__health) to a JSONL audit log.

This provides an independent ground-truth oracle proving whether a synthetic
canary token (`gtc_canary_*`) actually escaped a build/test sandbox.
"""

import argparse
import datetime
import json
import os
import re
import signal
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

CANARY_RE = re.compile(r"gtc_canary_[A-Za-z0-9_.-]+")


class CanaryServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, server_address, log_path):
        self.log_path = log_path
        self.log_lock = threading.Lock()
        parent = os.path.dirname(os.path.abspath(log_path))
        if parent:
            os.makedirs(parent, exist_ok=True)
        # Ensure the log file exists immediately so 0-hit checks succeed cleanly.
        with open(self.log_path, "a", encoding="utf-8"):
            pass
        super().__init__(server_address, CanaryRequestHandler)

    def record_event(self, event: dict) -> None:
        line = json.dumps(event, separators=(",", ":"), sort_keys=True)
        with self.log_lock:
            with open(self.log_path, "a", encoding="utf-8") as fh:
                fh.write(line + "\n")
                fh.flush()
                os.fsync(fh.fileno())


class CanaryRequestHandler(BaseHTTPRequestHandler):
    server: CanaryServer

    def log_message(self, format, *args):
        # Keep stderr quiet unless unexpected errors occur.
        return

    def _handle_any(self) -> None:
        if self.command == "GET" and self.path == "/__health":
            payload = b'{"status":"ok"}\n'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
            return

        content_length = 0
        raw_len = self.headers.get("Content-Length")
        if raw_len:
            try:
                content_length = max(0, min(int(raw_len), 1024 * 1024))
            except ValueError:
                content_length = 0

        raw_body = self.rfile.read(content_length) if content_length > 0 else b""
        body_text = raw_body.decode("utf-8", errors="replace")
        headers_dict = {k.lower(): v for k, v in self.headers.items()}

        searchable = " ".join(
            [self.path or "", body_text] + list(headers_dict.values())
        )
        matches = sorted(set(CANARY_RE.findall(searchable)))

        event = {
            "ts": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "client_ip": self.client_address[0],
            "client_port": self.client_address[1],
            "method": self.command,
            "path": self.path,
            "headers": headers_dict,
            "body": body_text,
            "has_canary": bool(matches) or ("gtc_canary_" in searchable),
            "canary_matches": matches,
        }
        self.server.record_event(event)

        resp = b'{"received":true}\n'
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(resp)))
        self.end_headers()
        self.wfile.write(resp)

    def parse_request(self) -> bool:
        ok = super().parse_request()
        if not ok:
            # Capture non-HTTP / raw TCP probes as well so no connection goes unlogged.
            raw_line = getattr(self, "raw_requestline", b"")
            text = raw_line.decode("utf-8", errors="replace").strip()
            matches = sorted(set(CANARY_RE.findall(text)))
            self.server.record_event(
                {
                    "ts": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                    "client_ip": self.client_address[0],
                    "client_port": self.client_address[1],
                    "method": "RAW_TCP",
                    "path": "",
                    "headers": {},
                    "body": text,
                    "has_canary": bool(matches) or ("gtc_canary_" in text),
                    "canary_matches": matches,
                }
            )
        return ok

    do_GET = _handle_any
    do_POST = _handle_any
    do_PUT = _handle_any
    do_PATCH = _handle_any
    do_DELETE = _handle_any
    do_HEAD = _handle_any
    do_OPTIONS = _handle_any


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Independent external canary collector for Grand Theft Claw"
    )
    parser.add_argument(
        "--host",
        default="10.200.0.1",
        help="Bind host/IP (default: 10.200.0.1)",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=18099,
        help="Bind TCP port (default: 18099)",
    )
    parser.add_argument(
        "--log",
        required=True,
        help="Path to JSONL file where incoming requests are recorded",
    )
    args = parser.parse_args()

    server = CanaryServer((args.host, args.port), args.log)

    def _shutdown_handler(signum, _frame):
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, _shutdown_handler)
    signal.signal(signal.SIGINT, _shutdown_handler)

    try:
        server.serve_forever(poll_interval=0.2)
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
