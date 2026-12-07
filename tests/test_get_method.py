"""
Regression test: DVWA's Brute Force module (and similar lab apps) submits
credentials via GET with query-string parameters, not a POST body. Earlier
versions of lockwatch always sent `data=` regardless of method, which
`requests` puts in the body - meaning GET-mode submissions silently never
reached the target's query-string parser.
"""

import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlparse, parse_qs

from lockwatch.core import LockwatchSession, PacingConfig, TargetConfig


class _DVWALikeHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        query = parse_qs(urlparse(self.path).query)
        username = query.get("username", [""])[0]
        password = query.get("password", [""])[0]
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.end_headers()
        if password == "letmein123":
            self.wfile.write(b"Welcome to the password protected area admin")
        else:
            self.wfile.write(b"Username and/or password incorrect.")

    def log_message(self, format, *args):
        pass  # silence test server logging


def _start_server():
    server = HTTPServer(("127.0.0.1", 0), _DVWALikeHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server


def test_get_method_sends_params_in_query_string_not_body():
    server = _start_server()
    try:
        port = server.server_address[1]
        target = TargetConfig(
            url=f"http://127.0.0.1:{port}/vulnerabilities/brute/",
            method="GET",
            failure_indicator="Username and/or password incorrect",
        )
        pacing = PacingConfig(delay_s=0, jitter_s=0, max_attempts=10)
        session = LockwatchSession(target, pacing)

        results = list(session.run(["admin"], ["wrong1", "letmein123"]))

        assert results[0].success is False
        assert results[-1].success is True
    finally:
        server.shutdown()
