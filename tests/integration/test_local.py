import json
import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from opsguard.cli import main


@pytest.fixture
def local_http():
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            status = {"/health": 200, "/error": 500, "/redirect": 302}.get(self.path.split("?")[0], 404)
            self.send_response(status)
            if status == 302:
                self.send_header("Location", "/health")
            self.end_headers()

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        thread.start()
        try:
            yield server.server_port
        finally:
            server.shutdown()
            thread.join(timeout=1)


@pytest.mark.parametrize(("path", "status", "code"), [("health?token=private", 200, 0),
                                                       ("error", 500, 1), ("redirect", 302, 1)])
def test_loopback_tcp_and_http_are_separate(local_http, path, status, code, capsys):
    assert main(["network", "--host", "127.0.0.1", "--port", str(local_http), "--url",
                 f"http://127.0.0.1:{local_http}/{path}", "--format", "json"]) == code
    text = capsys.readouterr().out
    rows = {row["check_id"]: row for row in json.loads(text)["checks"]}
    assert rows["network.1.tcp"]["status"] == "healthy"
    assert rows["network.1.http"]["evidence"]["http_status"] == status
    assert "private" not in text


def test_real_loopback_refusal(capsys):
    with socket.socket() as reserved:
        reserved.bind(("127.0.0.1", 0))
        port = reserved.getsockname()[1]
    assert main(["network", "--host", "127.0.0.1", "--port", str(port), "--timeout", "4",
                 "--format", "json"]) == 1
    findings = json.loads(capsys.readouterr().out)["findings"]
    assert findings[0]["evidence"]["reason"] == "connection_refused"


def test_fixture_log_through_cli(capsys):
    fixture = Path(__file__).parents[1] / "fixtures" / "service.log"
    assert main(["logs", "--file", str(fixture), "--format", "json"]) == 1
    evidence = json.loads(capsys.readouterr().out)["findings"][0]["evidence"]
    assert evidence["signatures"] == {"connection_refused": 2, "dns_error": 1, "oom": 1}
    assert evidence["malformed_json_lines"] == 1
