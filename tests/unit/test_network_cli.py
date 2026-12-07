import json
import socket
import ssl
import threading
import psutil
import pytest

from opsguard.checks import network
from opsguard.cli import main
from opsguard.config import make_target


def test_resolver_deadline_is_bounded(monkeypatch):
    ready = threading.Event()
    release = threading.Event()
    done = threading.Event()

    def blocked(*_args, **_kwargs):
        ready.set()
        try:
            release.wait(timeout=2)
            return []
        finally:
            done.set()

    monkeypatch.setattr(network.socket, "getaddrinfo", blocked)
    try:
        with pytest.raises(TimeoutError):
            network.resolve("localhost", 80, 0.05)
        assert ready.wait(timeout=1)
        assert not done.is_set()
    finally:
        release.set()
        assert done.wait(timeout=1)


def test_dns_failure_keeps_tcp_unavailable(monkeypatch):
    def failure(*_args):
        raise socket.gaierror

    monkeypatch.setattr(network, "resolve", failure)
    checks = network.network_checks(make_target("example.invalid", 80), 0.05, 750)
    assert checks[0].evidence["reason"] == "dns_failure"
    assert checks[1].status == "unavailable"
    assert main(["network", "--host", "example.invalid", "--port", "80"]) == 1


def test_listener_permissions(monkeypatch):
    def denied(**_kwargs):
        raise psutil.AccessDenied

    monkeypatch.setattr(network.psutil, "net_connections", denied)
    assert network.listener_check(8080, "test.listener").status == "unavailable"


@pytest.mark.parametrize(("error", "reason"), [(TimeoutError(), "timeout"),
                                               (ssl.SSLError(), "tls_error"),
                                               (ValueError(), "http_error")])
def test_distinct_http_failures(monkeypatch, error, reason):
    monkeypatch.setattr(network, "resolve", lambda *_args: [])

    def fail(*_args):
        raise error

    monkeypatch.setattr(network, "http_status", fail)
    target = make_target("localhost", 80, "http://localhost/health")
    row = network.http_check(target.url, 0.05, 750, "test.http", target)
    assert row.evidence["reason"] == reason


def test_cli_exit_codes_and_both_format_positions(tmp_path, capsys):
    log = tmp_path / "app.log"
    log.write_text("INFO started\n")
    assert main(["--format", "json", "logs", "--file", str(log)]) == 0
    assert json.loads(capsys.readouterr().out)["schema_version"] == 1
    log.write_text("ERROR Permission denied\n")
    assert main(["logs", "--file", str(log), "--format", "json"]) == 1
    assert json.loads(capsys.readouterr().out)["findings"][0]["severity"] == "high"
    assert main(["logs", "--file", str(log.with_suffix(".old"))]) == 2
    assert "unavailable" in capsys.readouterr().out
    assert main(["network", "--host", "localhost", "--port", "65536", "--format", "json"]) == 2
    assert "port" in json.loads(capsys.readouterr().out)["error"]


def test_diagnose_writes_json_markdown_and_history(tmp_path, capsys):
    config = tmp_path / "run.toml"
    log = config.with_suffix(".log")
    log.write_text("ERROR Connection refused\n")
    config.write_text('disk_paths = []\nlog_files = ["run.log"]\nhistory_dir = "history"\n')
    for extension in ("json", "md"):
        output = tmp_path / f"report.{extension}"
        assert main(["diagnose", "--config", str(config), "--output", str(output)]) in (1, 2)
        assert output.exists()
    assert "## Observations" in output.read_text(encoding="utf-8")
    assert json.loads(output.with_suffix(".json").read_text())["scope"]["command"] == "diagnose"
    capsys.readouterr()
    assert main(["history", "--config", str(config), "--format", "json"]) == 0
    entries = json.loads(capsys.readouterr().out)["entries"]
    assert len(entries) == 2
    assert all(entry["timestamp_utc"].endswith("+00:00") for entry in entries)
    assert not list((tmp_path / "history").glob("*.tmp"))


def test_output_cannot_overwrite_config(tmp_path):
    config = tmp_path / "input.json"
    config.write_text("disk_paths = []\n")
    assert main(["diagnose", "--config", str(config), "--output", str(config)]) == 2
    assert config.read_text() == "disk_paths = []\n"
