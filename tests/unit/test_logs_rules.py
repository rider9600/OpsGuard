import pytest

from opsguard.checks.logs import log_check, parse_tail
from opsguard.models import Check
from opsguard.rules import correlate


def test_levels_and_signatures_ignore_redacted_values():
    result = parse_tail(b'[WARN] timeout\n{"level":"CRITICAL","message":"Permission denied"}\n'
                        b'ERROR token="out of memory" password="connection refused"\n')
    assert result["levels"] == {"warn": 1, "critical": 1, "error": 1}
    assert result["signatures"] == {"timeout": 1, "permission_denied": 1}


def test_prefix_truncation_and_invalid_encoding(tmp_path):
    file = tmp_path / "app.log"
    file.write_bytes(b"ERROR ignored partial" + b"x" * 100 + b"\nINFO bad \xff\n")
    check = log_check(file, 40)
    assert check.status == "unavailable"
    assert check.evidence["encoding_replacements"] == 1
    assert check.evidence["levels"] == {}
    assert check.evidence["tail_limited"]


def test_missing_empty_and_malformed(tmp_path):
    file = tmp_path / "app.log"
    assert log_check(file, 256).status == "unavailable"
    file.touch()
    assert log_check(file, 256).status == "healthy"
    file.write_bytes(b'{"message":\n{"message":42}\n')
    check = log_check(file, 256)
    assert check.status == "unavailable"
    assert check.evidence["malformed_json_lines"] == 2


def test_log_access_denied(tmp_path, monkeypatch):
    def denied(*_args):
        raise PermissionError

    monkeypatch.setattr("opsguard.checks.logs.os.open", denied)
    assert log_check(tmp_path / "a.log", 256).evidence["exception"] == "PermissionError"


def test_tail_with_only_a_discarded_fragment_is_unavailable(tmp_path):
    file = tmp_path / "app.log"
    file.write_bytes(b"ERROR " + b"x" * 1024 + b"\n")
    check = log_check(file, 256)
    assert check.status == "unavailable"
    assert check.evidence["tail_limited"]
    assert check.evidence["bytes_parsed"] == 0


@pytest.mark.parametrize(("suffix", "status", "levels"), [
    (b"", "unavailable", {}),
    (b"WARN normal-sized warning\n", "finding", {"warn": 1}),
])
def test_oversized_lines_do_not_count_as_severity(tmp_path, suffix, status, levels):
    file = tmp_path / "app.log"
    file.write_bytes(b"ERROR " + b"x" * 8192 + b"\n" + suffix)
    check = log_check(file, 16384)
    assert check.status == status
    assert check.evidence["oversized_lines"] == 1
    assert check.evidence["levels"] == levels


@pytest.mark.parametrize(("reason", "signatures", "expected"), [
    ("connection_refused", {}, {"rule.service_refused"}),
    ("dns_failure", {"dns_error": 1}, {"rule.dns_log"}),
    (None, {"bind_in_use": 1}, {"rule.port_conflict"}),
    (None, {"oom": 1}, {"rule.memory_oom"}),
])
def test_correlation_uses_observation_references(reason, signatures, expected):
    checks = [
        Check("system.memory", "finding", "warning", "Memory threshold", {}),
        Check("logs.1", "finding", "high", "Indicators", {"signatures": signatures, "levels": {"error": 1}}),
        Check("network.1.dns", "finding", "high", "DNS", {"reason": reason}),
        Check("network.1.tcp", "finding", "high", "TCP", {"reason": reason}),
        Check("network.1.listener", "healthy", "info", "Listeners", {"listeners": [{"pid": 12}]}),
    ]
    findings = correlate(checks)
    assert {item.check_id for item in findings} == expected
    assert all(item.confidence == "possible" and item.evidence["supporting_checks"] for item in findings)


def test_ambiguous_log_target_pair_is_not_correlated():
    checks = [Check(f"logs.{index}", "finding", "high", "Logs", {"levels": {"error": 1}}) for index in (1, 2)]
    checks.append(Check("network.1.tcp", "finding", "high", "Refused", {"reason": "connection_refused"}))
    assert not correlate(checks)


def test_slow_http_association_is_explicitly_uncertain():
    rows = [
        Check("network.1.http", "finding", "warning", "Slow", {"reason": "slow_http"}),
        Check("system.cgroup.cpu", "finding", "warning", "CPU", {}),
    ]
    finding, = correlate(rows)
    assert finding.confidence == "possible"
    assert "if the application shares" in finding.hypothesis
