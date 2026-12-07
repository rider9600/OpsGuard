import sys
from datetime import UTC, datetime

from .checks.logs import log_check
from .checks.network import network_checks
from .checks.system import system_checks
from .rules import correlate


def run(command, config, *, log_file=None, target=None):
    started = datetime.now(UTC).isoformat(timespec="milliseconds")
    rows = []
    limitations = []
    if command in {"health", "diagnose"}:
        rows.extend(system_checks(config))
        limitations.append("System-wide psutil metrics may reflect host resources inside containers. "
                           "CPU quotas, memory limits, and namespace visibility can differ from these totals.")
    if command in {"logs", "diagnose"}:
        files = (log_file,) if log_file is not None else config.log_files
        for index, path in enumerate(files, 1):
            rows.append(log_check(path, config.tail_bytes, f"logs.{index}"))
        if files:
            limitations.append("Log counts cover bounded tails of current files. Matches lack verified chronology "
                               "and may include unrelated events. Raw lines are omitted.")
    if command in {"network", "diagnose"}:
        targets = (target,) if target is not None else config.targets
        for index, endpoint in enumerate(targets, 1):
            rows.extend(network_checks(endpoint, config.timeout, config.thresholds.http_ms, f"network.{index}"))
        if targets:
            limitations.append("Local socket inventory can omit entries or owners due to permissions or namespaces. "
                               "HTTP timing includes resolution and transport setup through response headers.")
    findings = correlate(rows) if command == "diagnose" else []
    return {"schema_version": 1, "timestamp_utc": started, "scope": {"command": command,
                                                                       "platform": sys.platform},
            "checks": rows, "findings": [row for row in rows if row.status != "healthy"] + findings,
            "limitations": limitations}
