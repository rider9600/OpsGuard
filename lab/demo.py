"""Run controlled diagnostics and record measured observations."""
import argparse
import errno
import json
import socket
import subprocess
import sys
import tempfile
import threading
import time
from contextlib import contextmanager
from dataclasses import replace
from pathlib import Path

from app import server
from opsguard.checks import cgroup
from opsguard.config import Config, Target, Thresholds
from opsguard.orchestrator import run
from opsguard.reports import atomic_write, json_report


APP = Path(__file__).with_name("app.py")
PRESSURE = """
import sys, time
from pathlib import Path

mode, marker = sys.argv[1:]
if mode == 'memory':
    buffer = bytearray(56 * 1024 * 1024)
    for offset in range(0, len(buffer), 4096):
        buffer[offset] = 1
Path(marker).touch()
if mode == 'cpu':
    end = time.monotonic() + 4
    while time.monotonic() < end:
        pass
else:
    time.sleep(4)
"""


@contextmanager
def running(port=0):
    with server(port) as app:
        worker = threading.Thread(target=app.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        worker.start()
        try:
            yield app
        finally:
            app.shutdown()
            worker.join(timeout=1)


def endpoint(port, host="127.0.0.1", *, http=True):
    return Target(host, port, f"http://{host}:{port}/health" if http else None)


def save(output, name, report):
    path = output / f"{name}.json"
    atomic_write(path, json_report(report))
    return path.name


def check(report, check_id):
    return next((row for row in report["checks"] + report["findings"] if row.check_id == check_id), None)


def observed(report, check_id):
    row = check(report, check_id)
    return (row.evidence.get("reason") or row.status) if row else "absent"


def result(name, expected, actual, artifacts):
    return {"scenario": name, "expected": expected, "observed": actual,
            "status": "pass" if actual == expected else "fail", "evidence": artifacts}


def network_scenarios(output, temp):
    results = []
    config = Config(timeout=4 if sys.platform == "win32" else 1, disk_paths=(),
                    thresholds=Thresholds(http_ms=2000))
    log = temp / "service.log"

    def inspect(target):
        return run("network", config, target=target)

    def diagnose(target):
        return run("diagnose", replace(config, log_files=(log,), targets=(target,)))

    with running() as app:
        port = app.server_port
        target = endpoint(port)
        baseline = inspect(target)
        baseline_file = save(output, "service-baseline", baseline)
        results.append(result("healthy", "healthy", observed(baseline, "network.1.http"), [baseline_file]))
        # Keep the healthy service on the port while a second socket attempts the same bind.
        with socket.socket() as duplicate:
            try:
                duplicate.bind(("127.0.0.1", port))
            except OSError as error:
                if error.errno != errno.EADDRINUSE and getattr(error, "winerror", None) != 10048:
                    raise
                log.write_text("ERROR Address already in use\n", encoding="utf-8")
            else:
                log.write_text("INFO Second bind succeeded\n", encoding="utf-8")
        conflict = diagnose(target)
        conflict_file = save(output, "port-conflict", conflict)
        log.write_text("INFO Duplicate socket closed\n", encoding="utf-8")
        conflict_recovery = diagnose(target)
        results.append(result("port-conflict", ["finding", "absent", "healthy"], [
            observed(conflict, "rule.port_conflict"), observed(conflict_recovery, "rule.port_conflict"),
            observed(conflict_recovery, "network.1.http"),
        ], [baseline_file, conflict_file, save(output, "port-conflict-recovery", conflict_recovery)]))

        app.unhealthy = True
        http_failure = inspect(target)
        app.unhealthy = False
        http_recovery = inspect(target)
        results.append(result("http-500", ["http_status", 500, "healthy"], [
            observed(http_failure, "network.1.http"), check(http_failure, "network.1.http").evidence.get("http_status"),
            observed(http_recovery, "network.1.http"),
        ], [baseline_file, save(output, "http-500", http_failure), save(output, "http-recovery", http_recovery)]))

    crash = subprocess.run([sys.executable, str(APP), "--crash"], capture_output=True, timeout=3, check=False)
    if crash.returncode != 1:
        raise RuntimeError("Controlled service crash did not return its expected exit code")
    log.write_bytes(crash.stdout)
    stopped = diagnose(target)
    with running(port) as app:
        log.write_text("INFO Service restarted\n", encoding="utf-8")
        recovered = diagnose(target)
        results.append(result("stopped-service", ["connection_refused", "finding", "healthy"], [
            observed(stopped, "network.1.tcp"), observed(stopped, "rule.service_refused"),
            observed(recovered, "network.1.http"),
        ], [baseline_file, save(output, "stopped-service", stopped), save(output, "service-restarted", recovered)]))

        log.write_text("ERROR DNS resolution failed for opsguard-demo.invalid\n", encoding="utf-8")
        dns = diagnose(endpoint(port, "opsguard-demo.invalid", http=False))
        with socket.socket() as reserved:
            reserved.bind(("127.0.0.1", 0))
            unused_port = reserved.getsockname()[1]
        refusal = inspect(endpoint(unused_port, http=False))
        log.write_text("INFO Healthy target restored\n", encoding="utf-8")
        restored = inspect(target)
        results.append(result("dns-and-refusal", ["dns_failure", "finding", "connection_refused", "healthy"], [
            observed(dns, "network.1.dns"), observed(dns, "rule.dns_log"), observed(refusal, "network.1.tcp"),
            observed(restored, "network.1.http"),
        ], [baseline_file, save(output, "dns-failure", dns), save(output, "tcp-refusal", refusal),
            save(output, "dns-refusal-recovery", restored)]))
    return results


def pressure_scenario(mode, output, temp, container):
    check_id = f"system.cgroup.{mode}"
    name = f"{mode}-pressure"
    group = None
    if container and sys.platform == "linux":
        group = cgroup.directory()
    try:
        cpu = cgroup.cpu_sample(group) if group else None
        memory = cgroup.memory_sample(group) if group else None
    except (OSError, ValueError, KeyError, ZeroDivisionError):
        cpu, memory = None, None
    if not (cpu and 0 < cpu[1] <= 0.5 and memory and
            120 * 1024**2 <= memory[1] <= 128 * 1024**2 and memory[0] < 48 * 1024**2):
        return {"scenario": name, "status": "skip", "expected": f"{check_id} threshold",
                "observed": "Requires a verified cgroup v2 CPU quota and memory cap with headroom", "evidence": []}
    config = Config(disk_paths=(), thresholds=Thresholds(cpu_percent=80, memory_percent=42))
    baseline = run("health", config)
    marker = temp / f"{mode}.ready"
    with subprocess.Popen([sys.executable, "-c", PRESSURE, mode, str(marker)]) as child:
        try:
            deadline = time.monotonic() + 2
            while not marker.exists():
                if child.poll() is not None or time.monotonic() >= deadline:
                    raise RuntimeError(f"{mode} worker did not become ready")
                time.sleep(0.02)
            pressure = run("health", config)
        finally:
            if child.poll() is None:
                child.terminate()
            try:
                child.wait(timeout=2)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait(timeout=2)
    recovery = run("health", config)
    return result(name, ["healthy", "finding", "healthy"],
                  [observed(report, check_id) for report in (baseline, pressure, recovery)],
                  [save(output, f"{name}-{phase}", report)
                   for phase, report in zip(("baseline", "fault", "recovery"), (baseline, pressure, recovery))])


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--container", action="store_true")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as work:
        temp = Path(work)
        matrix = network_scenarios(args.output, temp)
        matrix.extend(pressure_scenario(mode, args.output, temp, args.container) for mode in ("cpu", "memory"))
    atomic_write(args.output / "matrix.json", json.dumps(matrix, indent=2) + "\n")
    for row in matrix:
        print(f"{row['scenario']}: {row['status']} ({row['observed']})")
    return int(any(row["status"] == "fail" for row in matrix))


if __name__ == "__main__":
    raise SystemExit(main())
