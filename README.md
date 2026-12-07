# OpsGuard

OpsGuard is a read-only CLI for sampling Linux resources, examining log tails, and probing explicitly configured services. Reports keep observations separate from diagnostic hypotheses.

## Quick start

Run from the project directory on Linux with Python 3.11 or newer.

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install '.[test]'
opsguard --help
opsguard health --config configs/example.toml
opsguard logs --file tests/fixtures/service.log --format json
opsguard diagnose --config configs/example.toml --output .opsguard/incident.md
opsguard history --config configs/example.toml --format json
python -m pytest -q
```

The fixture log deliberately contains errors. A default diagnostic run samples system resources. Set `log_files` and `[[targets]]` in the sample TOML to include application evidence. For a healthy probe, start `python lab/app.py` in one terminal and use another for the following commands.

```bash
opsguard network --host 127.0.0.1 --port 8080 --url http://127.0.0.1:8080/health
bash scripts/health_snapshot.sh /
```

Use `--format json` for structured stdout. Choose `.json` for a structured incident file or `.md` / `.txt` for a readable report in Markdown syntax. `diagnose` writes both the requested file and a versioned JSON history entry. `--history-dir` overrides the history directory for `diagnose` and `history`.

| Exit | Meaning |
| --- | --- |
| 0 | Checks completed without findings. For history, all listed entries were readable. |
| 1 | At least one finding and no execution error. A TCP check skipped because DNS failed is still visibly unavailable. |
| 2 | Invalid input, execution failure, or an independently unavailable requested check. Reports can still contain observations and findings. |

## Thresholds and bounds

| Check | Default | Measurement |
| --- | ---: | --- |
| CPU | 85% | Sampled utilization or cgroup quota utilization |
| Memory | 85% | psutil utilization or usage relative to the finite cgroup limit |
| Swap | 50% | Percentage used when swap is configured |
| Disk | 85% | Usage on each configured filesystem |
| Load | 1.5 | One-minute average divided by logical CPU count |
| HTTP | 750 ms | DNS through complete response headers for a 2xx response |

Thresholds trigger at equality or above. Relative paths in TOML resolve against the config directory. The default log tail is 64 KiB per file. DNS and TCP each get a 2-second deadline by default. HTTP has one shared deadline across lookup, connection, TLS, and response headers. Use `network --timeout 4` when the platform needs more time to return a definitive result.

## Architecture

```mermaid
flowchart LR
    CLI["argparse and TOML"] --> ORCH["Orchestrator"]
    ORCH --> SYS["psutil and cgroup readings"]
    ORCH --> LOG["Bounded log parser"]
    ORCH --> NET["DNS, TCP, HTTP and sockets"]
    SYS --> OBS["Observations"]
    LOG --> OBS
    NET --> OBS
    OBS --> RULES["Correlation rules"]
    OBS --> REPORT["Markdown and JSON"]
    RULES --> REPORT
    REPORT --> HIST["Atomic JSON history"]
```

See the [architecture notes](docs/architecture.md), [fixture-log report](examples/reports/fixture-logs.md), and [live HTTP 500 report](examples/reports/http-500.json).

## Failure lab

```bash
bash scripts/demo.sh compose
bash scripts/demo.sh local
```

The runner captures a baseline, introduces a fault, records JSON evidence, and restores the baseline. Artifacts and the pass/fail/skip matrix go to `lab-output/`. The Compose run uses a disposable project and tears it down on exit. For an interactive Linux lab, run `docker compose -f lab/compose.yaml up --build -d`, probe `http://127.0.0.1:18080/health`, then run `docker compose -f lab/compose.yaml down`. Stop the standalone Python demo with Ctrl+C.

See the [validation matrix](docs/validation.md) and the [troubleshooting walkthrough](docs/troubleshooting.md).

## Scope and extension

- Container system totals can include the underlying host. OpsGuard separately reads finite CPU and memory limits in its visible cgroup v2. Cgroup v1, nonstandard mounts, and parent limits are outside that collector's coverage.
- Socket inventory describes the namespace running OpsGuard and can omit sockets or owners. Verify bind addresses and service scope before acting on a port-conflict hypothesis.
- HTTP uses direct connections and verifies TLS certificates with the platform trust store. It treats non-2xx responses as findings and leaves redirects unfollowed. TCP success establishes only that a connection was accepted.
- Log reports contain counts and predefined signatures. Review deployment names, paths, IPs, and process names before sharing a report.
- To extend OpsGuard, return a `Check` with bounded evidence and a stable ID, register the collector in the orchestrator, and test its behavior. In a new correlation rule, cite supporting check IDs and state the remaining uncertainty.

See [resume bullets and 10 interview questions](docs/interview.md).

## License

OpsGuard is available under the [MIT License](LICENSE).
