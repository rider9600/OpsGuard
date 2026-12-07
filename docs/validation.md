# Validation record

The Windows run used Python 3.12.10, psutil 7.2.2, and pytest 9.1.1. The package wheel built and installed offline against those existing dependencies. An initial run hit Windows sandbox restrictions on temporary directories. The verification commands below ran with approved access. A separate first run showed a TCP timeout before Windows returned its refusal. The lab uses a four-second Windows deadline to capture the refusal.

```powershell
python -m venv --system-site-packages .verify/run-venv
.\.verify\run-venv\Scripts\python.exe -m pip install --force-reinstall --no-build-isolation --no-deps --no-index .
.\.verify\run-venv\Scripts\python.exe -m pytest -q --basetemp=.verify/pytest-final
.\.verify\run-venv\Scripts\python.exe lab/demo.py --output lab-output
& 'C:/Program Files/Git/bin/bash.exe' -n scripts/health_snapshot.sh
& 'C:/Program Files/Git/bin/bash.exe' -n scripts/demo.sh
.\.verify\run-venv\Scripts\opsguard.exe --help
```

The full Windows suite returned `47 passed in 6.81s`. The installed entry point displayed all five subcommands, both Bash syntax checks exited 0, and the loopback lab exited 0.

## Ubuntu under WSL

The Ubuntu 24.04 run used Python 3.12.3, psutil 7.2.2, and pytest 9.2.0. The native Bash snapshot exited 0. The test suite returned `47 passed in 2.82s` and all five loopback entries passed. The WSL account lacked Docker socket access and its Docker CLI lacked Compose, so the two pressure scenarios skipped there.

```bash
bash scripts/health_snapshot.sh /
python3 -m venv --copies --system-site-packages .verify/wsl-venv
source .verify/wsl-venv/bin/activate
python -m pip install '.[test]'
python -m pytest -q --basetemp=.verify/pytest-linux
python lab/demo.py --output lab-output/linux
```

## GitHub Actions

The workflow at commit `4caa47f` passed on Ubuntu. Python 3.11 returned `47 passed in 0.86s` and Python 3.12 returned `47 passed in 0.87s`. The Docker Compose job passed all seven scenario entries, including the healthy control. It checked that every entry passed and printed the cgroup readings from the JSON reports. [Workflow run](https://github.com/rider9600/OpsGuard/actions/runs/47910864210) · [Compose job](https://github.com/rider9600/OpsGuard/actions/runs/47910864210/job/146947632725)

| Live container check | Baseline | Fault | Recovery | Threshold | Limit |
| --- | ---: | ---: | ---: | ---: | --- |
| `system.cgroup.cpu` | 1.24% | 105.50% | 0.94% | 80% | 0.5 CPU |
| `system.cgroup.memory` | 12.32% | 60.17% | 12.69% | 42% | 128 MiB |

Each row contains one sample per phase. The CPU ratio can exceed 100% when its short observation window crosses quota periods. The memory fault sample used 80,764,928 bytes out of 134,217,728 bytes. No OOM was injected.

## Experiments

The [Windows run matrix](../examples/lab-matrix.json) lists each expected and observed result. Full local reports appear under `lab-output/`, which is gitignored because the reports may include process and environment details.

| Scenario | Expected | Observed | Status | Evidence |
| --- | --- | --- | --- | --- |
| Local service baseline | Healthy HTTP | HTTP 200 | Pass, live | `lab-output/service-baseline.json` |
| Bounded CPU pressure | Cgroup CPU threshold during the worker, then healthy | Healthy, finding, healthy in Compose | Pass, live on GitHub Actions | Compose job, `cpu-pressure` |
| Bounded memory pressure | Cgroup memory threshold during the worker, then healthy | Healthy, finding, healthy in Compose | Pass, live on GitHub Actions | Compose job, `memory-pressure` |
| Stopped service | Refusal plus startup error correlation, then HTTP recovery | Refusal, `rule.service_refused`, and HTTP 200 after restart | Pass, live | `lab-output/stopped-service.json` and `service-restarted.json` |
| Duplicate bind | Bind rejected with an existing listener, then recovery | Real duplicate bind error, `rule.port_conflict`, then rule cleared and HTTP healthy | Pass, live | `lab-output/port-conflict.json` and `port-conflict-recovery.json` |
| DNS and TCP refusal | Reserved name fails, unused local port refuses, healthy control restored | DNS failure, `rule.dns_log`, separate local refusal, and healthy control | Pass, live probes with a controlled DNS log message | `lab-output/dns-failure.json` and `tcp-refusal.json` |
| HTTP 500 | TCP connects, HTTP 500 observed, then HTTP 200 | TCP connected, HTTP 500, and recovery | Pass, live | [Shareable HTTP 500 report](../examples/reports/http-500.json) and `lab-output/http-recovery.json` |
| Log processing | Error and warning counts, repeated signatures, malformed record | Two refusal signatures, one DNS signature, one OOM signature, and one malformed JSON line | Pass, file fixture | [Fixture report](../examples/reports/fixture-logs.md) |

The lab's deliberate controls confirm which fault was introduced. The emitted correlation remains a hypothesis because a real incident could have stale logs, unrelated listeners, or dependencies outside the measured namespace.

## Reproduction and cleanup

Run `bash scripts/demo.sh compose` on an authorized Linux system with Docker Compose. Its transient demo container uses a half-core quota, a 128 MiB memory cap, and a bounded PID count. The measured CPU worker runs for at most four seconds after readiness, and the memory worker touches 56 MiB while the lab checks for headroom. A baseline and a recovery sample surround each experiment. No pressure worker starts unless the runner can verify its own cgroup limits. The script removes the disposable project on exit. An interrupted manual Compose run can be cleaned up with `docker compose -f lab/compose.yaml down` using the same project name if one was supplied.

Run `python lab/demo.py --output lab-output` from an activated environment to reproduce the loopback cases without Docker. The runner uses ephemeral loopback ports and shuts down its services and temporary work files. The `.invalid` probe uses the system resolver. Loopback integration tests do not require an external DNS response. Review timestamped findings in the reports before comparing results between runs. Timings are single observations, not benchmarks.
