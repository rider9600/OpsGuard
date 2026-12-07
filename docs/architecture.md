# Architecture and design decisions

| Code | Responsibility |
| --- | --- |
| `cli.py`, `config.py` | Validate input, select output formats, and map results to exit codes. |
| `checks/system.py`, `checks/cgroup.py` | Sample host and process CPU, memory, swap, load, filesystems, and visible cgroup counters. |
| `checks/logs.py` | Seek into regular files and count severities and signatures in a bounded tail. |
| `checks/network.py` | Resolve names, connect sockets, inspect local listeners, and read bounded HTTP response headers. |
| `orchestrator.py`, `rules.py` | Collect observations and add evidence-linked hypotheses. |
| `reports.py` | Render reports, replace output atomically, and maintain local history without a database. |

## System and process scope

The system CPU check waits for a sample interval. Process CPU estimates use deltas in user plus system time and match PID with creation time to reduce PID-reuse errors. Processes can use multiple cores, so a process's percentage can exceed 100. RSS estimates resident physical pages and may include shared pages. Available memory includes memory the kernel estimates it can reclaim. Linux load average reflects runnable and uninterruptible tasks, including tasks waiting for I/O.

System totals and container limits get distinct IDs. For a finite cgroup v2 CPU quota, OpsGuard divides the change in CPU time by quota-scaled wall time. Short samples can cross quota periods and exceed 100%. The finite memory check uses `memory.current / memory.max`, including charged page cache. The limits sampled are those visible in the process's cgroup on the standard mount. Parent limits and custom mount layouts can affect the effective limit.

Bash provides a quick manual cross-check with native Linux utilities. Python provides configurable policy, structured output, and repeatable diagnostic rules.

## Logs and privacy

The collector checks the opened descriptor for a regular file, reads at most one byte beyond the tail limit to identify the first complete line, and handles observable rotation or truncation. Rotation races can still occur. It counts oversized lines, malformed JSON, and replacement characters separately from severity. A tail containing only a discarded line fragment is reported as unavailable. Text severity comes from a leading level, optionally preceded by a timestamp. JSON lines use `level` or `severity` and `message` or `msg`.

The parser strips common credential-like key/value and Bearer strings before signature matching. The report contains signature names and counts. Arbitrary JSON fields and other secret encodings are beyond the parser's redaction logic. Paths, basenames, addresses, and process names can be sensitive. Process arguments, URL paths and queries, and raw log lines are omitted from reports. Journald can be inspected manually with an appropriate account.

## Networking and persistence

The TCP probe uses the configured host and port. The optional HTTP probe resolves and probes its explicit URL independently. Python's system resolver has no cancellation API. A limit of four daemon resolver workers gives callers a deadline and bounds outstanding lookups. TCP attempts share a monotonic deadline. HTTP shares one deadline across resolution, connection, TLS, and complete headers. It samples no body, checks the system trust store for HTTPS, and follows no redirects.

Target-specific log correlations require a single target and a single log source because a generic message cannot reliably be assigned to one of several endpoints. Even in that scope, matching timestamps and service identity is a manual step. Unique history filenames and same-directory replacement let concurrent runs write complete files. The output and history writes are individually atomic. If the history write fails after the output file was written, the CLI returns exit 2 and the output remains available.
