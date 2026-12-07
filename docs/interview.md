# Interview preparation

## Candidate resume bullets

- Built OpsGuard, a Python diagnostics CLI that samples CPU and memory, classifies bounded log tails, and probes DNS, TCP, and HTTP independently.
- Implemented evidence-linked incident hypotheses and versioned JSON and Markdown reports with atomic local history.
- Reproduced loopback service outages, address-in-use errors, DNS failures, and HTTP 500 responses in a controlled local failure lab.
- Added pytest coverage for threshold boundaries, configuration validation, malformed logs, permission errors, and live loopback HTTP behavior.

## Questions and answers

1. **Why sample CPU over an interval?** CPU utilization represents time spent doing work divided by elapsed time. OpsGuard also computes process CPU using two readings of user and system CPU time.
2. **What happens if a process exits while you inspect it?** psutil may omit the process or return missing attributes. OpsGuard skips unavailable readings and pairs PID with creation time to avoid mixing reused PIDs.
3. **Why show available memory?** Linux can reclaim some cache. Available memory estimates what new workloads can use. A cgroup's charged memory is a separate measure relative to its own limit.
4. **What does load average measure?** Linux includes runnable tasks and tasks in uninterruptible sleep. High load can reflect I/O waits even when CPU utilization is moderate.
5. **How do DNS and TCP failures differ?** DNS looks up a name. TCP attempts a connection to an address and port. OpsGuard marks a TCP probe as skipped if the paired DNS lookup yields no address.
6. **What does HTTP 500 establish?** An HTTP endpoint reported a server error. The response reached the application layer, but the status leaves the underlying cause open.
7. **How do you bound log processing?** The reader seeks into the tail of an opened regular file, drops an incomplete leading line, and limits individual lines. Reports contain counts and signatures.
8. **How would you debug a refused connection?** Compare DNS, TCP, the socket inventory, and startup logs. Verify service scope and bind address, restore the appropriate service manually, and probe again.
9. **How do you handle subprocesses safely?** The lab uses explicit argument lists, deadlines, and child cleanup. The Bash snapshot uses fixed commands and options, quoted paths, and a timeout.
10. **Why use deterministic rules and JSON files?** The rules cite evidence and can be inspected directly. Atomic JSON writes give a small local tool durable history with little setup. A larger deployment would need indexing and retention decisions.
