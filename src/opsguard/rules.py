from .models import problem


def correlate(checks):
    by_id = {check.check_id: check for check in checks}
    logs = [check for check in checks if check.check_id.startswith("logs.")]
    findings = []

    def add(rule, summary, supporting, hypothesis, recovery):
        findings.append(problem(f"rule.{rule}", summary,
                                {"supporting_checks": [check.check_id for check in supporting]},
                                hypothesis, recovery))

    oom_logs = [check for check in logs if "oom" in check.evidence.get("signatures", {})]
    memory = [check for check in checks if check.status == "finding"
              and check.check_id in {"system.memory", "system.cgroup.memory"}]
    if memory and oom_logs:
        add("memory_oom", "Memory threshold and OOM log indicator coincide", [*memory, *oom_logs],
            "Memory pressure may have contributed to the logged failure",
            "Compare log times with service memory limits and cgroup or kernel OOM events")

    tcp_checks = [check for check in checks if check.check_id.endswith(".tcp")]
    if len(tcp_checks) == 1 and len(logs) == 1:
        tcp, log = tcp_checks[0], logs[0]
        prefix = tcp.check_id.removesuffix(".tcp")
        signatures = log.evidence.get("signatures", {})
        levels = log.evidence.get("levels", {})
        dns, listeners = by_id.get(f"{prefix}.dns"), by_id.get(f"{prefix}.listener")
        if (tcp.evidence.get("reason") == "connection_refused"
                and (levels.get("error") or levels.get("critical"))):
            add("service_refused", "Expected TCP port refused a connection and the log contains errors",
                [tcp, log], "The logged application failure may explain the refused connection",
                "Match the failed service and log timestamp to the expected listener")
        if "bind_in_use" in signatures and listeners and listeners.evidence.get("listeners"):
            add("port_conflict", "Bind error and visible local listener on the expected port",
                [listeners, log], "An existing local listener may occupy the application's bind address",
                "Compare bind address and port in the service config with the local socket inventory")
        if "dns_error" in signatures and dns and dns.evidence.get("reason") == "dns_failure":
            add("dns_log", "DNS resolution failed and the log contains a DNS indicator", [dns, log],
                "The logged failure and current lookup may share a resolver or name issue",
                "Compare the logged hostname and resolver settings with the configured target")
    pressure = [check for check in checks if check.status == "finding"
                and check.check_id in {"system.cpu", "system.memory", "system.load",
                                       "system.cgroup.cpu", "system.cgroup.memory"}]
    for http in (check for check in checks if check.evidence.get("reason") == "slow_http"):
        if pressure:
            findings.append(problem(f"rule.{http.check_id}.pressure", "Slow HTTP coincides with local pressure",
                                    {"supporting_checks": [http.check_id, *(check.check_id for check in pressure)]},
                                    "The observations may be associated if the application shares the measured resources",
                                    "Check deployment scope and compare resource timing against request latency"))
    return findings
