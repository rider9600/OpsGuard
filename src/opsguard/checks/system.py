import sys
import time

import psutil

from ..models import Check, problem
from . import cgroup


def threshold(check_id, value, limit, evidence, recovery):
    details = {**evidence, "value": round(value, 2), "threshold": limit}
    if value >= limit:
        return problem(check_id, "Threshold reached", details,
                       "Resource pressure may affect workloads in this scope", recovery)
    return Check(check_id, "healthy", "info", "Below threshold", details)


def unavailable(check_id, error, **evidence):
    return problem(check_id, "Metric unavailable", {**evidence, "exception": type(error).__name__},
                   "The platform or permissions may restrict this metric",
                   "Verify platform support and inspect the metric from the relevant namespace",
                   status="unavailable", confidence="unknown")


def process_sample(interval):
    previous = {}
    start = time.monotonic()
    for process in psutil.process_iter(["create_time", "cpu_times"]):
        identity = process.pid, process.info["create_time"]
        times = process.info["cpu_times"]
        if identity[1] is not None and times is not None:
            previous[identity] = times.user + times.system
    cpu = psutil.cpu_percent(interval=interval)
    rows = []
    for process in psutil.process_iter(["name", "create_time", "cpu_times", "memory_info"]):
        info = process.info
        key = process.pid, info["create_time"]
        times = info["cpu_times"]
        process_cpu = None
        if key in previous and times is not None:
            elapsed = time.monotonic() - start
            process_cpu = round(max(0, (times.user + times.system - previous[key]) / elapsed * 100), 2)
        memory = info["memory_info"]
        if process_cpu is not None or memory is not None:
            rows.append({"pid": process.pid, "name": (info["name"] or "")[:80],
                         "cpu_percent": process_cpu, "rss_bytes": memory.rss if memory else None})
    return cpu, {
        f"top_{label}": sorted(
            (row for row in rows if row[metric] is not None),
            key=lambda row: (-row[metric], row["pid"]),
        )[:5] for label, metric in (("cpu", "cpu_percent"), ("memory", "rss_bytes"))
    }


def system_checks(config, *, cpu_interval=0.2):
    limits = config.thresholds
    rows = []
    group = None
    before = None
    if sys.platform == "linux":
        try:
            group = cgroup.directory()
            if group:
                before = cgroup.cpu_sample(group)
        except (OSError, ValueError, KeyError, ZeroDivisionError) as error:
            rows.append(unavailable("system.cgroup.cpu", error))
    try:
        cpu, processes = process_sample(cpu_interval)
        rows.append(threshold("system.cpu", cpu, limits.cpu_percent, {},
                              "Review sustained CPU use and the busiest processes"))
        if processes["top_cpu"] or processes["top_memory"]:
            rows.append(Check("system.processes", "healthy", "info", "Visible processes sampled", processes))
        else:
            rows.append(unavailable("system.processes", PermissionError()))
    except (psutil.Error, OSError, NotImplementedError) as error:
        rows.append(unavailable("system.processes", error))
        try:
            cpu = psutil.cpu_percent(interval=cpu_interval)
            rows.append(threshold("system.cpu", cpu, limits.cpu_percent, {},
                                  "Review sustained CPU use and the busiest processes"))
        except (psutil.Error, OSError, NotImplementedError) as cpu_error:
            rows.append(unavailable("system.cpu", cpu_error))
    try:
        if sys.platform == "win32":
            raise NotImplementedError
        averages = psutil.getloadavg()
        count = psutil.cpu_count()
        if not count:
            raise NotImplementedError
        rows.append(threshold("system.load", averages[0] / count, limits.load_per_cpu,
                              {"averages": list(averages), "logical_cpus": count},
                              "Compare runnable and blocked tasks over a longer interval"))
    except (psutil.Error, OSError, AttributeError, NotImplementedError) as error:
        rows.append(unavailable("system.load", error))
    try:
        memory = psutil.virtual_memory()
        rows.append(threshold("system.memory", memory.percent, limits.memory_percent,
                              {"available_bytes": memory.available, "total_bytes": memory.total},
                              "Review memory consumers and workload limits"))
    except (psutil.Error, OSError, NotImplementedError) as error:
        rows.append(unavailable("system.memory", error))
    try:
        swap = psutil.swap_memory()
        evidence = {"used_bytes": swap.used, "total_bytes": swap.total}
        if swap.total:
            rows.append(threshold("system.swap", swap.percent, limits.swap_percent, evidence,
                                  "Inspect paging activity and available memory"))
        else:
            rows.append(Check("system.swap", "healthy", "info", "No swap configured", evidence))
    except (psutil.Error, OSError, NotImplementedError) as error:
        rows.append(unavailable("system.swap", error))
    if group:
        if before:
            try:
                after = cgroup.cpu_sample(group)
                if not after or after[1] != before[1]:
                    raise ValueError("CPU quota changed")
                used = after[0] - before[0]
                capacity = (after[2] - before[2]) * before[1] * 1_000_000
                rows.append(threshold("system.cgroup.cpu", 100 * used / capacity, limits.cpu_percent,
                                      {"quota_cpus": before[1], "usage_delta_usec": used},
                                      "Review processes within the cgroup and its CPU quota"))
            except (OSError, ValueError, KeyError, ZeroDivisionError) as error:
                rows.append(unavailable("system.cgroup.cpu", error))
        try:
            sampled = cgroup.memory_sample(group)
            if sampled:
                used, capacity = sampled
                rows.append(threshold("system.cgroup.memory", 100 * used / capacity, limits.memory_percent,
                                      {"used_bytes": used, "limit_bytes": capacity},
                                      "Review the workload and cgroup memory limit before restarting"))
        except (OSError, ValueError, ZeroDivisionError) as error:
            rows.append(unavailable("system.cgroup.memory", error))
    for index, path in enumerate(config.disk_paths, start=1):
        check_id = f"system.disk.{index}"
        try:
            disk = psutil.disk_usage(path)
            rows.append(threshold(check_id, disk.percent, limits.disk_percent,
                                  {"path": path, "free_bytes": disk.free, "total_bytes": disk.total},
                                  "Inspect usage on this filesystem and review retention"))
        except (psutil.Error, OSError, NotImplementedError) as error:
            rows.append(unavailable(check_id, error, path=path))
    return rows
