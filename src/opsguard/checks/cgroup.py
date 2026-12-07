import time
from pathlib import Path


def directory():
    """Locate the process cgroup on a standard Linux cgroup v2 mount."""
    for line in Path("/proc/self/cgroup").read_text().splitlines():
        if line.startswith("0::"):
            relative = Path(line[3:]).relative_to("/")
            if ".." in relative.parts:
                return None
            return Path("/sys/fs/cgroup") / relative
    return None


def cpu_sample(path):
    quota, period = (path / "cpu.max").read_text().split()
    if quota == "max":
        return None
    usage = dict(line.split() for line in (path / "cpu.stat").read_text().splitlines())
    return int(usage["usage_usec"]), int(quota) / int(period), time.monotonic()


def memory_sample(path):
    limit = (path / "memory.max").read_text().strip()
    if limit == "max":
        return None
    return int((path / "memory.current").read_text()), int(limit)
