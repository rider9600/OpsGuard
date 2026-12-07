import json
import os
import re
import stat
from collections import Counter

from ..models import Check, problem


PATTERNS = {
    "bind_in_use": r"address already in use|eaddrinuse",
    "connection_refused": r"connection (?:actively )?refused|econnrefused",
    "dns_error": r"name or service not known|temporary failure in name resolution|"
                 r"dns (?:resolution )?(?:error|failed|failure)|getaddrinfo failed",
    "timeout": r"timed?\s*out|timeout|etimedout",
    "permission_denied": r"permission denied|eacces|operation not permitted",
    "oom": r"out of memory|oom[-_ ]kill(?:ed|er)?|memoryerror|cannot allocate memory",
}
SIGNATURES = {name: re.compile(pattern, re.I) for name, pattern in PATTERNS.items()}
LEVEL = re.compile(r"^\s*(?:\d{4}-\d\d-\d\d[ T][\d:.+Z-]+\s+)?"
                   r"\[?(CRITICAL|ERROR|WARNING|WARN|INFO|DEBUG)\b\]?", re.I)
SECRET = re.compile(r"\b(?:authorization|password|passwd|token|api[_-]?key|secret|cookie)\b"
                    r'["\']?\s*[:=]\s*(?:"[^"]*"|\'[^\']*\'|(?:Bearer\s+)?[^\s,;]+)', re.I)
LEVELS = {"CRITICAL": "critical", "ERROR": "error", "WARNING": "warn", "WARN": "warn"}


def parse_tail(data):
    counts = Counter()
    signatures = Counter()
    malformed = 0
    replacements = 0
    oversized = 0
    for raw in data.split(b"\n"):
        if not raw.strip():
            continue
        if len(raw) > 8192:
            oversized += 1
            continue
        line = raw.decode("utf-8", errors="replace").strip()
        replacements += line.count("\ufffd")
        message = line
        level = None
        if line.startswith("{"):
            try:
                record = json.loads(line)
                level = record.get("level", record.get("severity"))
                message = record.get("message", record.get("msg", ""))
                if not isinstance(message, str):
                    malformed += 1
                    continue
            except (ValueError, RecursionError):
                malformed += 1
                continue
        else:
            match = LEVEL.match(line)
            if match:
                level = match[1]
                message = line[match.end():]
        if isinstance(level, str) and level.upper() in LEVELS:
            counts[LEVELS[level.upper()]] += 1
        message = SECRET.sub("[redacted]", message)
        for name, pattern in SIGNATURES.items():
            if pattern.search(message):
                signatures[name] += 1
    return {"levels": dict(counts), "signatures": dict(signatures),
            "malformed_json_lines": malformed, "encoding_replacements": replacements,
            "oversized_lines": oversized}


def log_check(path, limit, check_id="logs.file"):
    evidence = {"source": path.name}
    try:
        flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NONBLOCK", 0)
        with os.fdopen(os.open(path, flags), "rb") as handle:
            initial = os.fstat(handle.fileno())
            if not stat.S_ISREG(initial.st_mode):
                raise ValueError
            start = max(0, initial.st_size - limit)
            handle.seek(max(0, start - 1))
            data = handle.read(initial.st_size - max(0, start - 1))
            if start:
                data = data[1:] if data.startswith(b"\n") else data.partition(b"\n")[2]
            current = os.fstat(handle.fileno())
            try:
                changed = not os.path.samestat(initial, path.stat()) or current.st_size < initial.st_size
            except FileNotFoundError:
                changed = True
    except (OSError, ValueError) as error:
        return problem(check_id, "Log file could not be read",
                       {**evidence, "exception": type(error).__name__},
                       "The file may be absent, restricted, or outside regular file storage",
                       "Verify the current log path and read permissions",
                       status="unavailable", confidence="unknown")
    evidence.update(parse_tail(data), bytes_parsed=len(data), tail_limited=bool(start),
                    rotation_or_truncation_seen=changed)
    levels = evidence["levels"]
    if levels or evidence["signatures"]:
        severity = "critical" if levels.get("critical") else "high" if levels.get("error") else "warning"
        return problem(check_id, "Log indicators found", evidence,
                       "Log messages suggest a failure or warning in the sampled window",
                       "Compare timestamps and service context with live observations", severity=severity)
    if (changed or (start and not data) or evidence["oversized_lines"]
            or evidence["malformed_json_lines"] or evidence["encoding_replacements"]):
        return problem(check_id, "Log sample was incomplete or malformed", evidence,
                       "Log size, rotation, truncation, or encoding may have hidden indicators",
                       "Recheck the active log, its format, and the configured tail size",
                       status="unavailable", confidence="unknown")
    summary = "Log sample contains no indicators" if data.strip() else "No complete log content in sample"
    return Check(check_id, "healthy", "info", summary, evidence)
