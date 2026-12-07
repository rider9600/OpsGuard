import ipaddress
import math
import re
import tomllib
from dataclasses import dataclass, fields
from pathlib import Path
from urllib.parse import urlsplit


@dataclass(frozen=True)
class Thresholds:
    cpu_percent: float = 85
    memory_percent: float = 85
    swap_percent: float = 50
    disk_percent: float = 85
    load_per_cpu: float = 1.5
    http_ms: float = 750


@dataclass(frozen=True)
class Target:
    host: str
    port: int
    url: str | None = None


@dataclass(frozen=True)
class Config:
    thresholds: Thresholds = Thresholds()
    disk_paths: tuple[str, ...] = (str(Path.cwd().anchor or "/"),)
    log_files: tuple[Path, ...] = ()
    targets: tuple[Target, ...] = ()
    timeout: float = 2
    tail_bytes: int = 65536
    history_dir: Path = Path(".opsguard/history")


def validate_host(host):
    if not isinstance(host, str) or not host or len(host) > 253 or "%" in host:
        raise ValueError("host must be an IP address or DNS name")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        labels = host.removesuffix(".").split(".")
        if not all(re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", label)
                   for label in labels):
            raise ValueError("host must be an IP address or ASCII DNS name") from None
    return host


def validate_url(url):
    if (not isinstance(url, str) or len(url) > 2048
            or any(ord(char) > 126 or ord(char) < 33 for char in url) or "#" in url):
        raise ValueError("URL must be a valid ASCII HTTP(S) URL without spaces or a fragment")
    try:
        parsed = urlsplit(url)
        port = parsed.port
        validate_host(parsed.hostname)
        if (parsed.scheme not in {"http", "https"} or parsed.username is not None
                or "\\" in url or parsed.netloc.endswith(":") or port == 0):
            raise ValueError
    except ValueError:
        raise ValueError("URL must be HTTP(S) with a valid host and port, without credentials") from None
    return parsed


def make_target(host, port, url=None):
    validate_host(host)
    if type(port) is not int or not 1 <= port <= 65535:
        raise ValueError("port must be an integer from 1 to 65535")
    if url is not None:
        validate_url(url)
    return Target(host, port, url)


def number(value, name, minimum, maximum):
    if type(value) not in (int, float) or not minimum <= value <= maximum or not math.isfinite(value):
        raise ValueError(f"{name} must be between {minimum} and {maximum}")
    return value


def keys(table, allowed, name):
    if not isinstance(table, dict) or table.keys() - set(allowed):
        raise ValueError(f"{name} contains invalid options or is not a table")


def paths(value, name):
    if (not isinstance(value, list) or len(value) > 16
            or any(not isinstance(item, str) or not item.strip() or not item.isprintable()
                   for item in value)):
        raise ValueError(f"{name} must be an array of up to 16 non-empty, printable paths")
    return value


def load_config(path: Path):
    with path.open("rb") as handle:
        data = handle.read(65537)
    if len(data) > 65536:
        raise ValueError("config exceeds 64 KiB")
    data = tomllib.loads(data.decode("utf-8"))
    keys(data, {"thresholds", "disk_paths", "log_files", "targets", "timeout", "tail_bytes",
                "history_dir"}, "config")
    thresholds = data.get("thresholds", {})
    keys(thresholds, (field.name for field in fields(Thresholds)), "thresholds")
    thresholds = Thresholds(**{
        name: number(value, name, 0, 100 if name.endswith("_percent") else
                     100 if name == "load_per_cpu" else 60000)
        for name, value in thresholds.items()
    })
    targets = data.get("targets", [])
    if not isinstance(targets, list) or len(targets) > 8:
        raise ValueError("targets must contain up to 8 tables")
    configured_targets = []
    for target in targets:
        keys(target, {"host", "port", "url"}, "target")
        configured_targets.append(make_target(target.get("host"), target.get("port"), target.get("url")))
    base = path.absolute().parent
    history = data.get("history_dir", ".opsguard/history")
    tail = data.get("tail_bytes", 65536)
    if type(tail) is not int:
        raise ValueError("tail_bytes must be an integer")
    return Config(
        thresholds=thresholds,
        disk_paths=tuple(str(base / item) for item in paths(
            data.get("disk_paths", list(Config().disk_paths)), "disk_paths")),
        log_files=tuple(base / item for item in paths(data.get("log_files", []), "log_files")),
        targets=tuple(configured_targets),
        timeout=number(data.get("timeout", 2), "timeout", 0.05, 15),
        tail_bytes=number(tail, "tail_bytes", 256, 1048576),
        history_dir=base / paths([history], "history_dir")[0],
    )
