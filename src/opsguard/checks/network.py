import errno
import queue
import re
import socket
import ssl
import threading
import time

import psutil

from ..config import validate_url
from ..models import Check, problem


# getaddrinfo has no Python timeout or cancellation API.
_RESOLVERS = threading.BoundedSemaphore(4)


def resolve(host, port, timeout):
    result = queue.Queue(maxsize=1)
    if not _RESOLVERS.acquire(blocking=False):
        raise TimeoutError("Resolver worker limit reached")

    def lookup():
        try:
            result.put(socket.getaddrinfo(host, port, type=socket.SOCK_STREAM, proto=socket.IPPROTO_TCP))
        except OSError as error:
            result.put(error)
        finally:
            _RESOLVERS.release()

    worker = threading.Thread(target=lookup, daemon=True)
    try:
        worker.start()
    except RuntimeError:
        _RESOLVERS.release()
        raise OSError("Resolver worker could not start") from None
    try:
        addresses = result.get(timeout=timeout)
    except queue.Empty:
        raise TimeoutError("Resolver deadline exceeded") from None
    if isinstance(addresses, OSError):
        raise addresses
    if not addresses:
        raise socket.gaierror("No addresses")
    return list(dict.fromkeys(addresses))[:16]


def remaining(deadline):
    seconds = deadline - time.monotonic()
    if seconds <= 0:
        raise TimeoutError("Probe deadline exceeded")
    return seconds


def connect(addresses, deadline):
    errors = []
    for family, kind, protocol, _, address in addresses:
        connection = socket.socket(family, kind, protocol)
        try:
            connection.settimeout(remaining(deadline))
            connection.connect(address)
            return connection
        except OSError as error:
            connection.close()
            errors.append(error)
    for error in errors:
        if isinstance(error, TimeoutError):
            raise error
    if all(isinstance(error, ConnectionRefusedError) or error.errno == errno.ECONNREFUSED
           for error in errors):
        raise ConnectionRefusedError
    raise next((error for error in errors if not isinstance(error, ConnectionRefusedError)), errors[-1])


def read_status(connection, deadline):
    response = bytearray()
    while len(response) < 16384:
        connection.settimeout(remaining(deadline))
        chunk = connection.recv(min(4096, 16384 - len(response)))
        if not chunk:
            break
        response.extend(chunk)
        while b"\r\n\r\n" in response:
            header, _, body = response.partition(b"\r\n\r\n")
            match = re.fullmatch(rb"HTTP/1\.[01] ([1-5][0-9]{2})(?: [^\r\n]*)?",
                                 header.split(b"\r\n", 1)[0])
            if not match:
                raise ValueError("Invalid HTTP status line")
            code = int(match[1])
            if code < 200 and code != 101:
                response = body
            else:
                return code
    raise ValueError("Incomplete or oversized HTTP response headers")


def http_status(parsed, addresses, deadline):
    context = ssl.create_default_context() if parsed.scheme == "https" else None
    path = parsed.path or "/"
    if parsed.query:
        path += "?" + parsed.query
    request = (f"GET {path} HTTP/1.1\r\nHost: {parsed.netloc}\r\n"
               "Connection: close\r\nUser-Agent: OpsGuard/0.1\r\n\r\n").encode("ascii")
    with connect(addresses, deadline) as raw:
        raw.settimeout(remaining(deadline))
        if context:
            with context.wrap_socket(raw, server_hostname=parsed.hostname) as connection:
                connection.settimeout(remaining(deadline))
                connection.sendall(request)
                return read_status(connection, deadline)
        raw.sendall(request)
        return read_status(raw, deadline)


def elapsed_ms(start):
    return round((time.monotonic() - start) * 1000, 2)


def network_failure(check_id, stage, error, evidence):
    if isinstance(error, TimeoutError):
        reason, hypothesis = "timeout", "The relevant resolver, route, or service may be too slow"
    elif isinstance(error, socket.gaierror):
        reason, hypothesis = "dns_failure", "The resolver may lack a usable record or be unavailable"
    elif isinstance(error, ConnectionRefusedError):
        reason, hypothesis = "connection_refused", "A listener may be absent or traffic may be actively rejected"
    elif isinstance(error, ssl.SSLError):
        reason, hypothesis = "tls_error", "Certificate validation or TLS negotiation may have failed"
    else:
        reason = "http_error" if stage == "HTTP" else "connection_error"
        hypothesis = "The endpoint or local network stack may have rejected the operation"
    name = reason.replace("_", " ")
    return problem(check_id, f"{stage}: {name}", {**evidence, "reason": reason},
                   hypothesis, f"Verify the configured endpoint and inspect {stage} from the affected scope",
                   severity="high")


def listener_check(port, check_id):
    evidence = {"port": port}
    try:
        connections = psutil.net_connections(kind="tcp")
    except (psutil.Error, OSError, NotImplementedError) as error:
        return problem(check_id, "Local listener inspection unavailable",
                       {**evidence, "exception": type(error).__name__},
                       "Permissions or the platform may restrict socket inventory",
                       "Inspect sockets from the service namespace using ss", status="unavailable",
                       confidence="unknown")
    listeners = []
    for conn in connections:
        if conn.status == psutil.CONN_LISTEN and conn.laddr.port == port:
            try:
                name = psutil.Process(conn.pid).name()[:80] if conn.pid is not None else None
            except (psutil.Error, OSError):
                name = None
            listeners.append({"address": conn.laddr.ip, "pid": conn.pid, "name": name})
    listeners.sort(key=lambda item: (item["address"], item["pid"] or 0))
    return Check(check_id, "healthy", "info", "Local socket inventory inspected",
                 {**evidence, "listeners": listeners[:16], "visible_listener_count": len(listeners)})


def network_checks(target, timeout, http_limit, prefix="network"):
    host, port = target.host, target.port
    endpoint = {"host": host, "port": port}
    start = time.monotonic()
    dns_id, tcp_id = f"{prefix}.dns", f"{prefix}.tcp"
    try:
        addresses = resolve(host, port, timeout)
        rows = [Check(dns_id, "healthy", "info", "Endpoint resolved",
                      {**endpoint, "addresses": sorted({row[4][0] for row in addresses}),
                       "elapsed_ms": elapsed_ms(start)})]
    except OSError as error:
        addresses = []
        rows = [network_failure(dns_id, "DNS", error, {**endpoint, "elapsed_ms": elapsed_ms(start)})]
    if not addresses:
        rows.append(problem(tcp_id, "TCP probe unavailable after resolution failure",
                            {**endpoint, "skipped_due_to": dns_id},
                            "No usable address was returned", "Resolve the DNS finding and retry",
                            status="unavailable", confidence="observed"))
    else:
        start = time.monotonic()
        try:
            with connect(addresses, start + timeout):
                rows.append(Check(tcp_id, "healthy", "info", "TCP connection established",
                                  {**endpoint, "elapsed_ms": elapsed_ms(start)}))
        except OSError as error:
            rows.append(network_failure(tcp_id, "TCP", error, {**endpoint, "elapsed_ms": elapsed_ms(start)}))
    rows.append(listener_check(port, f"{prefix}.listener"))
    if target.url:
        rows.append(http_check(target.url, timeout, http_limit, f"{prefix}.http", target))
    return rows


def http_check(url, timeout, limit, check_id, target):
    parsed = validate_url(url)
    host, port = parsed.hostname, parsed.port or (443 if parsed.scheme == "https" else 80)
    evidence = {"host": host, "port": port, "scheme": parsed.scheme,
                "same_target": host.lower() == target.host.lower() and port == target.port}
    start = time.monotonic()
    try:
        addresses = resolve(host, port, timeout)
        status = http_status(parsed, addresses, start + timeout)
    except (OSError, ValueError) as error:
        return network_failure(check_id, "HTTP", error, {**evidence, "elapsed_ms": elapsed_ms(start)})
    duration = elapsed_ms(start)
    evidence = {**evidence, "http_status": status, "elapsed_ms": duration, "threshold_ms": limit}
    if not 200 <= status < 300:
        return problem(check_id, f"Unhealthy HTTP status {status}", {**evidence, "reason": "http_status"},
                       "The application, route, or its dependencies may be unhealthy",
                       "Inspect the health route configuration and service logs", severity="high")
    if duration >= limit:
        return problem(check_id, "HTTP latency threshold reached", {**evidence, "reason": "slow_http"},
                       "The delay may come from DNS, connection setup, TLS, or application processing",
                       "Compare request and dependency timing across multiple samples")
    return Check(check_id, "healthy", "info", "Healthy HTTP status", evidence)
