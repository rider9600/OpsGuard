import json
import os
import tempfile
import uuid
from dataclasses import asdict
from pathlib import Path


def json_report(report):
    return json.dumps(report, default=asdict, indent=2, allow_nan=False) + "\n"


def markdown(report):
    command = report["scope"]["command"]
    lines = [f"# OpsGuard {command} report", "", f"UTC timestamp {report['timestamp_utc']}",
             "", "## Checks", ""]
    lines.extend(f"- `{check.check_id}` — **{check.status}** — {check.summary}"
                 for check in report["checks"])
    lines.extend(["", "## Observations", ""])
    for check in report["checks"]:
        lines += [f"- `{check.check_id}`", ""]
        lines.extend("      " + line for line in json.dumps(check.evidence, indent=2).splitlines())
        lines.append("")
    lines.extend(["## Findings", ""])
    if not report["findings"]:
        lines.extend(["No findings in the sampled checks.", ""])
    for finding in report["findings"]:
        lines.extend([f"### {finding.check_id} — {finding.severity} — {finding.status}", "",
                      finding.summary, "", f"- Hypothesis ({finding.confidence}) — {finding.hypothesis}",
                      f"- Manual recovery — {finding.recovery}", "", "Evidence", ""])
        lines.extend("    " + line for line in json.dumps(finding.evidence, indent=2).splitlines())
        lines.append("")
    lines.extend(["## Limitations", "", *(f"- {item}" for item in report["limitations"])])
    return "\n".join(lines) + "\n"


def atomic_write(path, contents):
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", newline="\n", dir=path.parent,
                                         prefix=".opsguard-", suffix=".tmp", delete=False) as handle:
            temporary = Path(handle.name)
            handle.write(contents)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def save_history(directory, report):
    stamp = report["timestamp_utc"].replace(":", "").replace("+", "_")
    path = directory / f"{stamp}-{uuid.uuid4().hex}.json"
    atomic_write(path, json_report(report))


def history(directory, limit=20):
    entries = []
    try:
        candidates = [path for path in directory.glob("*.json")
                      if path.name.count("-") >= 3 and path.is_file()]
        for path in sorted(candidates, reverse=True)[:limit]:
            entry = {"file": path.name, "status": "unavailable"}
            try:
                with path.open("rb") as handle:
                    contents = handle.read(2 * 1024 * 1024 + 1)
                if len(contents) > 2 * 1024 * 1024:
                    raise ValueError
                report = json.loads(contents)
                if report["schema_version"] != 1 or not isinstance(report["findings"], list):
                    raise ValueError
                entry.update(status="available", timestamp_utc=report["timestamp_utc"],
                             findings=len(report["findings"]))
            except (OSError, ValueError, TypeError, KeyError, RecursionError):
                pass
            entries.append(entry)
    except OSError as error:
        raise ValueError("History directory could not be read") from error
    return entries
