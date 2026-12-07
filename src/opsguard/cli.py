import argparse
import json
import sys
from dataclasses import replace
from pathlib import Path

from .config import Config, load_config, make_target, number
from .orchestrator import run
from .reports import atomic_write, history, json_report, markdown, save_history


def parser():
    root = argparse.ArgumentParser(prog="opsguard", description="Collect read-only diagnostics and incident evidence.")
    root.add_argument("--format", choices=("text", "json"), default="text")
    commands = root.add_subparsers(dest="command", required=True)
    descriptions = {"health": "Sample system resources", "logs": "Classify a bounded log tail",
                    "network": "Check explicit DNS, TCP and HTTP endpoints",
                    "diagnose": "Correlate checks and write an incident report",
                    "history": "List recent diagnostic reports"}
    for name, description in descriptions.items():
        command = commands.add_parser(name, help=description)
        command.add_argument("--format", choices=("text", "json"), default=argparse.SUPPRESS)
        command.add_argument("--config", type=Path, required=name == "diagnose")
        if name == "logs":
            command.add_argument("--file", type=Path, required=True)
        if name == "network":
            command.add_argument("--host", required=True)
            command.add_argument("--port", required=True, type=int)
            command.add_argument("--url")
            command.add_argument("--timeout", type=float)
        if name == "diagnose":
            command.add_argument("--output", type=Path, required=True, help="Destination ending in .md, .txt, or .json")
        if name in {"diagnose", "history"}:
            command.add_argument("--history-dir", type=Path)
    return root


def exit_code(report):
    findings = report["findings"]
    if any(finding.status in {"error", "unavailable"} and "skipped_due_to" not in finding.evidence
           for finding in findings):
        return 2
    return 1 if any(finding.status == "finding" for finding in findings) else 0


def main(argv=None):
    args = parser().parse_args(argv)
    try:
        config = load_config(args.config) if args.config else Config()
        history_dir = getattr(args, "history_dir", None) or config.history_dir
        if args.command == "history":
            entries = history(history_dir)
            if args.format == "json":
                print(json.dumps({"schema_version": 1, "entries": entries}, indent=2))
            else:
                for entry in entries:
                    stamp = entry.get("timestamp_utc", entry["file"])
                    print(f"{stamp} — {entry.get('findings', '?')} findings ({entry['status']})")
                if not entries:
                    print("No diagnostic reports found")
            return 2 if any(entry["status"] == "unavailable" for entry in entries) else 0
        target = None
        if args.command == "network":
            target = make_target(args.host, args.port, args.url)
            if args.timeout is not None:
                config = replace(config, timeout=number(args.timeout, "timeout", 0.05, 15))
        if args.command == "diagnose":
            if args.output.suffix.lower() not in {".md", ".txt", ".json"}:
                raise ValueError("report output must end in .md, .txt, or .json")
            for source in (args.config, *config.log_files):
                if args.output.resolve() == source.resolve() or (
                        args.output.exists() and source.exists() and args.output.samefile(source)):
                    raise ValueError("report output overlaps a diagnostic input")
        report = run(args.command, config, log_file=getattr(args, "file", None), target=target)
        if args.command == "diagnose":
            render = json_report if args.output.suffix.lower() == ".json" else markdown
            atomic_write(args.output, render(report))
            save_history(history_dir, report)
        output = json_report(report) if args.format == "json" else markdown(report)
        print(output, end="")
        return exit_code(report)
    except OSError as error:
        message = f"{type(error).__name__} while reading inputs or writing diagnostic output"
    except (ValueError, RuntimeError) as error:
        message = "Configuration contains invalid UTF-8" if isinstance(error, UnicodeError) else str(error)
    if args.format == "json":
        print(json.dumps({"schema_version": 1, "error": message}))
    else:
        print(f"opsguard: {message}", file=sys.stderr)
    return 2
