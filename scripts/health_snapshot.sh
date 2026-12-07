#!/usr/bin/env bash
set -euo pipefail
export LC_ALL=C

if [[ $# -gt 1 || ${1:-/} != /* ]]; then
    printf 'Usage: bash scripts/health_snapshot.sh [/absolute/filesystem/path]\n' >&2
    exit 2
fi
disk_path=${1:-/}
result=0

section() {
    local label=$1
    local tool=$2
    shift 2
    printf '\n%s\n' "$label"
    if ! command -v "$tool" >/dev/null 2>&1; then
        printf '%s unavailable\n' "$tool" >&2
        result=2
    elif ! timeout 3s "$tool" "$@" | awk 'NR <= 12 { print substr($0, 1, 200) }'; then
        printf '%s failed or timed out\n' "$tool" >&2
        result=2
    fi
}

for required in timeout awk date; do
    if ! command -v "$required" >/dev/null 2>&1; then
        printf 'Required utility unavailable: %s\n' "$required" >&2
        exit 2
    fi
done

date -u '+%Y-%m-%dT%H:%M:%SZ'
section "Load and uptime" uptime
section "Memory and swap" free -m
section "Disk usage" df -P -- "$disk_path"
section "Processes by CPU" ps -eo pid,comm,pcpu,pmem --sort=-pcpu
section "Listening TCP sockets" ss -ltn
exit "$result"
