#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
mkdir -p lab-output

case "${1:-compose}" in
    local)
        python lab/demo.py --output lab-output
        ;;
    compose)
        if ! command -v docker >/dev/null 2>&1 || ! docker compose version >/dev/null; then
            printf 'Docker with Compose is required. Run bash scripts/demo.sh local for loopback scenarios.\n' >&2
            exit 2
        fi
        project="opsguard-lab-$$"
        compose=(docker compose --project-name "$project" -f lab/compose.yaml)
        cleanup() { "${compose[@]}" down --remove-orphans; }
        trap cleanup EXIT
        trap 'exit 130' INT
        trap 'exit 143' TERM
        "${compose[@]}" build
        "${compose[@]}" run --rm -T --user "$(id -u):$(id -g)" \
            --volume "$PWD/lab-output:/evidence" demo python lab/demo.py --container --output /evidence
        ;;
    *)
        printf 'Usage: bash scripts/demo.sh [compose|local]\n' >&2
        exit 2
        ;;
esac
