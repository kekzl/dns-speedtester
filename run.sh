#!/usr/bin/env bash
# Wrapper: startet den Benchmark im Container. Argumente werden durchgereicht.
set -euo pipefail
cd "$(dirname "$0")"
exec docker compose run --rm --quiet-pull dns-speedtest "$@"
