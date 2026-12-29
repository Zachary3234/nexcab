#!/usr/bin/env bash
# Compatibility entry point for the native offline upgrade command.
set -euo pipefail
self=$(cd -- "$(dirname -- "$0")" && pwd)
exec "$self/bin/nexcab" update "$@"
