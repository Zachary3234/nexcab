#!/usr/bin/env bash
# NexCab diagnostics (Linux).
#
# Prints a whitelisted summary only: version, install paths and permissions,
# configuration presence, daemon status lines, and log path/size. It never
# prints tokens, invite material, private keys, request bodies, or upstream
# addresses, and never dumps log or configuration contents.
set -euo pipefail

PROGRAM=diagnose.sh

self=$(cd -- "$(dirname -- "$0")" && pwd)
program_dir=$(cd -- "$self/.." && pwd)
record=$program_dir/.nexcab-install.env
NEXCAB_HOME=""
if [ -f "$record" ] && [ ! -L "$record" ]; then
    NEXCAB_HOME=$(sed -n "s/^NEXCAB_HOME='\(\/[^']*\)'$/\1/p" "$record")
fi

printf '== NexCab diagnostics ==\n'
printf 'program directory: %s\n' "$program_dir"
if [ -x "$program_dir/bin/nexcab" ]; then
    printf 'cli version: %s\n' "$("$program_dir/bin/nexcab" --version 2>/dev/null || echo 'unavailable')"
else
    printf 'cli version: unavailable (bin/nexcab missing or not executable)\n'
fi
if [ -x "$program_dir/bin/nexcabd" ]; then
    printf 'daemon version: %s\n' "$("$program_dir/bin/nexcabd" --version 2>/dev/null || echo 'unavailable')"
else
    printf 'daemon version: unavailable (bin/nexcabd missing or not executable)\n'
fi

if [ -n "${NEXCAB_HOME:-}" ]; then
    printf 'home: %s\n' "$NEXCAB_HOME"
    if [ -d "$NEXCAB_HOME" ]; then
        mode=$(ls -ld "$NEXCAB_HOME" | cut -d' ' -f1)
        printf 'home directory permissions: %s\n' "$mode"
    else
        printf 'home directory: not created yet (the daemon creates it on first start)\n'
    fi
    if [ -f "$NEXCAB_HOME/config.toml" ]; then
        printf 'config.toml: present (contents are not shown)\n'
    else
        printf 'config.toml: not present\n'
    fi
    log=$NEXCAB_HOME/logs/nexcabd.log
    if [ -f "$log" ]; then
        printf 'log: %s (%s bytes)\n' "$log" "$(wc -c <"$log" | tr -d ' ')"
    else
        printf 'log: %s (not present)\n' "$log"
    fi
    if [ -S "${XDG_RUNTIME_DIR:-/nonexistent}/nexcab/admin.sock" ] || [ -e "${XDG_RUNTIME_DIR:-/nonexistent}/nexcab/admin.sock" ]; then
        printf 'admin endpoint: %s/nexcab/admin.sock present\n' "${XDG_RUNTIME_DIR:-<unset>}"
    else
        printf 'admin endpoint: %s/nexcab/admin.sock not present\n' "${XDG_RUNTIME_DIR:-<unset>}"
    fi
    printf 'daemon status:\n'
    if "$program_dir/bin/nexcab" status 2>/dev/null; then
        :
    else
        code=$?
        if [ "$code" -eq 3 ]; then
            printf '  daemon is not running (start it with the service script or in the foreground)\n'
        else
            printf '  status query failed (exit %s); the daemon may be unreachable in this session\n' "$code"
        fi
    fi
else
    printf 'home: not recorded by the installer\n'
fi
printf 'diagnostics complete (whitelisted output only; no tokens, keys, or request bodies are printed)\n'