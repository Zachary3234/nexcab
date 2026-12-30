#!/bin/sh
# Validate every commit message in a git revision range.
set -eu

range="${1-HEAD}"
hook="$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)/.githooks/commit-msg"
tmp="$(mktemp)"
trap 'rm -f "$tmp"' EXIT

if ! revs="$(git rev-list "$range")"; then
    echo "commit-message check failed: invalid git range: $range" >&2
    exit 2
fi

status=0
count=0
for sha in $revs; do
    count=$((count + 1))
    git show -s --format=%B "$sha" > "$tmp"
    parents="$(git rev-list --parents -n 1 "$sha" | wc -w | tr -d ' ')"
    if [ "$parents" -gt 2 ]; then
        if ! ALLOW_MERGE_SUBJECT=1 COMMIT_MSG_PERSISTED=1 sh "$hook" "$tmp"; then
            echo "commit-message check failed for commit $sha" >&2
            status=1
        fi
    else
        if ! COMMIT_MSG_PERSISTED=1 sh "$hook" "$tmp"; then
            echo "commit-message check failed for commit $sha" >&2
            status=1
        fi
    fi
done
if [ "$status" -eq 0 ]; then
    echo "commit-message check passed for $count commit(s)"
fi
exit "$status"
