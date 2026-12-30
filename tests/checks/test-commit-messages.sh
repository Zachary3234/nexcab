#!/bin/sh
# Regression tests for commit-msg hook and commit-message range scanner.
set -eu

repo_dir="$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)"
hook="$repo_dir/.githooks/commit-msg"
scanner="$repo_dir/scripts/checks/commit-messages.sh"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

cd "$tmp"
git init -q
git config user.name "Commit Test"
git config user.email "commit-test@example.invalid"
empty_tree="$(printf '' | git mktree)"

passes=0
failures=0
make_commit() {
    printf '%s' "$1" | git commit-tree "$empty_tree"
}
assert_commit() {
    name="$1"
    expected="$2"
    message="$3"
    sha="$(make_commit "$message")"
    if "$scanner" "$sha" >"$tmp/out" 2>&1; then
        actual="pass"
    else
        actual="fail"
    fi
    if [ "$actual" = "$expected" ]; then
        passes=$((passes + 1))
        echo "PASS $name"
    else
        failures=$((failures + 1))
        echo "FAIL $name expected=$expected actual=$actual output=$(tr '\n' ' ' < "$tmp/out")"
    fi
}

assert_commit valid_subject pass 'docs: update guide'
assert_commit valid_cab pass 'docs: update CAB-008 guide'
assert_commit valid_aggregate pass 'chore(merge): combine changes

- update docs
- refresh mapping'
assert_commit persisted_hash_body fail 'docs: update guide

# CAB-HISTORY'
assert_commit persisted_hash_only fail 'docs: update guide

# real body'
assert_commit persisted_plain_body fail 'docs: update guide

real body text'
assert_commit aggregate_without_body fail 'chore(merge): combine changes'
assert_commit aggregate_prose_body fail 'chore(merge): combine changes

- update docs
free prose'
assert_commit issue_reference fail 'fix: close #123'
assert_commit trailing_period fail 'fix: do work.'
assert_commit external_tracker fail 'docs: see GH-123'
assert_commit malformed_cab fail 'docs: update CAB-HISTORY guide'
assert_commit chinese_subject fail 'docs: 中文标题'

# Direct hook invocation on a persisted-style file must keep '#' lines.
printf '%s' 'docs: update guide

# real body' > "$tmp/raw-message"
if sh "$hook" "$tmp/raw-message" >"$tmp/out" 2>&1; then
    failures=$((failures + 1))
    echo 'FAIL direct_hook_hash_body expected=fail actual=pass'
else
    passes=$((passes + 1))
    echo 'PASS direct_hook_hash_body'
fi

# Editor template comments remain ignored for COMMIT_EDITMSG files.
mkdir -p "$tmp/.git"
printf '%s' 'docs: update guide

# Please enter the commit message.
# ------------------------ >8 ------------------------
diff --git a/x b/x' > "$tmp/.git/COMMIT_EDITMSG"
if sh "$hook" "$tmp/.git/COMMIT_EDITMSG" >"$tmp/out" 2>&1; then
    passes=$((passes + 1))
    echo 'PASS editor_template_comments'
else
    failures=$((failures + 1))
    echo "FAIL editor_template_comments output=$(tr '\n' ' ' < "$tmp/out")"
fi

# Range scanner: valid empty range passes, invalid range fails nonzero.
good_sha="$(make_commit 'docs: update guide')"
git update-ref refs/heads/main "$good_sha"
git symbolic-ref HEAD refs/heads/main
if "$scanner" HEAD..HEAD >"$tmp/out" 2>&1; then
    passes=$((passes + 1))
    echo 'PASS valid_empty_range'
else
    failures=$((failures + 1))
    echo "FAIL valid_empty_range output=$(tr '\n' ' ' < "$tmp/out")"
fi
if "$scanner" missingref..HEAD >"$tmp/out" 2>&1; then
    failures=$((failures + 1))
    echo 'FAIL invalid_range expected=fail actual=pass'
else
    rc=$?
    if [ "$rc" -eq 2 ]; then
        passes=$((passes + 1))
        echo 'PASS invalid_range'
    else
        failures=$((failures + 1))
        echo "FAIL invalid_range expected=2 actual=$rc"
    fi
fi

echo "SUMMARY pass=$passes fail=$failures"
[ "$failures" -eq 0 ]
