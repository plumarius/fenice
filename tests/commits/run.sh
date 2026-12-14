#!/bin/sh
# Tests scripts/check-commits with subjects that must pass and must fail.
# Usage: tests/commits/run.sh (from the repository root)
set -u

check=scripts/check-commits
failed=0

pass() {
	if ! "$check" --subject "$1" >/dev/null 2>&1; then
		echo "FAIL: should pass: $1" >&2
		failed=1
	fi
}

fail() {
	if "$check" --subject "$1" >/dev/null 2>&1; then
		echo "FAIL: should fail: $1" >&2
		failed=1
	fi
}

pass 'feat: add the Go module'
pass 'fix(cli): print the version'
pass 'feat!: drop the v0 API'
pass 'feat(api)!: rename the service'
pass 'build(deps): bump golang.org/x/net from 0.30.0 to 0.31.0'
pass 'chore: make the owner the code owner of every file (#25)'
for type in build chore ci docs feat fix perf refactor revert style test; do
	pass "$type: do one thing"
done
# Exactly 72 characters.
pass 'docs: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'

fail 'add the Go module'
fail 'Feat: add the Go module'
fail 'feature: add the Go module'
fail 'feat:add the Go module'
fail 'feat: '
fail 'feat:'
fail 'feat(): add the Go module'
fail 'feat(CLI): print the version'
fail 'feat: add the Go module.'
fail 'fixup! feat: add the Go module'
fail 'Revert "feat: add the Go module"'
fail 'Merge branch main into ci/commit-check'
# 73 characters.
fail 'docs: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'

# Commit ranges, in a throwaway repository: CI clones only one commit of
# this one.
repo=$(mktemp -d)
trap 'rm -rf "$repo"' EXIT
abs_check="$PWD/$check"
commit() {
	git -C "$repo" -c user.name=test -c user.email=test@example.invalid \
		commit -q --allow-empty -m "$1"
}
git -C "$repo" init -q
commit 'feat: first'
commit 'fix: second'
if ! (cd "$repo" && "$abs_check" HEAD~1..HEAD >/dev/null 2>&1); then
	echo "FAIL: a range of good commits should pass" >&2
	failed=1
fi
commit 'WIP'
commit 'docs: fourth'
if out=$(cd "$repo" && "$abs_check" HEAD~3..HEAD 2>&1) || ! echo "$out" | grep -q 'WIP'; then
	echo "FAIL: a range with a bad commit should fail and name it" >&2
	failed=1
fi

if [ "$failed" -ne 0 ]; then
	exit 1
fi
echo "check-commits: all cases pass"
