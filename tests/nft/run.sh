#!/bin/sh
# Loads the nftables ruleset of internal/network into the running kernel,
# each table in a new network namespace of its own, and compares the
# result with the golden files next to this script:
#   root.golden  the root table, after VMs 3 and 4 were added and VM 3
#                was removed again, twice
#   vm.golden    the table of VM 3's namespace
# Each file is first checked with "nft -c", then loaded for real: some
# errors show only when the kernel builds the rules.
#
# DIR holds the files that tests/nft/render wrote. The normalized output
# of "nft list ruleset" goes there too (root.ruleset, vm.ruleset), so a
# changed golden file can be copied from it. The normalizing leaves out
# what differs between nft versions and runs: counter values, and the
# order and line breaks of set elements. The golden files are
# from nft 1.0.9, the version of Ubuntu 24.04 and the CI runner.
#
# Needs root and nft. It runs as root, not with "unshare -r", because
# Ubuntu may block user namespaces for users that are not root.
# Usage: go run ./tests/nft/render DIR && sudo tests/nft/run.sh DIR
# (from the repository root)
set -eu

# normalize: "nft list ruleset" on stdin, with no counter values, and
# set elements one per line and sorted.
normalize() {
	awk '
	/elements = \{/ {
		inset = 1
		buf = ""
		indent = $0
		sub(/[^\t].*/, "", indent)
	}
	inset {
		buf = buf " " $0
		if ($0 !~ /\}$/) next
		sub(/^[ \t]*elements = \{[ \t]*/, "", buf)
		sub(/[ \t]*\}$/, "", buf)
		print indent "elements = {"
		fflush()
		n = split(buf, e, ",")
		for (i = 1; i <= n; i++) {
			gsub(/^[ \t]+|[ \t]+$/, "", e[i])
			print indent "\t" e[i] | "LC_ALL=C sort"
		}
		close("LC_ALL=C sort")
		print indent "}"
		inset = 0
		next
	}
	{
		gsub(/counter packets [0-9]+ bytes [0-9]+/, "counter")
		print
	}'
}

# load FILE: checks FILE with nft -c, then loads it.
load() {
	nft -c -f "$1"
	nft -f "$1"
}

# compare NAME: compares DIR/NAME.ruleset with NAME.golden.
compare() {
	if ! diff -u "$golden/$1.golden" "$dir/$1.ruleset"; then
		echo "nft: $1: the ruleset differs from tests/nft/$1.golden" >&2
		exit 1
	fi
}

golden=$PWD/tests/nft
case ${1:-} in
root)
	dir=$2
	load "$dir/fenice.nft"
	load "$dir/vm-add-3.nft"
	load "$dir/vm-add-4.nft"
	load "$dir/vm-del-3.nft"
	nft list ruleset | normalize >"$dir/root.ruleset"
	# feniced may run vm-del again after a failure: the second run must
	# work and change nothing.
	load "$dir/vm-del-3.nft"
	nft list ruleset | normalize >"$dir/root-again.ruleset"
	if ! diff -u "$dir/root.ruleset" "$dir/root-again.ruleset"; then
		echo "nft: a second vm-del-3.nft changed the ruleset" >&2
		exit 1
	fi
	compare root
	echo "nft: root table loaded; VM 4 is in it and VM 3 is gone"
	;;
vm)
	dir=$2
	load "$dir/fenice_vm.nft"
	nft list ruleset | normalize >"$dir/vm.ruleset"
	compare vm
	echo "nft: VM namespace table loaded"
	;;
*)
	if [ $# -ne 1 ] || [ ! -d "$1" ]; then
		echo "usage: sudo tests/nft/run.sh DIR" >&2
		exit 2
	fi
	[ "$(id -u)" = 0 ] || { echo "nft: run as root" >&2; exit 1; }
	command -v nft >/dev/null || { echo "nft: nft is not installed" >&2; exit 1; }
	nft --version
	# Each table in a new network namespace, so the machine's own rules
	# are not touched.
	unshare -n "$0" root "$1"
	unshare -n "$0" vm "$1"
	echo "nft: ok"
	;;
esac
