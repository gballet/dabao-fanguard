#!/bin/sh
# Asks a board that runs the benchmark (./build.sh bench, then
# ./flash.sh out-bench) for approvals, and prints what each one cost there.
#
#   ./bench.sh [COUNT [DEVICE]]    default: 5 approvals, from the first
#                                  /dev/serial/by-id/usb-Baochip_Dabao_*
#
# The request is the one of the known-answer test, with a path, and the
# benchmark signs with that test's keys: the SLH-DSA signature that comes
# back must be src/testdata/kat-path.slhsig, byte for byte, and the Ed25519
# one KAT_PATH_SIG of fanguard-dongle-core's tests. An answer that is not
# that is reported after its numbers, and makes the exit status 1. What the
# numbers mean is in fanguard-dongle/src/bench.rs.
set -eu
here=$(dirname "$0")
count=${1:-5}
dev=${2:-$(ls /dev/serial/by-id/usb-Baochip_Dabao_* 2>/dev/null | head -n 1)}
[ -n "$dev" ] || { echo "no dongle found; name its device" >&2; exit 1; }
digest=000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
path=2f686f6d652f6d652f2e7373682f69645f65643235353139 # /home/me/.ssh/id_ed25519
want=$(od -An -v -tx1 "$here/../src/testdata/kat-path.slhsig" | tr -d ' \n')
want_ed=a95c1fd405f8db78773a0c902ca4b392cb23979c42ed35dfef9cd16cdf169e6edd09d96e900dbb9d1bc6240b0a704f108cc0756073db4f599c993511df281b05

# What the board says goes to a file as it comes: the board does not wait
# for a reader that is slower than it.
stty -F "$dev" raw -echo clocal
exec 3<>"$dev"
said=$(mktemp)
cat <&3 >>"$said" &
reader=$!
trap 'kill $reader 2>/dev/null; rm -f "$said"' EXIT

status=0
i=0
while [ "$i" -lt "$count" ]; do
	i=$((i + 1))
	: >"$said"
	printf 'FG2 SIGN personal %s %s\n' "$digest" "$path" >&3
	# The board denies a request that it has had for 120 seconds.
	waited=0
	until grep -Eq '^FG2 (BENCH|DENY|ERR) ' "$said"; do
		waited=$((waited + 1))
		[ "$waited" -lt 650 ] || { echo "$dev does not answer" >&2; exit 1; }
		sleep 0.2
	done
	sleep 0.2 # for the rest of that line
	numbers=$(sed -n 's/^FG2 BENCH //p' "$said")
	[ -n "$numbers" ] || { echo "$dev: $(grep -E '^FG2 (DENY|ERR) ' "$said")" >&2; exit 1; }
	echo "$numbers"
	got=$(sed -n "s/^FG2 PQSIG $digest [0-9]* //p" "$said" | tr -d '\n')
	got_ed=$(sed -n "s/^FG2 SIG $digest //p" "$said")
	if [ "$got" != "$want" ]; then
		echo "$dev: not the known answer's SLH-DSA signature: ${#got} hex digits came, ${#want} are due" >&2
		status=1
	elif [ "$got_ed" != "$want_ed" ]; then
		echo "$dev: not the known answer's Ed25519 signature: ${got_ed:-none came}" >&2
		status=1
	fi
done
exit $status
