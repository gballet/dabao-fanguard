#!/bin/sh
# Checks approval by dongle end to end, against the dongle simulator: the
# same protocol, button and signing code as the firmware, behind a pseudo
# terminal instead of USB (see dongle/fanguard-dongle-core).
#
# Needs what tests/gate-test.sh needs (root, a throwaway VM; see there), plus
# socat and the simulator built by dongle/build.sh:
#
#   FANGUARD=/src/zig-out/bin/dabao-fanguard \
#   DONGLE_SIM=/src/dongle/out/fanguard-dongle-sim sh /src/tests/dongle-test.sh
#
# The test approver never denies, except for the file named "refused". So a
# read succeeds exactly when the simulated button is pressed.

set -u
export LC_ALL=C
FANGUARD=${FANGUARD:-./zig-out/bin/dabao-fanguard}
DONGLE_SIM=${DONGLE_SIM:-./dongle/out/fanguard-dongle-sim}
U=fgtest
H=/home/$U
D=$H/vault
W=/tmp/fanguard-dongle-test
APPROVER=/usr/local/lib/fanguard-test-dongle-approver.sh

[ "$(id -u)" -eq 0 ] || { echo "run as root (in a container)"; exit 2; }
command -v socat >/dev/null || { echo "socat is not installed"; exit 2; }
[ -x "$DONGLE_SIM" ] || { echo "no simulator at $DONGLE_SIM (run dongle/build.sh)"; exit 2; }

id $U >/dev/null 2>&1 || useradd -m $U || exit 2
rm -rf "$D" "$W"
mkdir -p "$D" "$W"
echo SECRET-vault >"$D/secret"
echo SECRET-refused >"$D/refused"
chown -R $U:$U "$H"

mkdir -p "$(dirname $APPROVER)"
cat >$APPROVER <<EOF
#!/bin/sh
[ "\$FANGUARD_APPROVAL" = dongle ] || exit 1
case "\$(cat)" in *"path=$D/refused"*) exit 1 ;; esac
exit 0
EOF
chmod 755 $APPROVER

SIM_PID=
FPID=
start_sim() { # name: the dongle with key $W/NAME.seed appears as $W/NAME.tty
	echo 0 >"$W/$1.button"
	rm -f "$W/$1.tty"
	socat "PTY,link=$W/$1.tty,raw,echo=0" "EXEC:$DONGLE_SIM $W/$1.seed $W/$1.button" &
	SIM_PID=$!
	for _ in $(seq 25); do
		[ -e "$W/$1.tty" ] && return
		sleep 0.2
	done
	echo "the simulator did not start"
	exit 2
}
stop_sim() { kill $SIM_PID 2>/dev/null; wait $SIM_PID 2>/dev/null; }
press() { # name, seconds from now
	(sleep "$2"; echo 1 >"$W/$1.button"; sleep 0.3; echo 0 >"$W/$1.button") &
	PRESS_PID=$!
}
start() { # log name, dongle name, key name
	log=$W/$1.log
	"$FANGUARD" -a $APPROVER -t 3 -c 0 --dongle "$W/$2.tty" --dongle-key "$W/$3.pub" "$D" 2>"$log" &
	FPID=$!
	for _ in $(seq 25); do
		grep -q 'mark(s) active' "$log" 2>/dev/null && return
		sleep 0.2
	done
	echo "fanguard did not start:"
	cat "$log"
	exit 2
}
stop_fanguard() { kill $FPID; wait $FPID 2>/dev/null; }
as_user() { runuser -u $U -- "$@"; }

fails=0
ok() { echo "ok    $1"; }
fail() { echo "FAIL  $1"; fails=$((fails + 1)); }
allowed() { # name, command...: must print the secret
	name=$1; shift
	if out=$("$@" 2>&1) && [ "$out" = SECRET-vault ]; then ok "$name"; else fail "$name: $out"; fi
}
denied() { # name, command...: fanguard must refuse
	name=$1; shift
	if out=$("$@" 2>&1); then
		fail "$name: read without approval"
	elif echo "$out" | grep -q SECRET || ! echo "$out" | grep -q 'Operation not permitted'; then
		fail "$name: not refused by fanguard: $out"
	else
		ok "$name"
	fi
}

# ---- enrolling
start_sim a
if "$FANGUARD" -t 2 --dongle "$W/a.tty" --dongle-key "$W/a.pub" --enroll 2>"$W/enroll1.log" ||
	[ -e "$W/a.pub" ]; then
	fail "enrolling without a button press: a key was stored"
else
	ok "enrolling without a button press stores nothing"
fi
stop_sim

start_sim a
press a 1
if "$FANGUARD" -t 5 --dongle "$W/a.tty" --dongle-key "$W/a.pub" --enroll 2>"$W/enroll2.log" &&
	grep -Eqx '[0-9a-f]{64}' "$W/a.pub"; then
	ok "enrolling with a button press stores the key"
else
	fail "enrolling with a button press"
	cat "$W/enroll2.log"
	exit 1
fi
wait $PRESS_PID
stop_sim

# ---- approving
start_sim a
start approve a a
press a 1
allowed "a button press allows" as_user cat "$D/secret"
wait $PRESS_PID
denied "no button press: denied when the time is up" as_user cat "$D/secret"
denied "root needs the button as well" cat "$D/secret"

echo 1 >"$W/a.button"
sleep 0.3
denied "a button held down before the request does not count" as_user cat "$D/secret"
echo 0 >"$W/a.button"

press a 1
denied "the approver can deny, whatever the button does" as_user cat "$D/refused"
wait $PRESS_PID
sleep 0.5
press a 1
allowed "one press allows one read: the first" as_user cat "$D/secret"
denied "one press allows one read: the second" as_user cat "$D/secret"
wait $PRESS_PID

# ---- the dongle goes away and comes back
stop_sim
denied "dongle unplugged: denied" as_user cat "$D/secret"
start_sim a
press a 1
allowed "dongle plugged in again: a button press allows" as_user cat "$D/secret"
wait $PRESS_PID
stop_fanguard
stop_sim
grep -q 'ALLOWED (button pressed)' "$W/approve.log" || fail "the log does not show the button press"

# ---- another dongle, with a key that is not the enrolled one
start_sim b
start other b a
press b 1
denied "a press on a dongle that is not enrolled does not allow" as_user cat "$D/secret"
wait $PRESS_PID
stop_fanguard
stop_sim
grep -q 'not the enrolled one' "$W/other.log" || fail "the log does not name the wrong dongle"

# ---- the key file
chmod 666 "$W/a.pub"
if timeout 5 "$FANGUARD" -a $APPROVER --dongle "$W/a.tty" --dongle-key "$W/a.pub" "$D" 2>"$W/key.log"; then
	fail "a key file that anyone can write was accepted"
else
	ok "a key file that anyone can write is refused"
fi

echo
if [ $fails -eq 0 ]; then
	echo "all dongle checks passed"
else
	echo "$fails dongle check(s) failed; logs: $W/*.log"
fi
exit $((fails > 0))
