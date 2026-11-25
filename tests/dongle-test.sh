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
# Two profiles are watched: "personal" (the folder vault) and "work" (the
# folder office). The test approver never denies, except where a check below
# says so. So an access succeeds exactly when the file's profile is the active
# one and the simulated button is pressed. fanguard runs with its default
# decision cache, which must not let a press count twice.

set -u
export LC_ALL=C
FANGUARD=${FANGUARD:-./zig-out/bin/dabao-fanguard}
DONGLE_SIM=${DONGLE_SIM:-./dongle/out/fanguard-dongle-sim}
U=fgtest
H=/home/$U
D=$H/vault  # profile personal
O=$H/office # profile work
W=/tmp/fanguard-dongle-test
APPROVER=/usr/local/lib/fanguard-test-dongle-approver.sh

[ "$(id -u)" -eq 0 ] || { echo "run as root (in a container)"; exit 2; }
command -v socat >/dev/null || { echo "socat is not installed"; exit 2; }
[ -x "$DONGLE_SIM" ] || { echo "no simulator at $DONGLE_SIM (run dongle/build.sh)"; exit 2; }

id $U >/dev/null 2>&1 || useradd -m $U || exit 2
rm -rf "$D" "$O" "$W"
mkdir -p "$D" "$O" "$W/keys"
: >"$W/shown"
: >"$W/notices"
chmod 666 "$W/shown" "$W/notices" # the approver may run as $U
echo SECRET-vault >"$D/secret"
echo SECRET-refused >"$D/refused"
echo SECRET-snoop >"$D/snoop"
echo SECRET-late >"$D/late"
cp /bin/echo "$D/say"
printf '#!/bin/sh\necho script-ran\n' >"$D/run.sh"
chmod 755 "$D/run.sh"
echo SECRET-office >"$O/plans"
echo SECRET-moved >"$O/moved"
chown -R $U:$U "$H"
cat >"$W/protected.json" <<EOF
{
  "profiles": {
    "personal": { "paths": ["$D"] },
    "work": { "paths": ["$O"] }
  }
}
EOF

# The approver shows nothing, but records in $W/shown what it is asked to
# show. When asked to allow an access, it denies "refused"; for "snoop" it
# tries to read the secret itself; for "late" it denies once $W/deny-now
# exists. It cancels a profile switch if $W/cancel-switch exists, and it
# records the notices it is given.
mkdir -p "$(dirname $APPROVER)"
cat >$APPROVER <<EOF
#!/bin/sh
case "\$FANGUARD_APPROVAL" in
dongle) ;;
switch) [ ! -e "$W/cancel-switch" ]; exit ;;
inactive) echo "\$FANGUARD_PROFILE \$(grep '^path=')" >>"$W/notices"; exit 0 ;;
*) exit 1 ;;
esac
req=\$(cat)
printf '%s\n' "\$req" | grep '^path=' >>"$W/shown"
case "\$req" in
*"path=$D/refused"*) exit 1 ;;
*"path=$D/snoop"*) cat "$D/secret" >"$W/stolen" 2>/dev/null ;;
*"path=$D/late"*)
	while [ ! -e "$W/deny-now" ]; do sleep 0.1; done
	exit 1 ;;
esac
exit 0
EOF
chmod 755 $APPROVER

SIM_PID=
FPID=
start_sim() { # name: the dongle with keys $W/NAME.seed appears as $W/NAME.tty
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
button() { # name, then pairs of seconds: wait, hold down
	name=$1
	shift
	(while [ $# -ge 2 ]; do
		sleep "$1"; echo 1 >"$W/$name.button"
		sleep "$2"; echo 0 >"$W/$name.button"
		shift 2
	done) &
	PRESS_PID=$!
}
press() { button "$1" "$2" 0.3; }  # name, seconds from now: a short press
hold() { button "$1" "$2" 2.4; }   # name, seconds from now: a long press
start() { # log name, dongle name, more arguments for fanguard
	log=$W/$1.log
	tty=$W/$2.tty
	shift 2
	"$FANGUARD" -a $APPROVER -t 4 --dongle "$tty" --key-dir "$W/keys" \
		--socket "$W/ctl.sock" --config "$W/protected.json" "$@" 2>"$log" &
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
ctl() { "$FANGUARD" --socket "$W/ctl.sock" "$@" 2>&1; } # as root
user_ctl() { as_user "$FANGUARD" --socket "$W/ctl.sock" "$@" 2>&1; }

fails=0
ok() { echo "ok    $1"; }
fail() { echo "FAIL  $1"; fails=$((fails + 1)); }
allowed() { # name, expected output, command...
	name=$1; want=$2; shift 2
	if out=$("$@" 2>&1) && [ "$out" = "$want" ]; then ok "$name"; else fail "$name: $out"; fi
}
denied() { # name, command...: fanguard must refuse
	name=$1; shift
	if out=$("$@" 2>&1); then
		fail "$name: allowed without approval"
	elif echo "$out" | grep -q 'SECRET\|script-ran' ||
		! echo "$out" | grep -q 'Operation not permitted'; then
		fail "$name: not refused by fanguard: $out"
	else
		ok "$name"
	fi
}
denied_at_once() { # as denied, and without waiting for the button
	t0=$(date +%s%N)
	denied "$@"
	[ $((($(date +%s%N) - t0) / 1000000)) -lt 1500 ] || fail "$1: only after waiting"
}
is_active() { # name, profile; any user may ask
	if [ "$(user_ctl --status)" = "$2" ]; then ok "$1"; else fail "$1: $(user_ctl --status)"; fi
}
switch() { # name, profile, yes|no: does the switch go through?, who asks (ctl)
	out=$(${4:-ctl} --switch "$2")
	rc=$?
	if [ "$3" = yes ] && [ $rc -eq 0 ]; then
		ok "$1"
	elif [ "$3" = no ] && [ $rc -ne 0 ] && echo "$out" | grep -q 'not activated\|no profile'; then
		ok "$1"
	else
		fail "$1: exit status $rc: $out"
	fi
}

# ---- enrolling: a long press to activate the profile, a short one to confirm
enroll() { "$FANGUARD" -t "$1" --dongle "$W/a.tty" --key-dir "$W/keys" --enroll "$2" 2>"$W/enroll-$3.log"; }

start_sim a
if enroll 2 personal none || [ -e "$W/keys/personal.pub" ]; then
	fail "enrolling without touching the button: a key was stored"
else
	ok "enrolling without touching the button stores nothing"
fi
stop_sim

start_sim a
hold a 0.5
if enroll 4 personal hold-only || [ -e "$W/keys/personal.pub" ]; then
	fail "enrolling with the long press only: a key was stored"
else
	ok "enrolling with the long press only stores nothing"
fi
wait $PRESS_PID
stop_sim

for profile in personal work; do
	start_sim a
	button a 0.5 2.4 0.7 0.3
	if enroll 5 $profile $profile && grep -Eqx '[0-9a-f]{64}' "$W/keys/$profile.pub"; then
		ok "enrolling $profile with a long and a short press stores its key"
	else
		fail "enrolling $profile"
		cat "$W/enroll-$profile.log"
		exit 1
	fi
	wait $PRESS_PID
	stop_sim
done
if cmp -s "$W/keys/personal.pub" "$W/keys/work.pub"; then
	fail "both profiles have the same key"
else
	ok "each profile has a key of its own"
fi

# ---- no profile is active when the dongle is plugged in
start_sim a
start approve a
is_active "no profile is active at first" none
press a 1
denied_at_once "no profile active: denied, whatever the button does" as_user cat "$D/secret"
wait $PRESS_PID
sleep 0.5
if grep -q "^personal path=$D/secret" "$W/notices" 2>/dev/null; then
	ok "the user is told which profile the denied file needs"
else
	fail "no notice about the inactive profile: $(cat "$W/notices" 2>/dev/null)"
fi

# A client that takes its time over its command holds nothing up.
(for _ in $(seq 12); do printf x; sleep 0.3; done) |
	socat - "UNIX-CONNECT:$W/ctl.sock" >/dev/null 2>&1 &
SLOW_PID=$!
sleep 0.4
denied_at_once "a slow client on the control socket does not hold up requests" \
	as_user cat "$D/secret"
wait $SLOW_PID

# ---- switching is for root and the --user user (here: nobody)
out=$(user_ctl --switch personal)
if [ $? -ne 0 ] && echo "$out" | grep -q 'only root can switch'; then
	ok "another user cannot ask for a switch"
else
	fail "another user asked for a switch: $out"
fi

# ---- activating a profile takes a long press
press a 0.5
switch "a short press does not activate a profile" personal no
wait $PRESS_PID
is_active "... and none is active after it" none
# That attempt kept fanguard waiting for nothing, so the next one has to wait
# twice as long as it took (4 seconds).
t0=$(date +%s%N)
out=$(ctl --switch personal)
if [ $? -ne 0 ] && echo "$out" | grep -q 'try again in [0-9]* second' &&
	[ $((($(date +%s%N) - t0) / 1000000)) -lt 1500 ]; then
	ok "after a switch that failed, the next one is refused at once"
else
	fail "after a switch that failed, the next one is not refused at once: $out"
fi
sleep 8.5
touch "$W/cancel-switch"
hold a 0.5
switch "the approver can cancel a switch" personal no
wait $PRESS_PID
rm "$W/cancel-switch"
switch "a profile that is not configured cannot be activated" side-job no
hold a 0.5
switch "a long press activates the profile" personal yes
wait $PRESS_PID
is_active "... and it is reported as active" personal
user_ctl --switch none >/dev/null
is_active "another user cannot deactivate it" personal

# ---- approving, in the active profile
press a 1
allowed "a button press allows" SECRET-vault as_user cat "$D/secret"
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
allowed "one press allows one read: the first" SECRET-vault as_user cat "$D/secret"
denied "one press allows one read: the second" as_user cat "$D/secret"
wait $PRESS_PID

# The same process opens the file twice: the cache must not allow the second.
press a 1
allowed "one press allows one open, also to the same process" SECRET-vault \
	as_user sh -c "read -r a <'$D/secret'; echo \"\$a\"
		{ read -r b <'$D/secret'; } 2>/dev/null; echo \"\$b\""
wait $PRESS_PID

# The approver runs as part of every request; it must not get at the files.
denied "a request the approver tries to exploit is denied" as_user cat "$D/snoop"
if grep -q SECRET "$W/stolen" 2>/dev/null; then
	fail "the approver read a watched file without a button press"
else
	ok "the approver cannot read a watched file itself"
fi

# The approver denies at the same moment as the signature arrives: fanguard
# is stopped while the button is pressed and the approver exits.
as_user cat "$D/late" >"$W/late.out" 2>&1 &
LATE_PID=$!
sleep 1
kill -STOP $FPID
echo 1 >"$W/a.button"; sleep 0.3; echo 0 >"$W/a.button"
touch "$W/deny-now"
sleep 0.5
kill -CONT $FPID
if wait $LATE_PID || ! grep -q 'Operation not permitted' "$W/late.out"; then
	fail "the approver's denial lost against a button press: $(cat "$W/late.out")"
else
	ok "the approver's denial stands against a simultaneous button press"
fi

# The signature is there before fanguard has read that the dongle got the
# request: the dongle is cut off while fanguard asks, then fanguard is stopped
# while the dongle answers and the button is pressed. The approver is shown
# the request all the same, and its denial stands.
buffered() { # file to read
	asked=$(grep -c "request: open $1 " "$W/approve.log")
	kill -STOP $SIM_PID
	as_user cat "$1" 2>&1 &
	BUF_PID=$!
	for _ in $(seq 20); do
		[ "$(grep -c "request: open $1 " "$W/approve.log")" -gt "$asked" ] && break
		sleep 0.1
	done
	sleep 0.1
	kill -STOP $FPID
	kill -CONT $SIM_PID
	sleep 0.3
	echo 1 >"$W/a.button"; sleep 0.3; echo 0 >"$W/a.button"
	sleep 0.3
	kill -CONT $FPID
	wait $BUF_PID
}
: >"$W/shown"
allowed "a press that fanguard reads late allows" SECRET-vault buffered "$D/secret"
if grep -q "^path=$D/secret" "$W/shown"; then
	ok "... after the approver was shown the request"
else
	fail "a press that fanguard read late allowed a request nobody was shown"
fi
denied "... and not what the approver denies" buffered "$D/refused"

# ---- running programs: one exec is one press, whatever opens it takes
press a 1
allowed "one press runs a program" hello as_user "$D/say" hello
wait $PRESS_PID
denied "running it again needs another press" as_user "$D/say" hello
press a 1
allowed "one press runs a script" script-ran as_user "$D/run.sh"
wait $PRESS_PID
denied "running the script again needs another press" as_user "$D/run.sh"

# ---- the other profile's files are out of reach
press a 1
denied_at_once "a press cannot allow a file of the inactive profile" as_user cat "$O/plans"
wait $PRESS_PID
# Moving a file takes no approval, but it does not change whose it is.
as_user mv "$O/moved" "$D/moved"
sleep 0.5
press a 1
denied "a work file moved into a personal folder is still a work file" as_user cat "$D/moved"
wait $PRESS_PID

# A denial is remembered for a few seconds, but not across a switch: the
# process that was refused the work file asks again once work is active.
as_user sh -c "{ read -r a <'$O/plans'; } 2>/dev/null
	while [ ! -e '$W/retry' ]; do sleep 0.1; done
	read -r b <'$O/plans'; echo \"\$b\"" >"$W/retry.out" 2>&1 &
RETRY_PID=$!
sleep 0.5
hold a 0.5
switch "a long press activates the other profile" work yes
wait $PRESS_PID
press a 1
touch "$W/retry"
wait $RETRY_PID
if [ "$(cat "$W/retry.out")" = SECRET-office ]; then
	ok "a denial from before the switch does not outlast it"
else
	fail "a denial from before the switch outlasts it: $(cat "$W/retry.out")"
fi
wait $PRESS_PID
press a 1
allowed "now a press allows the work file" SECRET-office as_user cat "$O/plans"
wait $PRESS_PID
press a 1
denied_at_once "... and no longer a personal one" as_user cat "$D/secret"
wait $PRESS_PID

switch "deactivating needs no press" none yes
is_active "... and leaves no profile active" none
denied_at_once "... so nothing can be allowed" as_user cat "$O/plans"

# ---- the dongle goes away and comes back
hold a 0.5
switch "(work is active again)" work yes
wait $PRESS_PID
stop_sim
denied "dongle unplugged: denied" as_user cat "$O/plans"
start_sim a
is_active "dongle plugged in again: no profile is active" none
hold a 0.5
switch "... until one is activated" work yes
wait $PRESS_PID
press a 1
allowed "... and then a button press allows" SECRET-office as_user cat "$O/plans"
wait $PRESS_PID
stop_fanguard
stop_sim
grep -q 'ALLOWED (button pressed)' "$W/approve.log" || fail "the log does not show the button press"

# ---- another dongle, whose keys are not the enrolled ones
start_sim b
start other b --user $U
hold b 0.5
switch "(another dongle, personal active; the --user user may switch)" personal yes user_ctl
wait $PRESS_PID
press b 1
denied "a press on a dongle that is not enrolled does not allow" as_user cat "$D/secret"
wait $PRESS_PID
stop_fanguard
stop_sim
grep -q 'not the enrolled one' "$W/other.log" || fail "the log does not name the wrong dongle"

# ---- the key files
chmod 666 "$W/keys/work.pub"
timeout 5 "$FANGUARD" -a $APPROVER --dongle "$W/a.tty" --key-dir "$W/keys" \
	--socket "$W/ctl.sock" --config "$W/protected.json" 2>"$W/key.log"
rc=$?
if [ $rc -eq 1 ] && grep -q 'only root can write' "$W/key.log"; then
	ok "a key file that anyone can write is refused at startup"
else
	fail "a key file that anyone can write: exit status $rc (124: fanguard kept running)"
fi
rm "$W/keys/work.pub"
timeout 5 "$FANGUARD" -a $APPROVER --dongle "$W/a.tty" --key-dir "$W/keys" \
	--socket "$W/ctl.sock" --config "$W/protected.json" 2>"$W/key.log"
rc=$?
if [ $rc -eq 1 ] && grep -q 'profile "work" has no usable dongle key' "$W/key.log"; then
	ok "a profile without an enrolled key is refused at startup"
else
	fail "a profile without an enrolled key: exit status $rc (124: fanguard kept running)"
fi

echo
if [ $fails -eq 0 ]; then
	echo "all dongle checks passed"
else
	echo "$fails dongle check(s) failed; logs: $W/*.log"
fi
exit $((fails > 0))
