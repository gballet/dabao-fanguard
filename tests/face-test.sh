#!/bin/sh
# Checks the face check end to end, against the dongle simulator: the same
# protocol, button and face code as the firmware, behind a pseudo terminal
# instead of USB (see dongle/fanguard-dongle-core).
#
# Needs what tests/dongle-test.sh needs (root, a throwaway VM, socat and the
# simulator built by dongle/build.sh; see there and tests/gate-test.sh), plus
# the test pictures of the firmware:
#
#   FANGUARD=/src/zig-out/bin/dabao-fanguard \
#   DONGLE_SIM=/src/dongle/out/fanguard-dongle-sim \
#   FACES=/src/dongle/fanguard-dongle-core/src/face sh /src/tests/face-test.sh
#
# No camera is needed, and none is used: a script stands in for the camera
# helper, and gives fanguard whichever of the test pictures the test has put
# in front of it. Those show no face: they are patterns that the dongle's
# model takes for a face (owner.gray), for that face a moment later
# (owner-again.gray) and for another one (stranger.gray). What is checked
# here is that the picture goes from the helper through fanguard to the
# dongle, and that the dongle approves with the button and the enrolled face,
# and with nothing less. The camera helper itself is not: that takes a
# camera.

set -u
export LC_ALL=C
FANGUARD=${FANGUARD:-./zig-out/bin/dabao-fanguard}
DONGLE_SIM=${DONGLE_SIM:-./dongle/out/fanguard-dongle-sim}
FACES=${FACES:-./dongle/fanguard-dongle-core/src/face}
U=fgtest
H=/home/$U
D=$H/vault
W=/tmp/fanguard-face-test
APPROVER=/usr/local/lib/fanguard-test-face-approver.sh
CAMERA=/usr/local/lib/fanguard-test-facecam.sh

[ "$(id -u)" -eq 0 ] || { echo "run as root (in a container)"; exit 2; }
command -v socat >/dev/null || { echo "socat is not installed"; exit 2; }
[ -x "$DONGLE_SIM" ] || { echo "no simulator at $DONGLE_SIM (run dongle/build.sh)"; exit 2; }
[ -s "$FACES/owner.gray" ] || { echo "no test pictures in $FACES"; exit 2; }

id $U >/dev/null 2>&1 || useradd -m $U || exit 2
rm -rf "$D" "$W"
mkdir -p "$D" "$W/keys"
echo SECRET-vault >"$D/secret"
chown -R $U:$U "$H"

mkdir -p "$(dirname $APPROVER)"
printf '#!/bin/sh\ncat >/dev/null\nexit 0\n' >$APPROVER
# The camera helper's stand-in: as fanguard-facecam, it answers each byte on
# its input with a picture, once there is one to take: the file $W/camera.
cat >$CAMERA <<EOF
#!/bin/sh
echo "\$*" >>"$W/camera.started"
while [ "\$(dd bs=1 count=1 2>/dev/null | wc -c)" -eq 1 ]; do
	while [ ! -s "$W/camera" ]; do sleep 0.1; done
	cat "$W/camera"
done
EOF
chmod 755 $APPROVER $CAMERA
in_front() { # owner, owner-again or stranger; or nobody
	if [ "$1" = nobody ]; then
		rm -f "$W/camera"
	else
		cp "$FACES/$1.gray" "$W/camera.new" && mv "$W/camera.new" "$W/camera"
	fi
}
camera_starts() { cat "$W/camera.started" 2>/dev/null | wc -l; }

SIM_PID=
FPID=
start_sim() { # the dongle with keys $W/a.seed appears as $W/a.tty
	echo 0 >"$W/a.button"
	rm -f "$W/a.tty"
	socat "PTY,link=$W/a.tty,raw,echo=0" "EXEC:$DONGLE_SIM $W/a.seed $W/a.button $W/a.screen" 2>>"$W/sim.log" &
	SIM_PID=$!
	for _ in $(seq 25); do
		if [ -e "$W/a.tty" ]; then
			chmod 600 "$(readlink -f "$W/a.tty")"
			return
		fi
		sleep 0.2
	done
	echo "the simulator did not start"
	exit 2
}
stop_sim() { kill $SIM_PID 2>/dev/null; wait $SIM_PID 2>/dev/null; }
button() { # pairs of seconds: wait, hold down
	(while [ $# -ge 2 ]; do
		sleep "$1"; echo 1 >"$W/a.button"
		sleep "$2"; echo 0 >"$W/a.button"
		shift 2
	done) &
	PRESS_PID=$!
}
hold() { button "$1" 2.4; } # seconds from now: long enough to approve
tap() { button "$1" 0.3; }  # seconds from now: a short press
start() { # log name, more arguments for fanguard...
	log=$W/$1.log
	shift
	"$FANGUARD" -a $APPROVER -t 12 --dongle "$W/a.tty" --key-dir "$W/keys" "$@" "$D" 2>"$log" &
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
with_camera() { "$FANGUARD" --dongle "$W/a.tty" --camera /dev/video-test --face-helper $CAMERA "$@"; }

fails=0
ok() { echo "ok    $1"; }
fail() { echo "FAIL  $1"; fails=$((fails + 1)); }
allowed() { # name, command...: prints the secret
	name=$1; shift
	if out=$("$@" 2>&1) && [ "$out" = SECRET-vault ]; then ok "$name"; else fail "$name: $out"; fi
}
denied() { # name, command...: fanguard must refuse
	name=$1; shift
	if out=$("$@" 2>&1); then
		fail "$name: allowed"
	elif echo "$out" | grep -q SECRET || ! echo "$out" | grep -q 'Operation not permitted'; then
		fail "$name: not refused by fanguard: $out"
	else
		ok "$name"
	fi
}
logged() { # log name, what it must say (a grep pattern), what that is
	grep -q -- "$2" "$W/$1.log" || fail "the log does not say $3: $(tail -n 3 "$W/$1.log")"
}

start_sim
hold 0.5
"$FANGUARD" -t 5 --dongle "$W/a.tty" --key-dir "$W/keys" --enroll personal 2>"$W/enroll.log" ||
	{ echo "cannot enrol the dongle's key:"; cat "$W/enroll.log"; exit 2; }
wait $PRESS_PID

# ---- no face enrolled: the button alone approves, and no picture is taken
in_front stranger
start plain --camera /dev/video-test --face-helper $CAMERA
hold 0.5
allowed "without a face enrolled, the button alone allows" as_user cat "$D/secret"
wait $PRESS_PID
if [ "$(camera_starts)" -eq 0 ]; then
	ok "... and the camera is left alone"
else
	fail "the camera was started for a dongle that has no face enrolled"
fi
stop_fanguard
logged plain 'ALLOWED (button held down)' "that the button allowed"

# ---- enrolling a face: its pictures, and the button
in_front owner
if with_camera -t 3 --face-enroll 2>"$W/face-none.log" || [ -e "$W/a.seed.face" ]; then
	fail "enrolling a face without touching the button: a face was enrolled"
else
	ok "enrolling a face without touching the button enrols nothing"
fi
tap 1
if with_camera -t 5 --face-enroll 2>"$W/face-tap.log" || [ -e "$W/a.seed.face" ]; then
	fail "enrolling a face with a short press: a face was enrolled"
else
	ok "enrolling a face with a short press enrols nothing"
fi
wait $PRESS_PID
in_front nobody
hold 0.5
if with_camera -t 10 --face-enroll 2>"$W/face-nobody.log" || [ -e "$W/a.seed.face" ]; then
	fail "enrolling with nobody in front of the camera: a face was enrolled"
else
	ok "enrolling with nobody in front of the camera enrols nothing"
fi
wait $PRESS_PID
logged face-nobody 'did not get its pictures of a face in time' "why nothing was enrolled"

in_front owner
hold 1.5
if with_camera -t 10 --face-enroll 2>"$W/face-enroll.log" && grep -Eqx '[0-9a-f]{256}' "$W/a.seed.face"; then
	ok "enrolling a face with its pictures and the button held down"
else
	fail "enrolling a face"
	cat "$W/face-enroll.log"
	exit 1
fi
wait $PRESS_PID
logged face-enroll 'The dongle has 5 picture(s) of the face' "how many pictures the dongle took"

# ---- with a face enrolled: the button and that face, and nothing less
start face --camera /dev/video-test --face-helper $CAMERA
in_front owner-again
hold 0.5
allowed "the enrolled face and the button allow" as_user cat "$D/secret"
wait $PRESS_PID
logged face 'ALLOWED (button held down, face seen)' "that the face was seen"
[ "$(camera_starts)" -gt 0 ] && grep -qx /dev/video-test "$W/camera.started" ||
	fail "the camera helper was not given the camera"

in_front stranger
hold 0.5
denied "another face and the button do not" as_user cat "$D/secret"
wait $PRESS_PID
logged face 'DENIED (button held down, but the camera did not see the enrolled face)' "why"

in_front nobody
hold 0.5
denied "nobody in front of the camera, and the button, do not" as_user cat "$D/secret"
wait $PRESS_PID
logged face 'DENIED (button held down, but the camera saw no face)' "why"

in_front owner
tap 0.5
denied "the enrolled face and a short press do not" as_user cat "$D/secret"
wait $PRESS_PID
denied "the enrolled face without the button does not" as_user cat "$D/secret"

# The button first: the dongle waits some seconds for the face.
in_front nobody
hold 0.5
(sleep 4; in_front owner) &
LATE_PID=$!
allowed "the button, then the enrolled face, allow" as_user cat "$D/secret"
wait $PRESS_PID $LATE_PID

in_front owner
hold 0.5
allowed "one press allows one read: the first" as_user cat "$D/secret"
denied "one press allows one read: the second" as_user cat "$D/secret"
wait $PRESS_PID
stop_fanguard

# ---- the dongle keeps the face, and asks for it whoever asks
stop_sim
start_sim
start nocamera
in_front owner
hold 0.5
denied "without a camera, a dongle with a face enrolled allows nothing" as_user cat "$D/secret"
wait $PRESS_PID
stop_fanguard
logged nocamera 'no --camera is set' "that a camera is missing"

# Enrolling a key is a signature like any other: the face has to be there.
in_front stranger
hold 0.5
if "$FANGUARD" -t 10 --dongle "$W/a.tty" --key-dir "$W/keys" --camera /dev/video-test \
	--face-helper $CAMERA --enroll work 2>"$W/enroll-stranger.log" || [ -e "$W/keys/work.pub" ]; then
	fail "a key was enrolled in front of another face"
else
	ok "a key is not enrolled in front of another face"
fi
wait $PRESS_PID
in_front owner
hold 0.5
if "$FANGUARD" -t 10 --dongle "$W/a.tty" --key-dir "$W/keys" --camera /dev/video-test \
	--face-helper $CAMERA --enroll work 2>"$W/enroll-owner.log" && [ -s "$W/keys/work.pub" ]; then
	ok "... and is in front of the enrolled one"
else
	fail "enrolling a key in front of the enrolled face: $(cat "$W/enroll-owner.log")"
fi
wait $PRESS_PID

# ---- forgetting the face brings back the button alone
tap 0.5
if "$FANGUARD" -t 5 --dongle "$W/a.tty" --face-forget 2>"$W/forget-tap.log" || [ ! -e "$W/a.seed.face" ]; then
	fail "forgetting the face with a short press: it is gone"
else
	ok "a short press does not make the dongle forget the face"
fi
wait $PRESS_PID
hold 0.5
if "$FANGUARD" -t 5 --dongle "$W/a.tty" --face-forget 2>"$W/forget.log" && [ ! -e "$W/a.seed.face" ]; then
	ok "the button held down makes the dongle forget the face"
else
	fail "forgetting the face: $(cat "$W/forget.log")"
fi
wait $PRESS_PID
start forgotten
hold 0.5
allowed "... and the button alone allows again" as_user cat "$D/secret"
wait $PRESS_PID
stop_fanguard
stop_sim

# ---- what fanguard refuses to start with
refused() { # name, exit status, message (a grep pattern), log name, fanguard arguments...
	name=$1; want_rc=$2; want=$3; log=$W/$4.log; shift 4
	timeout 5 "$FANGUARD" -a $APPROVER "$@" 2>"$log"
	rc=$?
	if [ $rc -eq "$want_rc" ] && grep -q -- "$want" "$log"; then
		ok "$name"
	else
		fail "$name: exit status $rc (124: fanguard kept running): $(head -n 3 "$log")"
	fi
}
refused "enrolling a face takes a camera" 2 '--face-enroll needs --camera' usage \
	--dongle "$W/a.tty" --face-enroll
as_user cp $CAMERA "$H/facecam.sh"
refused "a camera helper that another user can change is refused" 1 \
	"camera helper $H/facecam.sh is not protected from other users" helper \
	--dongle "$W/a.tty" --key-dir "$W/keys" --camera /dev/video-test --face-helper "$H/facecam.sh" "$D"
refused "a camera helper that is not there is refused" 1 'is not an executable file' nohelper \
	--dongle "$W/a.tty" --key-dir "$W/keys" --camera /dev/video-test --face-helper /nonexistent "$D"

echo
if [ $fails -eq 0 ]; then
	echo "all face checks passed"
else
	echo "$fails face check(s) failed; logs: $W/*.log"
fi
exit $((fails > 0))
