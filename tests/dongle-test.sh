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
# The simulator is built for x86-64 (dongle/Containerfile pins an amd64 Rust
# image), so on an Apple Silicon Mac build fanguard with
# -Dtarget=x86_64-linux-gnu.2.36 and run the container with
# --platform linux/amd64.
#
# Two profiles are watched: "personal" (the folder vault) and "work" (the
# folder office). The test approver never denies, except where a check below
# says so. So an access succeeds exactly when the simulated button is held
# down for 2 seconds and the key that signs is the one enrolled for the file's
# profile; a shorter press denies. A request that the dongle warns of takes 5
# seconds: the third file in a row, or one denied just before. Most requests
# here are such, so the checks hold the button down for longer than that, but
# for those about the time it takes. fanguard runs with its default decision
# cache, which must not let a press count twice.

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
echo SECRET-vault >"$D/secret"
echo SECRET-refused >"$D/refused"
echo SECRET-snoop >"$D/snoop"
echo SECRET-late >"$D/late"
echo SECRET-short >"$D/id" # a path that fits the dongle's screen
echo SECRET-one >"$D/one"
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

# The approver shows nothing, but records in $W/shown the profile and the
# file it is asked to show. It denies "refused"; for "snoop" it tries to read
# the secret itself; for "late" it denies once $W/deny-now exists.
mkdir -p "$(dirname $APPROVER)"
cat >$APPROVER <<EOF
#!/bin/sh
[ "\$FANGUARD_APPROVAL" = dongle ] || exit 1
req=\$(cat)
echo "\$FANGUARD_PROFILE \$(printf '%s\n' "\$req" | grep '^path=')" >>"$W/shown"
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
start_sim() { # name [open]: the dongle with keys $W/NAME.seed appears as $W/NAME.tty
	echo 0 >"$W/$1.button"
	rm -f "$W/$1.tty"
	# Its screen is drawn to $W/NAME.screen.
	FANGUARD_DONGLE_SCREEN="$W/$1.screen" \
		socat "PTY,link=$W/$1.tty,raw,echo=0" "EXEC:$DONGLE_SIM $W/$1.seed $W/$1.button" &
	SIM_PID=$!
	for _ in $(seq 25); do
		if [ -e "$W/$1.tty" ]; then
			# A pty starts out writable by group tty; fanguard wants the
			# device root's alone, as the udev rule makes the real one.
			# "open" leaves it as it is.
			[ "${2-}" = open ] || chmod 600 "$(readlink -f "$W/$1.tty")"
			return
		fi
		sleep 0.2
	done
	echo "the simulator did not start"
	exit 2
}
stop_sim() { kill $SIM_PID 2>/dev/null; wait $SIM_PID 2>/dev/null; }
requests() { grep -c 'request: ' "$log" 2>/dev/null; } # logged so far by fanguard
# A press that starts before the request does not count, and a slow machine
# takes its time to get there: unless the first wait is 0, it starts once
# fanguard has logged the next request (or, without one, after 4 seconds).
log=
button() { # name, then pairs of seconds: wait, hold down
	name=$1
	shift
	asked=$(requests)
	(if [ -n "$log" ] && [ "$1" != 0 ]; then
		for _ in $(seq 40); do
			[ "$(requests)" -gt "$asked" ] && break
			sleep 0.1
		done
	fi
	while [ $# -ge 2 ]; do
		sleep "$1"; echo 1 >"$W/$name.button"
		sleep "$2"; echo 0 >"$W/$name.button"
		shift 2
	done) &
	PRESS_PID=$!
}
# name, seconds from now:
hold() { button "$1" "$2" 5.4; }       # long enough to approve, warning or not
hold_short() { button "$1" "$2" 2.4; } # long enough only without a warning
tap() { button "$1" "$2" 0.3; }        # a short press
# The picture of a dongle that is asked, as the daemon asks, to sign with the
# key for "personal" and to show this path (none if empty): $W/ref.screen.
# With several paths, it is asked for each in turn, and shows the last.
ref_screen() {
	echo 0 >"$W/ref.button"
	(for path in "$@"; do
		printf 'FG2 SIGN personal %064d %s\n' 0 "$(printf %s "$path" | od -An -v -tx1 | tr -d ' \n')"
	done
		sleep 0.5) | "$DONGLE_SIM" "$W/ref.seed" "$W/ref.button" "$W/ref.screen" >"$W/ref.out"
	[ "$(grep -c '^FG2 ARMED ' "$W/ref.out")" -eq $# ]
}
path_row() { sed -n '18,21p' "$1"; } # of a picture: y 32 to 39, where the path is written
lit() { grep -qE '▀|▄|█'; }          # stdin: rows of a picture, with a pixel that is on
shows_ref() { # name: that dongle's screen comes to show the picture in $W/ref.screen
	for _ in $(seq 25); do
		cmp -s "$W/$1.screen" "$W/ref.screen" && return
		sleep 0.2
	done
	return 1
}
start() { # log name, dongle name, key directory
	log=$W/$1.log
	"$FANGUARD" -a $APPROVER -t 9 --dongle "$W/$2.tty" --key-dir "$W/$3" \
		--config "$W/protected.json" 2>"$log" &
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
denied_at_once() { # as denied, and well before the time is up
	t0=$(date +%s%N)
	denied "$@"
	[ $((($(date +%s%N) - t0) / 1000000)) -lt 5000 ] || fail "$1: only when the time was up"
}

# ---- enrolling: the key of each profile, confirmed by holding the button
enroll() { # seconds to wait for the button, profile, log name
	"$FANGUARD" -t "$1" --dongle "$W/a.tty" --key-dir "$W/keys" --enroll "$2" 2>"$W/enroll-$3.log"
}

start_sim a
if enroll 2 personal none || [ -e "$W/keys/personal.pub" ]; then
	fail "enrolling without touching the button: a key was stored"
else
	ok "enrolling without touching the button stores nothing"
fi
stop_sim

start_sim a
# Enrolling asks for a signature without a path: the dongle shows the request,
# with the row of the path dark.
ref_screen ""
enroll 5 personal tap &
ENROLL_PID=$!
if shows_ref a && ! path_row "$W/a.screen" | lit; then
	ok "a request without a path leaves its row of the screen dark"
else
	fail "a request without a path: the screen does not show it with a dark row"
fi
tap a 0
if wait $ENROLL_PID || [ -e "$W/keys/personal.pub" ]; then
	fail "enrolling with a short press: a key was stored"
else
	ok "enrolling with a short press stores nothing"
fi
wait $PRESS_PID
for profile in personal work; do
	hold a 0.5
	if enroll 5 $profile $profile && grep -Eqx '[0-9a-f]{128}' "$W/keys/$profile.pub"; then
		ok "enrolling $profile with the button held down stores its key"
	else
		fail "enrolling $profile"
		cat "$W/enroll-$profile.log"
		exit 1
	fi
	wait $PRESS_PID
done
stop_sim
if cmp -s "$W/keys/personal.pub" "$W/keys/work.pub"; then
	fail "both profiles have the same key"
else
	ok "each profile has a key of its own"
fi

# ---- approving and denying
start_sim a
start approve a keys
hold_short a 0.5
allowed "holding the button down for 2 seconds allows" SECRET-vault as_user cat "$D/secret"
wait $PRESS_PID

# While a request waits, the dongle's screen shows the path of the file in a
# row of its own: the picture is that of a dongle asked to show this path,
# and no other. The path of "id" is short enough to stand still.
if ref_screen "$D/id" && path_row "$W/ref.screen" | lit; then
	as_user cat "$D/id" >/dev/null 2>&1 &
	ASK_PID=$!
	if shows_ref a; then
		ok "the dongle's screen shows the path of the file"
	else
		fail "the dongle's screen does not show the path of the file"
	fi
	hold a 0 # answer it, rather than wait for its time to be up
	wait $ASK_PID
	wait $PRESS_PID
else
	fail "the simulator does not draw the path it is given"
fi
tap a 0.5
denied_at_once "a short press denies" as_user cat "$D/secret"
wait $PRESS_PID
grep -q 'DENIED (denied with the button)' "$W/approve.log" || fail "the log does not show the denial by button"
button a 0.5 1.5
denied_at_once "a press let go before the 2 seconds are up denies" as_user cat "$D/secret"
wait $PRESS_PID
denied "button not touched: denied when the time is up" as_user cat "$D/secret"
denied "root needs the button as well" cat "$D/secret"

echo 1 >"$W/a.button"
sleep 0.3
denied "a button held down since before the request does not allow" as_user cat "$D/secret"
echo 0 >"$W/a.button"

hold a 0.5
denied "the approver can deny, whatever the button does" as_user cat "$D/refused"
wait $PRESS_PID
sleep 0.5
hold a 0.5
allowed "one press allows one read: the first" SECRET-vault as_user cat "$D/secret"
denied "one press allows one read: the second" as_user cat "$D/secret"
wait $PRESS_PID

# The same process opens the file twice: the cache must not allow the second.
hold a 0.5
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
# is stopped while the button is held down and the approver exits.
as_user cat "$D/late" >"$W/late.out" 2>&1 &
LATE_PID=$!
sleep 1
kill -STOP $FPID
echo 1 >"$W/a.button"; sleep 5.4; echo 0 >"$W/a.button"
touch "$W/deny-now"
sleep 0.5
kill -CONT $FPID
if wait $LATE_PID || ! grep -q 'Operation not permitted' "$W/late.out"; then
	fail "the approver's denial lost against the button: $(cat "$W/late.out")"
else
	ok "the approver's denial stands against a simultaneous approval by button"
fi

# The signature is there before fanguard has read that the dongle got the
# request: the dongle is cut off while fanguard asks, then fanguard is stopped
# while the dongle answers and the button is held down. The approver is shown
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
	echo 1 >"$W/a.button"; sleep 5.4; echo 0 >"$W/a.button"
	sleep 0.3
	kill -CONT $FPID
	wait $BUF_PID
}
: >"$W/shown"
allowed "an approval that fanguard reads late allows" SECRET-vault buffered "$D/secret"
if grep -qx "personal path=$D/secret" "$W/shown"; then
	ok "... after the approver was shown the request"
else
	fail "an approval that fanguard read late allowed a request nobody was shown"
fi
denied "... and not what the approver denies" buffered "$D/refused"

# ---- running programs: one exec is one press, whatever opens it takes
hold a 0.5
allowed "one press runs a program" hello as_user "$D/say" hello
wait $PRESS_PID
denied "running it again needs another press" as_user "$D/say" hello
hold a 0.5
allowed "one press runs a script" script-ran as_user "$D/run.sh"
wait $PRESS_PID
denied "running the script again needs another press" as_user "$D/run.sh"

# ---- profiles: the same gesture, the key of the file's profile
hold a 0.5
allowed "the button allows a file of the other profile as well" SECRET-office as_user cat "$O/plans"
wait $PRESS_PID
if grep -qx "work path=$O/plans" "$W/shown"; then
	ok "the approver is told which profile a file belongs to"
else
	fail "the approver is not told the profile: $(cat "$W/shown")"
fi

# Moving a file takes no approval, and does not change whose it is: in a
# folder of the other profile it belongs to both, and takes a press for each.
as_user mv "$O/moved" "$D/moved"
sleep 0.5
hold a 0.5
denied "one press does not allow a file of two profiles" as_user cat "$D/moved"
wait $PRESS_PID
button a 0.5 5.4 1 5.4
allowed "... a press for each profile does" SECRET-moved as_user cat "$D/moved"
wait $PRESS_PID
if grep -q "request: open $D/moved (profile work)" "$W/approve.log" &&
	grep -q "request: open $D/moved (profile personal)" "$W/approve.log"; then
	ok "... each profile was asked for"
else
	fail "a file of two profiles: not asked for both"
fi

# ---- warnings. A dongle that has just started remembers no requests.
stop_sim
start_sim a
for file in secret one; do
	hold_short a 0.5
	as_user cat "$D/$file" >/dev/null 2>&1 || fail "$file: no warning is due, but 2 seconds did not allow it"
	wait $PRESS_PID
done
if ref_screen "$D/id" && cp "$W/ref.screen" "$W/calm.screen" &&
	ref_screen "$D/secret" "$D/one" "$D/id" && ! cmp -s "$W/ref.screen" "$W/calm.screen"; then
	as_user cat "$D/id" >"$W/third.out" 2>&1 &
	ASK_PID=$!
	if shows_ref a; then
		ok "the dongle's screen warns of the third file in a row"
	else
		fail "the dongle's screen does not warn of the third file in a row"
	fi
	hold_short a 0
	if wait $ASK_PID || ! grep -q 'Operation not permitted' "$W/third.out"; then
		fail "the third file in a row: 2 seconds were enough: $(cat "$W/third.out")"
	else
		ok "... and 2 seconds do not allow it"
	fi
	wait $PRESS_PID
else
	fail "the simulator does not draw a warning"
fi
hold a 0.5
allowed "... but 5 seconds do" SECRET-short as_user cat "$D/id"
wait $PRESS_PID
stop_sim
start_sim a
tap a 0.5
denied_at_once "a file denied with the button" as_user cat "$D/secret"
wait $PRESS_PID
hold_short a 0.5
denied_at_once "... is not allowed by 2 seconds right after" as_user cat "$D/secret"
wait $PRESS_PID
hold a 0.5
allowed "... but by 5" SECRET-vault as_user cat "$D/secret"
wait $PRESS_PID

# ---- the dongle goes away and comes back
stop_sim
denied "dongle unplugged: denied" as_user cat "$D/secret"
start_sim a
hold a 0.5
allowed "dongle plugged in again: the button allows" SECRET-vault as_user cat "$D/secret"
wait $PRESS_PID
stop_fanguard
grep -q 'ALLOWED (button held down)' "$W/approve.log" || fail "the log does not show the approval by button"

# ---- each profile has its own key: with the two public keys exchanged, the
# dongle's key of each profile is not the one enrolled for it, so it is
# refused as soon as fanguard opens it, before any press
mkdir "$W/swapped"
cp "$W/keys/personal.pub" "$W/swapped/work.pub"
cp "$W/keys/work.pub" "$W/swapped/personal.pub"
start swapped a swapped
denied_at_once "keys exchanged between the profiles: the dongle is refused" as_user cat "$D/secret"
stop_fanguard
stop_sim
grep -q 'refusing dongle .*: its key for profile "[a-z]*" is not the enrolled one' "$W/swapped.log" ||
	fail "the log does not name the wrong key"

# ---- another dongle, whose keys are not the enrolled ones: refused when it
# is opened, however long its button is held down
start_sim b
start other b keys
hold b 0.5
denied_at_once "a dongle that is not enrolled is refused" as_user cat "$D/secret"
wait $PRESS_PID
stop_fanguard
stop_sim
grep -q 'this is not the enrolled dongle' "$W/other.log" || fail "the log does not name the wrong dongle"
! grep -q 'ALLOWED' "$W/other.log" || fail "the dongle that is not enrolled allowed an access"

# ---- the key files
chmod 666 "$W/keys/work.pub"
timeout 5 "$FANGUARD" -a $APPROVER --dongle "$W/a.tty" --key-dir "$W/keys" \
	--config "$W/protected.json" 2>"$W/key.log"
rc=$?
if [ $rc -eq 1 ] && grep -q "dongle key $W/keys/work.pub is not protected from other users" "$W/key.log"; then
	ok "a key file that anyone can write is refused at startup"
else
	fail "a key file that anyone can write: exit status $rc (124: fanguard kept running)"
fi
chmod 644 "$W/keys/work.pub"

# ---- self-protection: the keys' folder, and the dongle's device
NP='is not protected from other users'
refused() { # name, message (a grep pattern), log name, fanguard arguments...
	name=$1; want=$2; log=$W/$3.log; shift 3
	timeout 5 "$FANGUARD" -a $APPROVER -t 3 "$@" 2>"$log"
	rc=$?
	if [ $rc -eq 1 ] && grep -q "$want" "$log"; then
		ok "$name"
	else
		fail "$name: exit status $rc (124: fanguard kept running): $(cat "$log")"
	fi
}
rm -rf "$H/keys" "$H/keys-new"
as_user mkdir "$H/keys" "$H/keys-new"
cp -p "$W/keys/personal.pub" "$W/keys/work.pub" "$H/keys/" # root's files, in the user's folder

start_sim a
refused "keys in a folder another user can write are refused" "dongle key $H/keys/[a-z]*.pub $NP" \
	keydir --dongle "$W/a.tty" --key-dir "$H/keys" --config "$W/protected.json"
hold a 1
refused "enrolling into a folder another user can write is refused" \
	"dongle key $H/keys-new/personal.pub $NP" enroll-userdir --dongle "$W/a.tty" \
	--key-dir "$H/keys-new" --enroll personal
wait $PRESS_PID
if [ -e "$H/keys-new/personal.pub" ]; then fail "enrolling into the user's folder stored a key"; fi
as_user ln -s "$W/a.tty" "$H/keys/dongle"
refused "a dongle reached through the user's folder is refused" "dongle $H/keys/dongle $NP" \
	devlink --dongle "$H/keys/dongle" --key-dir "$W/keys" --config "$W/protected.json"
stop_sim

start_sim a open
refused "a dongle device other users can write is refused at startup" "dongle $W/a.tty $NP" \
	devperm --dongle "$W/a.tty" --key-dir "$W/keys" --config "$W/protected.json"
stop_sim

# The device is checked again when it comes back: here, writable by group tty.
start_sim a
start replug a keys
stop_sim
start_sim a open
hold a 1
denied "a dongle that comes back writable by others is not used" as_user cat "$D/secret"
wait $PRESS_PID
stop_fanguard
stop_sim
grep -q 'refusing dongle' "$W/replug.log" || fail "the log does not say why the dongle was refused"

rm "$W/keys/work.pub"
timeout 5 "$FANGUARD" -a $APPROVER --dongle "$W/a.tty" --key-dir "$W/keys" \
	--config "$W/protected.json" 2>"$W/key.log"
rc=$?
if [ $rc -eq 1 ] && grep -q 'profile "work" has no usable dongle key' "$W/key.log"; then
	ok "a profile without an enrolled key is refused at startup"
else
	fail "a profile without an enrolled key: exit status $rc (124: fanguard kept running)"
fi

# ---- the screen: the simulator draws the display to a file. Right after
# starting, the display is on, with the "fanguard ready" screen.
screen_shown() { # file, first line, line count
	[ "$(head -n 1 "$1" 2>/dev/null)" = "$2" ] && [ "$(wc -l <"$1")" -eq "$3" ] &&
		grep -qx '.*ssd1306 128x64: display on, contrast 0x8f' "$1"
}
screen_has() { # file, sed range, pattern
	sed -n "$2" "$1" | grep -qE "$3"
}
screen_lacks() { ! screen_has "$@"; }
"$DONGLE_SIM" "$W/s.seed" "$W/s.button" "$W/screen" </dev/null 2>"$W/screen.log"
# "fanguard" (y 14-27) and "ready" (y 40-46), above an empty first row.
if screen_shown "$W/screen" "┌$(printf '─%.0s' $(seq 128))┐" 35 &&
	screen_lacks "$W/screen" '2p' '▀|▄|█' &&
	screen_has "$W/screen" '9,15p' '▀|▄|█' &&
	screen_has "$W/screen" '22,25p' '▀|▄|█'; then
	ok "the simulator shows the screen in a file"
else
	fail "the simulator does not show the screen: $(cat "$W/screen.log")"
fi
FANGUARD_DONGLE_SCREEN=$W/screen.pbm "$DONGLE_SIM" "$W/s.seed" "$W/s.button" </dev/null 2>"$W/screen.log"
# The PBM has two lines per pixel row, after three lines of header.
if screen_shown "$W/screen.pbm" P1 131 &&
	screen_lacks "$W/screen.pbm" '4,7p' 0 &&
	screen_has "$W/screen.pbm" '32,59p' 0 &&
	screen_has "$W/screen.pbm" '84,97p' 0; then
	ok "... or as an image"
else
	fail "the simulator does not show the screen as an image: $(cat "$W/screen.log")"
fi
# Keep stdin open past screen::READY_MS (5 s): the panel turns itself off.
sleep 6 | "$DONGLE_SIM" "$W/s.seed" "$W/s.button" "$W/screen-off" 2>"$W/screen.log"
if [ "$(head -n 1 "$W/screen-off" 2>/dev/null)" = "┌$(printf '─%.0s' $(seq 128))┐" ] &&
	[ "$(wc -l <"$W/screen-off")" -eq 35 ] &&
	grep -qx '.*ssd1306 128x64: display off, contrast 0x8f' "$W/screen-off" &&
	screen_lacks "$W/screen-off" '2,33p' '▀|▄|█'; then
	ok "the screen turns off after the ready banner"
else
	fail "the screen does not turn off after the ready banner: $(cat "$W/screen.log")"
fi

echo
if [ $fails -eq 0 ]; then
	echo "all dongle checks passed"
else
	echo "$fails dongle check(s) failed; logs: $W/*.log"
fi
exit $((fails > 0))
