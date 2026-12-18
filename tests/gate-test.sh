#!/bin/sh
# Checks that a protected file can't be read without approval, however a
# process reaches it: directly, through a symlink, through a hard link made
# elsewhere, after a rename out of the watched folder, and for files and
# folders created or moved in after fanguard started. Runs three times: with
# -r, without -r (the paths then come from a configuration file), and without
# new-file reports (as on kernels older than 5.9 or without
# CAP_DAC_READ_SEARCH).
#
# Needs root on Linux, with a kernel built with
# CONFIG_FANOTIFY_ACCESS_PERMISSIONS (Debian, Ubuntu and Fedora kernels are;
# Docker Desktop's is not), and setpriv (util-linux). It adds a user "fgtest"
# and writes under /home/fgtest, so run it in a throwaway VM, not on your own
# machine.
#
# One way that works on any machine with Docker, including a Mac: build
# fanguard for Linux with Zig, then boot a Debian kernel under QEMU with
# virtme-ng, inside a container.
#
#   # ARCH: x86_64, or aarch64 on an Apple Silicon Mac
#   zig build -Drelease -Dtarget=$ARCH-linux-gnu.2.36
#   cat > Dockerfile.test <<'EOF'
#   FROM debian:trixie
#   RUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install \
#       -y -qq --no-install-recommends virtme-ng linux-image-$(dpkg --print-architecture) \
#       qemu-system-arm qemu-system-x86 busybox-static udev kmod \
#       procps util-linux passwd socat binutils
#   EOF
#   docker build -t fanguard-vm -f Dockerfile.test .
#   docker run --rm --privileged -v "$PWD":/src:ro fanguard-vm sh -c '
#     useradd -m fgtest &&
#     vng --run /boot/vmlinuz-* --disable-kvm --rw --user root --exec "
#       mount -t tmpfs tmpfs /home &&
#       FANGUARD=/src/zig-out/bin/dabao-fanguard sh /src/tests/gate-test.sh"'
#
# tests/dongle-test.sh runs the same way (socat is for both).
#
# Only the dongle can approve, so fanguard runs with the dongle simulator
# (DONGLE_SIM, built by dongle/build.sh) behind a pseudo terminal:
#
#   FANGUARD=/src/zig-out/bin/dabao-fanguard \
#   DONGLE_SIM=/src/dongle/out/fanguard-dongle-sim sh /src/tests/gate-test.sh
#
# The test approver holds the simulated button down for root's requests (so
# the test can set things up) and denies everyone else's. Every check reads
# the file as root first, which must show the secret, then as the test user,
# which fanguard must refuse (EPERM).

set -u
export LC_ALL=C
FANGUARD=${FANGUARD:-./zig-out/bin/dabao-fanguard}
DONGLE_SIM=${DONGLE_SIM:-./dongle/out/fanguard-dongle-sim}
U=fgtest
H=/home/$U
D=$H/.ssh  # watched with -r
P=$H/plain # watched without -r
Q=$H/quiet # watched without new-file reports
LOG=/tmp/fanguard-test
APPROVER=/usr/local/lib/fanguard-test-approver.sh
G=/tmp/fanguard-gate # the simulated dongle: its terminal, button and keys

[ "$(id -u)" -eq 0 ] || { echo "run as root (in a container)"; exit 2; }
command -v socat >/dev/null || { echo "socat is not installed"; exit 2; }
[ -x "$DONGLE_SIM" ] || { echo "no simulator at $DONGLE_SIM (run dongle/build.sh)"; exit 2; }

id $U >/dev/null 2>&1 || useradd -m $U || exit 2
rm -rf /home/fgtest-linked "$D" "$P" "$Q" "$H/token-link" "$H/sym" "$H/tree" \
	"$H"/hard* "$H/moved" "$H"/incoming* "$LOG-deny-profile"
mkdir -p "$D" "$P" "$Q"
echo SECRET-direct >"$D/id_direct"
echo SECRET-rename >"$D/id_rename"
echo SECRET-plain >"$P/id_plain"
chown -R $U:$U "$H"

# The dongle: the simulator, with a key for each profile enrolled in $G/keys
# (read from the simulator, as --enroll would store them).
rm -rf "$G"
mkdir -p "$G/keys"
echo 0 >"$G/button"
for profile in personal work; do
	echo "FG2 PUBKEY $profile"
done | "$DONGLE_SIM" "$G/seed" "$G/button" | while read -r _ _ profile key; do
	echo "$key" >"$G/keys/$profile.pub"
done
socat "PTY,link=$G/tty,raw,echo=0" "EXEC:$DONGLE_SIM $G/seed $G/button" &
SIM_PID=$!
for _ in $(seq 25); do
	[ -e "$G/tty" ] && break
	sleep 0.2
done
[ -e "$G/tty" ] || { echo "the simulator did not start"; exit 2; }
# A pty starts out writable by group tty; fanguard wants the device root's
# alone, as the udev rule makes the real one.
chmod 600 "$(readlink -f "$G/tty")"
DONGLE="-d $G/tty -k $G/keys"

# For root, the approver holds the button down for 5.3 seconds (2 are enough
# but for what the dongle warns of, such as many files in a row), as a user
# would: from a session of its own, since fanguard kills the approver once
# the signature is in, and one press at a time, each released before the
# next starts. Everyone else is denied. A warning about paths that are not
# watched is kept for the test to look at. It denies every request of the
# profile that $LOG-deny-profile names, if that file is there.
mkdir -p "$(dirname $APPROVER)"
cat >$APPROVER <<EOF
#!/bin/sh
req=\$(cat)
if [ "\$FANGUARD_APPROVAL" = warning ]; then
	printf '%s\n' "\$req" >"$LOG-warning.txt"
	exit
fi
[ "\$FANGUARD_PROFILE" != "\$(cat "$LOG-deny-profile" 2>/dev/null)" ] || exit 1
printf '%s\n' "\$req" | grep -qx 'uid=0' || exit 1
setsid flock "$G/button.lock" sh -c \
	'sleep 0.3; echo 1 >"$G/button"; sleep 5.3; echo 0 >"$G/button"' </dev/null >/dev/null 2>&1 &
exit 0
EOF
chmod 755 $APPROVER

# A secret outside the folder, passed to fanguard through a symlink.
mkdir -p /home/fgtest-linked
echo SECRET-linked >/home/fgtest-linked/token
chown -R $U:$U /home/fgtest-linked
ln -sfn /home/fgtest-linked/token "$H/token-link"

FPID=
start() { # log name, fanguard arguments; $WRAP may prefix the command
	log=$LOG-$1.log
	shift
	${WRAP-} "$FANGUARD" -a $APPROVER -t 9 -c 0 $DONGLE "$@" 2>"$log" &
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
stop_all() { stop_fanguard; kill $SIM_PID 2>/dev/null; }

as_user() { runuser -u $U -- "$@"; }
must() { "$@" || { echo "setup failed: $*"; stop_all; exit 2; }; }

fails=0
check() { # name, path, secret
	if ! out=$(cat "$2" 2>&1) || [ "$out" != "$3" ]; then
		echo "FAIL  $1: root could not read $2: $out"
	elif out=$(as_user cat "$2" 2>&1); then
		echo "FAIL  $1: read without approval"
	elif echo "$out" | grep -q SECRET ||
		! echo "$out" | grep -q 'Operation not permitted'; then
		echo "FAIL  $1: not refused by fanguard: $out"
	else
		echo "ok    $1"
		return
	fi
	fails=$((fails + 1))
}

# What an attacker running as the user can do without opening the file,
# plus files and folders that appear after fanguard started (made by root,
# which the test approver allows, or moved in by the user).
start recursive -r "$D" "$H/token-link"
must as_user ln -s "$D/id_direct" "$H/sym"
must as_user ln "$D/id_direct" "$H/hard"
must as_user mv "$D/id_rename" "$H/moved"

must sh -c "echo SECRET-new >'$D/id_new'"
must chown $U:$U "$D/id_new"
must mkdir "$D/sub"
must sh -c "echo SECRET-sub >'$D/sub/id_sub'"
must chown -R $U:$U "$D/sub"
must sh -c "echo SECRET-movedin >'$H/incoming'"
must chown $U:$U "$H/incoming"
must as_user mv "$H/incoming" "$D/id_movedin"
must as_user mkdir -p "$H/tree/a/b"
must as_user sh -c "echo SECRET-tree >'$H/tree/a/b/id_tree'"
must as_user mv "$H/tree" "$D/tree"
sleep 0.5 # let fanguard see the new files
must as_user ln "$D/id_new" "$H/hard-new"
must as_user ln "$D/id_movedin" "$H/hard-movedin"
must as_user ln "$D/tree/a/b/id_tree" "$H/hard-tree"

check "direct open" "$D/id_direct" SECRET-direct
check "symlink" "$H/sym" SECRET-direct
check "hard link made elsewhere" "$H/hard" SECRET-direct
check "renamed out of the folder" "$H/moved" SECRET-rename
check "file created after start" "$D/id_new" SECRET-new
check "hard link to a file created after start" "$H/hard-new" SECRET-new
check "folder created after start (-r)" "$D/sub/id_sub" SECRET-sub
check "hard link to a file moved in after start" "$H/hard-movedin" SECRET-movedin
check "hard link to a file in a folder tree moved in (-r)" "$H/hard-tree" SECRET-tree
check "symlink given on the command line" /home/fgtest-linked/token SECRET-linked
stop_fanguard

# This time the folder to watch is named in a configuration file, in a
# profile of its own next to another one.
CONF=$LOG-protected.json
mkdir -p "$H/spare"
cat >"$CONF" <<EOF
{
  "profiles": {
    "work": { "paths": ["$P"] },
    "personal": { "paths": ["$H/spare"] }
  }
}
EOF
start plain --config "$CONF"
must as_user ln "$P/id_plain" "$H/hard-plain"
must sh -c "echo SECRET-movedin2 >'$H/incoming2'"
must chown $U:$U "$H/incoming2"
must as_user mv "$H/incoming2" "$P/id_movedin2"
sleep 0.5
must as_user ln "$P/id_movedin2" "$H/hard-movedin2"

check "hard link made elsewhere (no -r)" "$H/hard-plain" SECRET-plain
check "hard link to a file moved in after start (no -r)" "$H/hard-movedin2" SECRET-movedin2
stop_fanguard
if grep -q "request: open $H/hard-plain (profile work)" "$LOG-plain.log"; then
	echo "ok    requests name the file's profile"
else
	echo "FAIL  requests do not name the file's profile"
	fails=$((fails + 1))
fi

# A file that two profiles watch needs the approval of both: an answer that
# is remembered for one (-c 5) is not an answer for the other. The approver
# denies each of the two in turn.
start both -c 5 --config "$CONF"
must sh -c "echo SECRET-both >'$P/id_both'"
must mv "$P/id_both" "$H/spare/id_both"
sleep 0.5
for deny in work personal; do
	echo $deny >"$LOG-deny-profile"
	if out=$(cat "$H/spare/id_both" 2>&1); then
		echo "FAIL  a file of two profiles was read although $deny denies: $out"
		fails=$((fails + 1))
	else
		echo "ok    a file of two profiles is not read when $deny denies"
	fi
done
rm -f "$LOG-deny-profile"
if out=$(cat "$H/spare/id_both" 2>&1) && [ "$out" = SECRET-both ]; then
	echo "ok    a file of two profiles is read when both allow"
else
	echo "FAIL  a file of two profiles is not read when both allow: $out"
	fails=$((fails + 1))
fi
stop_fanguard

# A configuration file that cannot be trusted or understood stops fanguard
# at startup, with a message that says why.
bad_config() { # name, file mode, expected message, file content
	printf '%s\n' "$4" >"$CONF"
	chmod "$2" "$CONF"
	timeout 5 "$FANGUARD" -a $APPROVER $DONGLE --config "$CONF" 2>"$LOG-config.log"
	rc=$?
	if [ $rc -eq 1 ] && grep -q "$3" "$LOG-config.log"; then
		echo "ok    $1"
	else
		echo "FAIL  $1: exit status $rc: $(cat "$LOG-config.log")"
		fails=$((fails + 1))
	fi
}
one() { printf '{"profiles": {"%s": {"paths": [%s]}}}' "$1" "$2"; }
bad_config "configuration anyone can write is refused" 666 \
	"$CONF is not protected from other users: $CONF can be written by users other than root" \
	"$(one personal "\"$P\"")"
bad_config "configuration with a relative path is refused" 644 \
	'profile "personal": entry 2 is not an absolute path' "$(one personal "\"$P\", \"plain\"")"
bad_config "configuration with a bad profile name is refused" 644 \
	'"My Work" cannot be a profile name' "$(one 'My Work' "\"$P\"")"
bad_config "configuration of another shape is refused" 644 \
	'line [0-9]*, column [0-9]*: expected {"profiles": ' "[\"$P\"]"
bad_config "configuration that lists nothing is refused" 644 'lists no paths' "$(one personal '')"

# A path that cannot be watched does not stop fanguard: the other paths are
# protected, and the approver is run to warn the user about that one.
one personal "\"$P\", \"$H/typo\"" >"$CONF"
rm -f "$LOG-warning.txt"
start typo --config "$CONF"
check "protected next to a path that does not exist" "$P/id_plain" SECRET-plain
for _ in $(seq 25); do
	[ -s "$LOG-warning.txt" ] && break
	sleep 0.2
done
if [ "$(grep -x -e 'count=.*' -e 'unwatched=.*' "$LOG-warning.txt" 2>&1 | tr '\n' ' ')" = \
	"count=1 unwatched=$H/typo " ]; then
	echo "ok    the approver warns about a path that does not exist"
else
	echo "FAIL  the approver warns about a path that does not exist:" \
		"$(cat "$LOG-warning.txt" 2>&1)"
	fails=$((fails + 1))
fi
stop_fanguard

# The real approver warns with a notification. While nobody is logged in
# (here: while the stand-in for notify-send fails) it keeps the warning, and
# gives it once somebody is, but not after fanguard has stopped. Nothing at
# all can be watched this time: fanguard stays up all the same, to warn.
REAL=/usr/local/lib/fanguard-test-approver-real.sh
BIN=$LOG-bin
install -m 755 "$(dirname "$0")/../approver.sh" $REAL
mkdir -p "$BIN"
cat >"$BIN/notify-send" <<EOF
#!/bin/sh
[ -e "$LOG-logged-in" ] || exit 1
printf '%s\n' "\$@" >"$LOG-notified.txt"
EOF
chmod 755 "$BIN/notify-send"
one personal "\"$H/typo\"" >"$CONF"
notified() { # seconds to wait for a notification that names the path
	for _ in $(seq $(($1 * 5))); do
		grep -q "^ *$H/typo\$" "$LOG-notified.txt" 2>/dev/null && return
		sleep 0.2
	done
	return 1
}
not() { ! "$@"; }
expect() { # name, then a command that must succeed
	name=$1
	shift
	if "$@"; then
		echo "ok    $name"
	else
		echo "FAIL  $name"
		fails=$((fails + 1))
	fi
}
start_unseen() { # log name: fanguard with a warning that nobody can see yet
	rm -f "$LOG-logged-in" "$LOG-notified.txt"
	WRAP="env PATH=$BIN:$PATH"
	start "$1" -a $REAL --config "$CONF"
	WRAP=
	for _ in $(seq 25); do
		grep -q 'no desktop session' "$LOG-$1.log" && return
		sleep 0.2
	done
}
start_unseen login
expect "no notification while nobody is logged in" not notified 1
: >"$LOG-logged-in"
expect "notification once somebody is logged in" notified 10
stop_fanguard
start_unseen stopped
stop_fanguard
: >"$LOG-logged-in"
expect "no notification from a fanguard that has stopped" not notified 7

# Without CAP_DAC_READ_SEARCH fanguard cannot follow new entries, so only
# the marks made while an open is held cover new files.
WRAP="setpriv --inh-caps=-dac_read_search --bounding-set=-dac_read_search"
start quiet "$Q"
WRAP=
grep -q 'no CAP_DAC_READ_SEARCH' "$LOG-quiet.log" ||
	{ echo "setup failed: fanguard still follows new files"; stop_all; exit 2; }
must sh -c "echo SECRET-quiet >'$Q/id_quiet'"
must chown $U:$U "$Q/id_quiet"
must as_user ln "$Q/id_quiet" "$H/hard-quiet"

check "hard link to a file created after start (no reports)" "$H/hard-quiet" SECRET-quiet
stop_fanguard

# Self-protection: fanguard refuses to start if the user could change its
# executable, its approver or its configuration, or a folder or symlink on
# the way to them.
refused() { # name, message (a grep pattern), command...
	name=$1; want=$2; shift 2
	out=$(timeout 5 "$@" $DONGLE -t 5 "$P" 2>&1)
	rc=$?
	if [ $rc -eq 1 ] && echo "$out" | grep -q "$want"; then
		echo "ok    $name"
		return
	fi
	echo "FAIL  $name: exit status $rc (124: fanguard kept running): $out"
	fails=$((fails + 1))
}
starts() { # name, command...
	name=$1; shift
	"$@" $DONGLE -t 5 "$P" 2>"$LOG-self.log" &
	FPID=$!
	for _ in $(seq 25); do
		grep -q 'mark(s) active' "$LOG-self.log" 2>/dev/null && break
		sleep 0.2
	done
	if grep -q 'mark(s) active' "$LOG-self.log"; then
		echo "ok    $name"
	else
		echo "FAIL  $name: $(cat "$LOG-self.log")"
		fails=$((fails + 1))
	fi
	stop_fanguard
}
S=/usr/local/lib/fanguard-selftest # root's, mode 755
rm -rf "$S" "$H/bin" /tmp/fanguard-test-approver.sh
mkdir -p "$S"
must as_user mkdir "$H/bin"
must cp $APPROVER "$S/writable.sh"
must chown $U "$S/writable.sh"
must cp -p $APPROVER "$H/bin/approve.sh" # root's, in the user's folder
must ln -s "$H/bin/approve.sh" "$S/link.sh" # root's link, to the user's folder
must cp -p $APPROVER /tmp/fanguard-test-approver.sh
must cp "$FANGUARD" "$S/fanguard-writable"
must chown $U "$S/fanguard-writable"
must cp -p "$FANGUARD" "$H/bin/fanguard"
one personal "\"$P\"" >"$H/bin/protected.json" # root's, in the user's folder

NP='is not protected from other users'
refused "approver the user can write" "approver $S/writable.sh $NP: .* is not owned by root" \
	"$FANGUARD" -a "$S/writable.sh"
refused "approver in a folder the user can write" "approver $H/bin/approve.sh $NP: $H" \
	"$FANGUARD" -a "$H/bin/approve.sh"
refused "approver behind a symlink into a folder the user can write" \
	"approver $S/link.sh $NP: $H" "$FANGUARD" -a "$S/link.sh"
starts "approver of root's in a sticky folder (/tmp)" \
	"$FANGUARD" -a /tmp/fanguard-test-approver.sh
refused "executable the user can write" "executable $S/fanguard-writable $NP" \
	"$S/fanguard-writable" -a $APPROVER
refused "executable in a folder the user can write" "executable $H/bin/fanguard $NP: $H" \
	"$H/bin/fanguard" -a $APPROVER
refused "configuration in a folder the user can write" "$H/bin/protected.json $NP: $H" \
	"$FANGUARD" -a $APPROVER --config "$H/bin/protected.json"

# Only the dongle can approve: without one, fanguard does not start.
out=$(timeout 5 "$FANGUARD" -a $APPROVER -t 5 "$P" 2>&1)
rc=$?
if [ $rc -eq 2 ] && echo "$out" | grep -q -- '--dongle DEV is required'; then
	echo "ok    fanguard does not start without a dongle"
else
	echo "FAIL  fanguard without a dongle: exit status $rc (124: it kept running): $out"
	fails=$((fails + 1))
fi

kill $SIM_PID 2>/dev/null

echo
if [ $fails -eq 0 ]; then
	echo "all checks passed"
else
	echo "$fails check(s) failed; daemon logs: $LOG-*.log"
fi
exit $((fails > 0))
