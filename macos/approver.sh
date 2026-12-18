#!/bin/sh
# fanguard approver for macOS: shows an access request while the dongle's
# button decides, or a warning about paths that fanguard does not protect. It
# can never allow anything: only the dongle can. What fanguard gives it and
# what its exit status means is the same as on Linux: see ../approver.sh.
#
# stdin : fanguard request (key=value lines, see writeRequest in src/text.zig)
#
# On macOS fanguard runs it as root, with or without --user: from a daemon,
# only root can reach a user's desktop (launchctl asuser). The dialog itself
# runs as the user who sees it. That is the user in $FANGUARD_USER (fanguard's
# --user), and nobody else: without their desktop there is no dialog. Without
# --user, it is whoever is logged in at the screen.

# Sets uid to the user who is to see the dialog, if their desktop is up.
desktop() {
	u=${FANGUARD_USER:-$(stat -f %Su /dev/console 2>/dev/null)}
	case "$u" in
	'' | root | loginwindow | _mbsetupuser) return 1 ;;
	esac
	uid=$(id -u "$u" 2>/dev/null) || return 1
	[ "$uid" -ne 0 ] || return 1
	launchctl print "gui/$uid" >/dev/null 2>&1
}

# Shows a dialog on that desktop and prints what osascript says of it. The
# texts are arguments of the script, never part of it: they hold what the
# request holds, and a program that asks for a file chooses its own name.
show() { # APPLESCRIPT-LINE TITLE MESSAGE
	launchctl asuser "$uid" sudo -u "#$uid" /usr/bin/osascript \
		-e 'on run argv' -e "$1" -e 'end run' "$2" "$3"
}

op= path= pid= uid_of= comm= exe= count= unwatched=
while IFS='=' read -r k v; do
	case "$k" in
	op) op=$v ;;
	path) path=$v ;;
	pid) pid=$v ;;
	uid) uid_of=$v ;;
	comm) comm=$v ;;
	exe) exe=$v ;;
	count) count=$v ;;
	unwatched) unwatched="$unwatched
    $v" ;;
	esac
done

if [ "${FANGUARD_APPROVAL:-}" = warning ]; then
	title="fanguard: files left unprotected"
	msg="fanguard cannot watch $count of the paths it was told to watch. They are NOT protected:
$unwatched

Correct them in fanguard's configuration file or on its command line, then restart fanguard. Its log says why each one cannot be watched."
	# Started at boot, there is nobody to tell yet: try again until the
	# user's desktop is there and has shown it.
	said=false
	until desktop &&
		show 'display alert (item 1 of argv) message (item 2 of argv) as critical buttons {"OK"}' \
			"$title" "$msg" >/dev/null 2>&1; do
		if ! $said; then
			echo "fanguard: no desktop to show the warning on yet, waiting for one" >&2
			said=true
		fi
		sleep 5
	done
	exit 0
fi

profile=${FANGUARD_PROFILE:-}
msg="\"$comm\" (pid $pid, uid $uid_of) wants to $op:

    $path

Program: $exe
Profile: $profile"
title="fanguard: access request"

[ "${FANGUARD_APPROVAL:-}" = dongle ] || {
	echo "fanguard approver: unknown FANGUARD_APPROVAL=${FANGUARD_APPROVAL:-}, denying" >&2
	exit 1
}
msg="$msg

On your fanguard dongle, hold the button down for 2 seconds to allow, with its \"$profile\" key.
If its screen shows a warning, or it has no screen, hold it for 5 seconds.
A short press denies."
if ! desktop; then
	# No screen to show a dialog on: the button still works.
	echo "fanguard: $msg" >&2
	exit 0
fi
# fanguard ends this script, and the dialog with it, once the button has
# answered. Should the dialog be left behind, it goes away by itself.
if ! answer=$(show 'display dialog (item 2 of argv) with title (item 1 of argv) buttons {"Deny"} default button "Deny" with icon caution giving up after 300' \
	"$title" "$msg" 2>/dev/null); then
	echo "fanguard: cannot show a dialog; the button still works. $msg" >&2
	exit 0
fi
case "$answer" in
*"button returned:Deny"*) exit 1 ;;
esac
exit 0 # the dialog gave up: keep waiting for the button
