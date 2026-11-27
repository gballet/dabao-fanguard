#!/bin/sh
# fanguard approver: shows an access request while the dongle's button
# decides, or a warning about paths that fanguard does not protect. It can
# never allow anything: only the dongle can.
#
# stdin : fanguard request (key=value lines, see writeRequest in src/text.zig)
#
# $FANGUARD_PROFILE names the profile that the file belongs to. What the exit
# status means depends on $FANGUARD_APPROVAL, both set by fanguard:
#   dongle  The dongle's button decides: held down for 2 seconds it allows,
#           by signing with its key for that profile; pressed briefly it
#           denies. This dialog only tells the user what is being asked, and
#           offers "Deny" too. exit 0: keep waiting for the button, anything
#           else: deny now. fanguard closes the dialog once the button has
#           answered or the request times out.
#   warning Not a request: fanguard has started, but some of the paths it
#           was given cannot be watched. stdin has "count=N" and one
#           "unwatched=PATH" line for each, whatever their profile:
#           $FANGUARD_PROFILE is empty. The exit status means nothing.
#           fanguard does not wait: this may run until there is a user to
#           tell, and fanguard ends it when fanguard itself stops.

# Started at boot, by the service, fanguard has no desktop of its own to
# pass on. Use the one of the user this runs as, if they are logged in.
if [ -z "${DISPLAY:-}${WAYLAND_DISPLAY:-}" ]; then
	rt=/run/user/$(id -u)
	if [ -d "$rt" ]; then
		export XDG_RUNTIME_DIR="${XDG_RUNTIME_DIR:-$rt}"
		for s in "$rt"/wayland-[0-9]*; do
			[ -S "$s" ] && { export WAYLAND_DISPLAY="${s##*/}"; break; }
		done
		[ -n "${XAUTHORITY:-}" ] || [ ! -f "$rt/gdm/Xauthority" ] || export XAUTHORITY="$rt/gdm/Xauthority"
	fi
	[ ! -S /tmp/.X11-unix/X0 ] || export DISPLAY=:0
fi

op= path= pid= uid= comm= exe= count= unwatched=
while IFS='=' read -r k v; do
	case "$k" in
	op) op=$v ;;
	path) path=$v ;;
	pid) pid=$v ;;
	uid) uid=$v ;;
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
	body=$(printf '%s\n' "$msg" | sed 's/&/\&amp;/g; s/</\&lt;/g; s/>/\&gt;/g')

	# A notification goes to the user's desktop session over its message
	# bus, where systemd puts it. That takes no display, so it also works
	# for a fanguard started at boot, once the user has logged in.
	notify() {
		command -v notify-send >/dev/null 2>&1 &&
			DBUS_SESSION_BUS_ADDRESS="${DBUS_SESSION_BUS_ADDRESS:-unix:path=/run/user/$(id -u)/bus}" \
				notify-send --urgency=critical --app-name=fanguard "$title" "$body" 2>/dev/null
	}
	dialog() {
		[ -n "${DISPLAY:-}${WAYLAND_DISPLAY:-}" ] || return 1
		if command -v zenity >/dev/null 2>&1; then
			zenity --warning --no-markup --title="$title" --text="$msg"
		elif command -v kdialog >/dev/null 2>&1; then
			kdialog --title "$title" --sorry "$msg"
		else
			return 1
		fi
	}
	if notify || dialog; then
		exit 0
	fi
	if ! command -v notify-send >/dev/null 2>&1; then
		echo "fanguard: cannot show the user this warning: that takes notify-send" >&2
		exit 0
	fi
	# Nobody is logged in yet, or their desktop is not up: try again until
	# the notification is taken.
	echo "fanguard: no desktop session to show the warning in yet, waiting for one" >&2
	until notify; do
		sleep 5
	done
	exit 0
fi

profile=${FANGUARD_PROFILE:-}
msg="\"$comm\" (pid $pid, uid $uid) wants to $op:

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
A short press denies."
if [ -z "${DISPLAY:-}${WAYLAND_DISPLAY:-}" ]; then
	# No screen to show a dialog on: the button still works.
	echo "fanguard: $msg" >&2
	exit 0
elif command -v zenity >/dev/null 2>&1; then
	zenity --info --no-markup --title="$title" --text="$msg" --ok-label="Deny"
elif command -v kdialog >/dev/null 2>&1; then
	kdialog --title "$title" --ok-label "Deny" --msgbox "$msg"
else
	echo "fanguard: $msg" >&2
	exit 0
fi
exit 1 # "Deny" clicked, or the dialog closed
