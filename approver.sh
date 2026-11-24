#!/bin/sh
# fanguard approver: shows what fanguard asks for in a dialog, or a warning
# about paths that fanguard does not protect.
#
# stdin : fanguard request (key=value lines, see writeRequest in src/text.zig);
#         empty in "switch" mode
#
# $FANGUARD_PROFILE names the profile concerned. What is shown, and what the
# exit status means, depends on $FANGUARD_APPROVAL, both set by fanguard:
#   dialog    Continue/Deny dialog. exit 0: allow, anything else: deny.
#   dongle    The dongle's button allows; this dialog only tells the user what
#             is being asked, and offers "Deny". exit 0: keep waiting for the
#             button, anything else: deny now. fanguard closes the dialog once
#             the button is pressed or the request times out.
#   switch    Activating $FANGUARD_PROFILE on the dongle takes holding its
#             button; this dialog says so, and offers "Cancel". Exit status
#             as for "dongle".
#   inactive  The request was denied because its profile is not the active
#             one. A notice only: nobody waits for it or reads its status.
#   warning   Not a request: fanguard has started, but some of the paths it
#             was given cannot be watched. stdin has "count=N" and one
#             "unwatched=PATH" line for each, whatever their profile:
#             $FANGUARD_PROFILE is empty. The exit status means nothing.
#             fanguard does not wait: this may run until there is a user to
#             tell, and fanguard ends it when fanguard itself stops.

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

mode=${FANGUARD_APPROVAL:-dialog}
profile=${FANGUARD_PROFILE:-}

if [ "$mode" = warning ]; then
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

title="fanguard: access request"
msg="\"$comm\" (pid $pid, uid $uid) wants to $op:

    $path

Program: $exe
Profile: $profile"
no_label=Deny

case "$mode" in
dongle)
	msg="$msg

Press the button on your fanguard dongle to allow."
	;;
switch)
	title="fanguard: profile switch"
	msg="Profile \"$profile\" is about to be activated: after that, a press of
the dongle's button allows access to its files, and to no others.

Hold the button on your fanguard dongle for 2 seconds to go ahead.

If you did not ask for this, something on this computer did."
	no_label=Cancel
	;;
inactive)
	title="fanguard: access denied"
	msg="DENIED: $msg

Profile \"$profile\" is not the active one on your fanguard dongle.
If this was you, switch with:  fanguard --switch $profile
If it was not, something on this computer is after these files."
	;;
esac

have_display() { [ -n "${DISPLAY:-}${WAYLAND_DISPLAY:-}" ]; }

case "$mode" in
dongle | switch)
	if ! have_display; then
		# No screen to show a dialog on: the button still works.
		echo "fanguard: $msg" >&2
		exit 0
	elif command -v zenity >/dev/null 2>&1; then
		zenity --info --no-markup --title="$title" --text="$msg" --ok-label="$no_label"
	elif command -v kdialog >/dev/null 2>&1; then
		kdialog --title "$title" --ok-label "$no_label" --msgbox "$msg"
	else
		echo "fanguard: $msg" >&2
		exit 0
	fi
	exit 1 # the button in the dialog was clicked, or the dialog closed
	;;
inactive)
	if have_display && command -v zenity >/dev/null 2>&1; then
		exec zenity --warning --no-markup --timeout=30 --title="$title" --text="$msg"
	elif have_display && command -v kdialog >/dev/null 2>&1; then
		exec kdialog --title "$title" --sorry "$msg"
	fi
	echo "fanguard: $msg" >&2
	exit 0
	;;
esac

if command -v zenity >/dev/null 2>&1; then
	exec zenity --question --no-markup --default-cancel \
		--title="$title" --text="$msg" \
		--ok-label="Continue" --cancel-label="Deny"
elif command -v kdialog >/dev/null 2>&1; then
	exec kdialog --title "$title" \
		--yes-label "Continue" --no-label "Deny" --yesno "$msg"
fi

echo "fanguard approver: no zenity or kdialog found, denying" >&2
exit 1
