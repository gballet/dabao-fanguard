#!/bin/sh
# fanguard approver: shows an access request in a dialog.
#
# stdin : fanguard request (key=value lines, see writeRequest in src/text.zig)
#
# What the exit status means depends on $FANGUARD_APPROVAL, set by fanguard:
#   dialog  Continue/Deny dialog. exit 0: allow, anything else: deny.
#   dongle  The dongle's button allows; this dialog only tells the user what
#           is being asked, and offers "Deny". exit 0: keep waiting for the
#           button, anything else: deny now. fanguard closes the dialog once
#           the button is pressed or the request times out.

op= path= pid= uid= comm= exe=
while IFS='=' read -r k v; do
	case "$k" in
	op) op=$v ;;
	path) path=$v ;;
	pid) pid=$v ;;
	uid) uid=$v ;;
	comm) comm=$v ;;
	exe) exe=$v ;;
	esac
done

msg="\"$comm\" (pid $pid, uid $uid) wants to $op:

    $path

Program: $exe"
title="fanguard: access request"

if [ "${FANGUARD_APPROVAL:-dialog}" = dongle ]; then
	msg="$msg

Press the button on your fanguard dongle to allow."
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
fi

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
