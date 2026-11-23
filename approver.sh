#!/bin/sh
# fanguard approver: Continue/Deny dialog.
#
# stdin : fanguard request (key=value lines, see writeRequest in src/text.zig)
# exit 0: allow   anything else: deny
#
# To use a dongle later, replace this with a program that sends the request
# to the device and prints the device's signature on stdout.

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

if command -v zenity >/dev/null 2>&1; then
	exec zenity --question --no-markup --default-cancel \
		--title="fanguard: access request" --text="$msg" \
		--ok-label="Continue" --cancel-label="Deny"
elif command -v kdialog >/dev/null 2>&1; then
	exec kdialog --title "fanguard: access request" \
		--yes-label "Continue" --no-label "Deny" --yesno "$msg"
fi

echo "fanguard approver: no zenity or kdialog found, denying" >&2
exit 1
