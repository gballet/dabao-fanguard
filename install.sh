#!/bin/sh
# Installs dabao-fanguard as a systemd service that starts at boot, before
# anyone can log in. Build it first, as yourself:
#
#   zig build -Drelease
#   sudo ./install.sh --user "$USER" ~/.ssh/id_ed25519
#
# It installs the daemon in /usr/local/bin, the dialog approver in
# /usr/local/lib/fanguard and the service in /etc/systemd/system. The paths
# given are written to /etc/fanguard/protected.json, unless that file is
# already there: then it is kept as it is, and no path may be given.
#
# With --dongle it also installs the dongle's udev rule, has the service use
# /dev/fanguard-dongle, and enrols every profile of the configuration that
# has no key yet (a press of the button each).
#
#   sudo ./install.sh --uninstall
#
# removes all of it but /etc/fanguard, which holds the configuration and the
# dongle's public keys.

set -eu

NAME=dabao-fanguard
BIN=/usr/local/bin/$NAME
LIBDIR=/usr/local/lib/fanguard
APPROVER=$LIBDIR/approve-dialog.sh
ETC=/etc/fanguard
CONFIG=$ETC/protected.json
UNIT=/etc/systemd/system/$NAME.service
RULES=/etc/udev/rules.d/70-fanguard-dongle.rules
DONGLE=/dev/fanguard-dongle
SRC=$(cd "$(dirname "$0")" && pwd)
BUILT=${FANGUARD_BIN:-$SRC/zig-out/bin/$NAME}

usage() {
	cat <<EOF
usage: sudo $0 --user USER [--dongle] [PATH...]
       sudo $0 --uninstall

  --user USER   the user who is asked to approve, on their desktop
  --dongle      approve with the fanguard dongle's button
  PATH          a file or folder to protect, written to $CONFIG
                (only when that file does not exist yet)
EOF
}

die() {
	echo "install.sh: $*" >&2
	exit 1
}

user='' dongle=false uninstall=false
while [ $# -gt 0 ]; do
	case "$1" in
	--user) [ $# -ge 2 ] || die "--user needs a value"; user=$2; shift 2 ;;
	--user=*) user=${1#--user=}; shift ;;
	--dongle) dongle=true; shift ;;
	--uninstall) uninstall=true; shift ;;
	-h | --help) usage; exit 0 ;;
	--) shift; break ;;
	-*) usage >&2; exit 2 ;;
	*) break ;;
	esac
done

[ "$(id -u)" -eq 0 ] || die "run as root: sudo $0 ..."
[ "$(uname -s)" = Linux ] || die "fanguard runs on Linux only"
[ -d /run/systemd/system ] || die "this system does not run systemd; start $NAME some other way (see README.md)"

if $uninstall; then
	if [ -n "$user" ] || [ $# -gt 0 ] || $dongle; then
		die "--uninstall takes no other option or PATH"
	fi
	systemctl disable --now "$NAME.service" 2>/dev/null || true
	rm -f "$UNIT" "$BIN" "$APPROVER" "$RULES"
	rmdir "$LIBDIR" 2>/dev/null || true
	systemctl daemon-reload
	if command -v udevadm >/dev/null 2>&1; then
		udevadm control --reload || true
	fi
	echo "fanguard is uninstalled: nothing is protected any more."
	echo "$ETC (the configuration and the dongle's public keys) is still there; remove it by hand if you no longer need it."
	exit 0
fi

# ----------------------------------------------------- check, then install

[ -n "$user" ] || { usage >&2; exit 2; }
# The name ends up on the service's command line: keep it to what useradd
# itself allows by default, so it cannot carry anything else.
case "$user" in
'' | -* | *[!a-z0-9_.-]*) die "not a user name fanguard can use: $user" ;;
esac
id "$user" >/dev/null 2>&1 || die "no such user: $user"

[ -x "$BUILT" ] || die "$BUILT not found: build it first, as yourself (not root): zig build -Drelease"

if [ -e "$CONFIG" ]; then
	[ $# -eq 0 ] || die "$CONFIG already exists: add the paths to it by hand, then run this again without PATH"
else
	[ $# -gt 0 ] || die "give the files or folders to protect, e.g. sudo $0 --user $user /home/$user/.ssh/id_ed25519"
	for p in "$@"; do
		case "$p" in
		/*) ;;
		*) die "not an absolute path: $p" ;;
		esac
		# Written into JSON as it is: leave out what would need escaping.
		case "$p" in
		*[\"\\]* | *[[:cntrl:]]*) die "this path has a quote, a backslash or a control character; list it in $CONFIG by hand: $p" ;;
		esac
		[ -e "$p" ] || echo "install.sh: warning: $p does not exist, so it will not be protected until it does and fanguard restarts" >&2
	done
fi

install -D -o root -g root -m 755 "$BUILT" "$BIN"
install -D -o root -g root -m 755 "$SRC/approver.sh" "$APPROVER"
install -d -o root -g root -m 755 "$ETC"

if [ ! -e "$CONFIG" ]; then
	tmp=$(mktemp "$ETC/.protected.json.XXXXXX")
	{
		printf '{\n  "profiles": {\n    "personal": { "paths": ['
		sep=
		for p in "$@"; do
			printf '%s\n      "%s"' "$sep" "$p"
			sep=,
		done
		printf '\n    ] }\n  }\n}\n'
	} >"$tmp"
	chmod 644 "$tmp"
	mv "$tmp" "$CONFIG"
	echo "wrote $CONFIG"
fi

# Reads the configuration as the service will: it stops here if fanguard
# would not accept it.
profiles=$("$BIN" --list-profiles) || die "fix $CONFIG, then run this again"

missing=
if $dongle; then
	install -D -o root -g root -m 644 "$SRC/dongle/70-fanguard-dongle.rules" "$RULES"
	udevadm control --reload
	udevadm trigger --subsystem-match=tty --action=add
	udevadm settle || true
	for p in $profiles; do
		[ -e "$ETC/$p.pub" ] && continue
		if [ -e "$DONGLE" ]; then
			echo "Enrolling profile \"$p\": press the dongle's button."
			"$BIN" --dongle "$DONGLE" --enroll "$p" || missing="$missing $p"
		else
			missing="$missing $p"
		fi
	done
fi

{
	echo "[Unit]"
	echo "Description=fanguard: asks for approval before protected files are opened"
	echo "Documentation=https://github.com/gballet/dabao-fanguard"
	echo "# Protection starts before anyone can log in."
	echo "Before=systemd-user-sessions.service"
	echo
	echo "[Service]"
	if $dongle; then
		echo "ExecStart=$BIN --user $user --dongle $DONGLE"
	else
		echo "ExecStart=$BIN --user $user"
	fi
	echo "Restart=on-failure"
	echo "RestartSec=2"
	echo
	echo "[Install]"
	echo "WantedBy=multi-user.target"
} >"$UNIT"
chmod 644 "$UNIT"
systemctl daemon-reload
systemctl enable "$NAME.service" >/dev/null

if [ -n "$missing" ]; then
	echo
	echo "Not started yet: these profiles have no dongle key:$missing"
	echo "Plug the dongle in, then for each:"
	for p in $missing; do
		echo "  sudo $BIN --dongle $DONGLE --enroll $p"
	done
	echo "and: sudo systemctl start $NAME"
	exit 0
fi

systemctl restart "$NAME.service"
sleep 1
if systemctl is-active --quiet "$NAME.service"; then
	echo
	echo "fanguard is running, and starts at every boot. It protects the paths in $CONFIG."
	echo "Log: journalctl -u $NAME"
	echo "After editing $CONFIG: sudo systemctl restart $NAME"
else
	echo "fanguard did not start; its log:" >&2
	journalctl -u "$NAME" -n 20 --no-pager >&2 || true
	exit 1
fi
