#!/bin/sh
# Installs dabao-fanguard as a service that starts at boot, before anyone can
# log in: a systemd service on Linux, a launchd daemon on macOS.
#
#   sudo ./install.sh ~/.ssh/id_ed25519
#
# It first builds fanguard from this checkout (zig build -Drelease), as the
# user who owns the checkout rather than as root. FANGUARD_BIN=FILE installs
# FILE instead, without building.
#
# On Linux it installs the daemon in /usr/local/sbin, the dialog approver in
# /usr/local/lib/fanguard and the service in /etc/systemd/system; on macOS,
# the daemon and the approver in /Library/Fanguard and the service in
# /Library/LaunchDaemons. The paths given are written to
# /etc/fanguard/protected.json, unless that file is already there: then it is
# kept as it is, and no path may be given.
#
# --user defaults to the user who ran sudo. With no path, no configuration
# yet and a terminal, it asks whose desktop shows the requests (that same
# default filled in), looks in their home for files known to hold secrets
# (SSH and GnuPG private keys, tokens, wallets) and lets you tick the ones to
# protect.
#
# On Linux it also installs the dongle's udev rule and has the service use
# /dev/fanguard-dongle (only the dongle can approve). On macOS the dongle is
# the USB serial device that is plugged in, /dev/cu.usbmodem*, or the one
# given with --dongle; and the daemon is signed, ad hoc, with the entitlement
# of an Endpoint Security client, which macOS accepts with System Integrity
# Protection off (see "macOS" in README.md). Either way, it enrols
# every profile of the configuration that has no key yet (the button held down
# for 2 seconds each).
#
#   sudo ./install.sh --uninstall
#
# removes all of it but /etc/fanguard, which holds the configuration and the
# dongle's public keys.

set -eu

NAME=dabao-fanguard
OS=$(uname -s)
ETC=/etc/fanguard
CONFIG=$ETC/protected.json
if [ "$OS" = Darwin ]; then
	# Not under /usr/local, which on a Mac is often the user's to write:
	# fanguard does not run from where others can change it.
	LIBDIR=/Library/Fanguard
	BIN=$LIBDIR/$NAME
	LABEL=com.github.gballet.$NAME
	UNIT=/Library/LaunchDaemons/$LABEL.plist
	LOG=/var/log/$NAME.log
	DONGLE= # the USB serial device plugged in, or --dongle: see macos_dongle
else
	BIN=/usr/local/sbin/$NAME
	LIBDIR=/usr/local/lib/fanguard
	UNIT=/etc/systemd/system/$NAME.service
	RULES=/etc/udev/rules.d/70-fanguard-dongle.rules
	DONGLE=/dev/fanguard-dongle
fi
APPROVER=$LIBDIR/approve-dialog.sh
SRC=$(cd "$(dirname "$0")" && pwd)
TAB=$(printf '\t')
BUILT=${FANGUARD_BIN:-$SRC/zig-out/bin/$NAME}

usage() {
	cat <<EOF
usage: sudo $0 [--user USER] [--dongle DEV] [PATH...]
       sudo $0 --uninstall

  --user USER   the user who sees the requests, on their desktop
                (default: the user who ran sudo); the dongle approves
  --dongle DEV  macOS: the dongle's serial device, when it is not the only
                /dev/cu.usbmodem* plugged in
  PATH          a file or folder to protect, written to $CONFIG
                (only when that file does not exist yet); with none, the
                installer looks for secrets in USER's home and asks
EOF
}

die() {
	echo "install.sh: $*" >&2
	exit 1
}

# ------------------------------------------------- Linux or macOS

# The user who owns FILE.
owner_of() { # FILE
	if [ "$OS" = Darwin ]; then
		stat -f %Su "$1"
	else
		stat -c %U "$1"
	fi
}

# USER's home folder; nothing if there is none on record.
home_of() { # USER
	if [ "$OS" = Darwin ]; then
		dscl . -read "/Users/$1" NFSHomeDirectory 2>/dev/null | sed -n 's/^NFSHomeDirectory: //p'
	else
		h=$(getent passwd "$1" 2>/dev/null | cut -d: -f6) || h=
		[ -n "$h" ] || h=$(awk -F: -v u="$1" '$1 == u { print $6 }' /etc/passwd)
		printf '%s\n' "$h"
	fi
}

# Copies FILE to DEST with MODE, as root's, making the folder for it.
put() { # MODE FILE DEST
	if [ "$OS" = Darwin ]; then
		install -d -o 0 -g 0 -m 755 "$(dirname "$3")"
		install -o 0 -g 0 -m "$1" "$2" "$3"
	else
		install -D -o root -g root -m "$1" "$2" "$3"
	fi
}

# ------------------------------------------------- find secrets to protect
#
# Only known names are looked for. Contents are read only to tell a private
# SSH key from anything else in ~/.ssh, and whether a config file such as
# ~/.npmrc holds a token at all.

# Prints "STATE<TAB>FILE<TAB>REASON" if FILE is a regular file (not a link)
# that can be written to the configuration. STATE is on (ticked) or off.
found() { # STATE FILE REASON
	if [ -f "$2" ] && [ ! -L "$2" ]; then
		case "$2" in
		*[\"\\]* | *[[:cntrl:]]*) ;;
		*) printf '%s\t%s\t%s\n' "$1" "$2" "$3" ;;
		esac
	fi
	return 0
}

# Whether FILE has a line matching the extended regular expression RE.
holds() { # RE FILE
	[ -f "$2" ] && [ ! -L "$2" ] && grep -Eq -- "$1" "$2" 2>/dev/null
}

# Lists the files in HOME that look like secrets. Key files are ticked;
# files that are mostly settings, read by every run of their tool, are not.
# Folders are never offered: every file opened in a watched folder needs an
# approval. Neither are authorized_keys (it would block ssh logins),
# known_hosts, config or public keys.
scan() { # HOME
	h=$1
	for f in "$h"/.ssh/*; do
		case "${f##*/}" in
		*.pub | authorized_keys* | known_hosts* | config) continue ;;
		esac
		if [ -f "$f" ] && [ ! -L "$f" ] &&
			head -n 1 "$f" 2>/dev/null | grep -q -- '-----BEGIN .*PRIVATE KEY-----'; then
			found on "$f" "SSH private key"
		fi
	done
	for f in "$h"/.gnupg/private-keys-v1.d/*.key; do
		found on "$f" "GnuPG private key"
	done
	found on "$h/.gnupg/secring.gpg" "GnuPG private keys (GnuPG 1)"
	if holds 'oauth_token:' "$h/.config/gh/hosts.yml"; then
		found on "$h/.config/gh/hosts.yml" "GitHub CLI token"
	fi
	found on "$h/.git-credentials" "Git passwords and tokens"
	found on "$h/.netrc" "Logins for curl, git and ftp"
	found on "$h/.aws/credentials" "AWS access keys"
	g=$h/.config/gcloud
	found on "$g/credentials.db" "Google Cloud credentials"
	found on "$g/access_tokens.db" "Google Cloud access tokens"
	found on "$g/application_default_credentials.json" "Google Cloud credentials"
	found off "$h/.kube/config" "Kubernetes credentials"
	if holds '"auth"[[:space:]]*:' "$h/.docker/config.json"; then
		found off "$h/.docker/config.json" "Docker registry logins"
	fi
	if holds '(_authToken|_auth|_password)[[:space:]]*=' "$h/.npmrc"; then
		found off "$h/.npmrc" "npm token"
	fi
	if holds '^[[:space:]]*password[[:space:]]*[:=]' "$h/.pypirc"; then
		found on "$h/.pypirc" "PyPI password"
	fi
	for f in "$h"/.ethereum/keystore/* "$h"/.ethereum/*/keystore/* "$h"/.foundry/keystores/* \
		"$h"/Library/Ethereum/keystore/* "$h"/Library/Ethereum/*/keystore/*; do
		found on "$f" "Ethereum keystore"
	done
	for f in "$h"/.bitcoin/wallet.dat "$h"/.bitcoin/wallets/*/wallet.dat "$h"/.bitcoin/*/wallets/*/wallet.dat \
		"$h/Library/Application Support/Bitcoin"/wallet.dat \
		"$h/Library/Application Support/Bitcoin"/wallets/*/wallet.dat; do
		found on "$f" "Bitcoin wallet"
	done
	for f in "$h"/.electrum/wallets/*; do
		found on "$f" "Electrum wallet"
	done
	found on "$h/.config/solana/id.json" "Solana keypair"
}

# FILE with HOME shown as ~.
short() { # HOME FILE
	case "$2" in
	"$1"/*) printf '~%s' "${2#"$1"}" ;;
	*) printf '%s' "$2" ;;
	esac
}

# Lets the user tick the files of LIST to protect, in whiptail or dialog;
# writes the chosen ones to OUT, one a line.
pick_dialog() { # TOOL LIST HOME OUT
	tool=$1 list=$2 home=$3 out=$4
	set --
	n=0 wt=0 wr=0
	while IFS="$TAB" read -r state path reason; do
		s=$(short "$home" "$path")
		set -- "$@" "$s" "$reason" "$state"
		n=$((n + 1))
		[ "${#s}" -le "$wt" ] || wt=${#s}
		[ "${#reason}" -le "$wr" ] || wr=${#reason}
	done <"$list"
	cols=$(tput cols 2>/dev/null) || cols=80
	rows=$(tput lines 2>/dev/null) || rows=24
	w=$((wt + wr + 16))
	[ "$w" -ge 64 ] || w=64
	[ "$w" -le $((cols - 4)) ] || w=$((cols - 4))
	lh=$n
	[ "$lh" -le $((rows - 14)) ] || lh=$((rows - 14))
	[ "$lh" -ge 1 ] || lh=1
	"$tool" --title "fanguard: files to protect" --separate-output --checklist \
		"These files in $home look like secrets. fanguard will ask for the dongle's button each time a program opens a ticked one.

Space ticks or unticks, Enter accepts." \
		$((lh + 11)) "$w" "$lh" "$@" 2>"$out.tags" || die "cancelled: nothing installed"
	while IFS= read -r s; do
		case "$s" in
		"~"*) printf '%s%s\n' "$home" "${s#"~"}" ;;
		?*) printf '%s\n' "$s" ;;
		esac
	done <"$out.tags" >"$out"
}

# The same with a numbered list on the terminal.
pick_plain() { # LIST HOME OUT
	list=$1 home=$2 out=$3
	echo "These files in $home look like secrets. fanguard will ask for the"
	echo "dongle's button each time a program opens one you choose:"
	echo
	n=0 ticked=
	while IFS="$TAB" read -r state path reason; do
		n=$((n + 1))
		mark=' '
		if [ "$state" = on ]; then
			mark=x ticked="$ticked $n"
		fi
		printf '  %2d [%s] %-40s %s\n' "$n" "$mark" "$(short "$home" "$path")" "$reason"
	done <"$list"
	echo
	while :; do
		printf 'Enter protects the ticked ones [x]; or type the numbers to protect\n(e.g. "1 3"), "all" or "none": '
		read -r ans || die "no answer: nothing installed"
		case "$ans" in
		'') nums=$ticked ;;
		all) nums=$(awk -v n="$n" 'BEGIN { for (i = 1; i <= n; i++) print i }') ;;
		none) nums= ;;
		*) nums=$(printf '%s' "$ans" | tr ',' ' ') ;;
		esac
		bad=
		for k in $nums; do
			case "$k" in
			*[!0-9]*) bad=$k ;;
			*) [ "$k" -ge 1 ] && [ "$k" -le "$n" ] || bad=$k ;;
			esac
		done
		[ -z "$bad" ] && break
		echo "not a number from 1 to $n: $bad"
	done
	awk -v nums="$nums" '
		BEGIN { k = split(nums, a); for (i = 1; i <= k; i++) want[a[i] + 0] = 1 }
		want[NR]' "$list" | cut -f 2 >"$out"
}

# Asks whether to protect the files in CHOSEN, with approvals going to USER.
confirm() { # TOOL CHOSEN HOME USER
	tool=$1 chosen=$2 home=$3
	n=$(wc -l <"$chosen" | tr -d ' ')
	files=$(while IFS= read -r p; do printf '  %s\n' "$(short "$home" "$p")"; done <"$chosen")
	if [ "$n" -eq 1 ]; then
		head="Protect this file:" q="Write it"
	else
		head="Protect these $n files:" q="Write them"
	fi
	q="Requests are shown to $4; the dongle's button approves them.
$q to $CONFIG and install fanguard?"
	if [ "$tool" = plain ]; then
		printf '\n%s\n%s\n%s [Y/n] ' "$head" "$files" "$q"
		read -r ans || die "no answer: nothing installed"
		case "$ans" in
		'' | [Yy]*) ;;
		*) die "nothing installed" ;;
		esac
	else
		# As tall as the list needs, within the terminal; whiptail scrolls
		# the text when it is taller than that (dialog always does).
		rows=$(tput lines 2>/dev/null) || rows=24
		cols=$(tput cols 2>/dev/null) || cols=80
		h=$((n + 11))
		[ "$h" -le $((rows - 2)) ] || h=$((rows - 2))
		w=76
		[ "$w" -le $((cols - 4)) ] || w=$((cols - 4))
		scroll=
		[ "$tool" != whiptail ] || [ $((n + 11)) -le "$h" ] || scroll=--scrolltext
		# shellcheck disable=SC2086 # $scroll is one word or none
		"$tool" --title "fanguard: files to protect" $scroll --yesno "$head
$files

$q" "$h" "$w" || die "nothing installed"
	fi
}

# ------------------------------------------------------ who approves

# Prints why NAME cannot be the approving user, or nothing if it can. The
# name ends up on the service's command line: keep it to what useradd itself
# allows by default, so it cannot carry anything else.
user_problem() { # NAME
	case "$1" in
	'') echo "give a user name" ;;
	-* | *[!a-z0-9_.-]*) echo "not a user name fanguard can use: $1" ;;
	*[!0-9]*) id "$1" >/dev/null 2>&1 || echo "no such user: $1" ;;
	*) echo "a user name, not a number: $1" ;;
	esac
}

# The user who ran sudo, if fanguard can use that name and it is not root.
sudo_user() {
	u=${SUDO_USER:-}
	if [ -n "$u" ] && [ "$u" != root ] && [ -z "$(user_problem "$u")" ]; then
		printf '%s' "$u"
	fi
}

# ------------------------------------------------------------------ build
#
# As root, the build would leave files in the checkout that its owner cannot
# remove, and run the whole toolchain as root: it runs as the owner instead.

# Prints where OWNER finds zig. sudo resets PATH, so if root's PATH has no
# zig, OWNER's login shell is asked.
find_zig() { # OWNER
	if command -v zig 2>/dev/null; then
		return 0
	fi
	if [ "$1" != root ]; then
		if [ "$OS" = Darwin ]; then
			su -l "$1" -c 'command -v zig' 2>/dev/null </dev/null | tail -n 1
		else
			runuser -l "$1" -c 'command -v zig' 2>/dev/null </dev/null | tail -n 1
		fi
	fi
}

build() {
	owner=$(owner_of "$SRC/build.zig") || die "$SRC/build.zig not found: run the install.sh of a fanguard checkout"
	zig=$(find_zig "$owner")
	case "$zig" in
	/*) [ -x "$zig" ] || zig= ;;
	*) zig= ;;
	esac
	if [ -z "$zig" ] || [ "$owner" = UNKNOWN ]; then
		[ -x "$BUILT" ] || die "zig not found, and fanguard is not built: build it as yourself (zig build -Drelease), then run this again"
		echo "install.sh: warning: zig not found, so $BUILT is installed as it was last built" >&2
		return 0
	fi
	echo "Building fanguard as $owner: zig build -Drelease"
	if [ "$owner" = root ]; then
		# zig keeps its cache in HOME, which a service, for one, has not set.
		home=${HOME:-$(home_of root)}
		(cd "$SRC" && HOME=$home "$zig" build -Drelease) || die "the build failed"
	elif [ "$OS" = Darwin ]; then
		(cd "$SRC" && sudo -H -u "$owner" "$zig" build -Drelease) || die "the build failed"
	else
		# runuser sets HOME to the owner's, where zig keeps its cache.
		(cd "$SRC" && runuser -u "$owner" -- "$zig" build -Drelease) || die "the build failed"
	fi
	[ -x "$BUILT" ] || die "the build did not write $BUILT"
}

# Prints "NAME<TAB>HOME" for each account that looks like a person's: uid
# 1000 or more (501 on macOS), a login shell and a home folder.
accounts() {
	if [ "$OS" = Darwin ]; then
		dscl . -list /Users UniqueID | awk '$2 >= 501 && $2 < 65534 { print $1 }' |
			while read -r name; do
				printf '%s\t%s\n' "$name" "$(home_of "$name")"
			done
	else
		{ getent passwd 2>/dev/null || cat /etc/passwd; } |
			awk -F: '$3 >= 1000 && $3 < 65534 && $7 !~ /(nologin|false)$/ { print $1 "\t" $6 }'
	fi |
		while IFS="$TAB" read -r name dir; do
			if [ -d "$dir" ] && [ -z "$(user_problem "$name")" ]; then
				printf '%s\t%s\n' "$name" "$dir"
			fi
		done
}

# Asks which user sees the requests, offering DEFAULT; sets user.
ask_user() { # TOOL DEFAULT
	tool=$1 default=$2
	q="Who sees the requests? fanguard shows this user what is asked for before a protected file is opened (only the dongle's button approves), and looks for secrets in their home."
	accounts >"$work/accounts"
	while :; do
		if [ "$tool" = plain ]; then
			echo "$q"
			if [ -n "$default" ]; then
				printf 'User [%s]: ' "$default"
			else
				n=0
				while IFS="$TAB" read -r name dir; do
					n=$((n + 1))
					printf '  %2d %-16s %s\n' "$n" "$name" "$dir"
				done <"$work/accounts"
				printf 'Number or user name: '
			fi
			read -r ans || die "no answer: nothing installed"
			if [ -z "$ans" ]; then
				ans=$default
			elif [ -z "$default" ]; then
				case "$ans" in
				*[!0-9]*) ;;
				*)
					name=$(sed -n "${ans}p" "$work/accounts" | cut -f 1)
					[ -z "$name" ] || ans=$name
					;;
				esac
			fi
		else
			if [ -z "$default" ] && [ -s "$work/accounts" ]; then
				set --
				while IFS="$TAB" read -r name dir; do
					set -- "$@" "$name" "$dir"
				done <"$work/accounts"
				n=$(($# / 2))
				[ "$n" -le 10 ] || n=10
				"$tool" --title "fanguard: whose desktop" --menu "$q" $((n + 10)) 70 $((n + 1)) \
					"$@" "(other)" "type a user name" 2>"$work/ans" || die "cancelled: nothing installed"
				ans=$(cat "$work/ans")
			else
				ans='(other)'
			fi
			if [ "$ans" = "(other)" ]; then
				"$tool" --title "fanguard: whose desktop" --inputbox "$q" 10 70 "$default" \
					2>"$work/ans" || die "cancelled: nothing installed"
				ans=$(cat "$work/ans")
			fi
		fi
		problem=$(user_problem "$ans")
		[ -n "$problem" ] || break
		if [ "$tool" = plain ]; then
			echo "$problem"
		else
			"$tool" --title "fanguard: whose desktop" --msgbox "$problem" 8 70 || true
		fi
	done
	user=$ans
}

# Asks who sees the requests, finds secrets in their home and lets the user choose;
# sets user, and leaves the chosen files in $work/chosen, one a line.
interact() { # DEFAULT-USER
	work=$(mktemp -d)
	trap 'rm -rf "$work"' EXIT
	trap 'exit 1' HUP INT TERM
	tool=plain
	if [ -t 1 ] && [ "${TERM:-dumb}" != dumb ]; then
		if command -v whiptail >/dev/null 2>&1; then
			tool=whiptail
		elif command -v dialog >/dev/null 2>&1; then
			tool=dialog
		fi
	fi
	ask_user "$tool" "$1"
	home=$(home_of "$user")
	if [ -z "$home" ] || [ ! -d "$home" ]; then
		die "$user has no home folder to look in; give the files or folders to protect"
	fi
	scan "$home" >"$work/list"
	[ -s "$work/list" ] || die "found no known secret files in $home; give the files or folders to protect, e.g. sudo $0 --user $user $home/.ssh/id_ed25519"
	if [ "$tool" = plain ]; then
		pick_plain "$work/list" "$home" "$work/chosen"
	else
		pick_dialog "$tool" "$work/list" "$home" "$work/chosen"
	fi
	[ -s "$work/chosen" ] || die "nothing chosen: nothing installed"
	confirm "$tool" "$work/chosen" "$home" "$user"
}

# ------------------------------------------------------------------ macOS

# Sets DONGLE: the device given with --dongle, or the USB serial device that
# is plugged in. macOS names those after their serial number, or after the
# port they are in.
macos_dongle() { # DEV
	if [ -n "$1" ]; then
		case "$1" in
		/dev/*[!A-Za-z0-9._/-]*) die "--dongle: not a device name fanguard can use: $1" ;;
		/dev/?*) ;;
		*) die "--dongle: not a device in /dev: $1" ;;
		esac
		DONGLE=$1
		return 0
	fi
	set -- /dev/cu.usbmodem*
	if [ $# -gt 1 ]; then
		die "several USB serial devices are plugged in ($*): say which one is the dongle with --dongle DEV"
	fi
	[ -e "$1" ] || die "the dongle is not plugged in: plug it in, or name its device with --dongle DEV, then run this again"
	DONGLE=$1
}

# The daemon is an Endpoint Security client, and macOS runs one only if its
# signature carries the entitlement for it. Apple grants that to a developer,
# for an app bundle with a provisioning profile. Signed without (ad hoc), as
# here, macOS accepts it only with System Integrity Protection off, and
# otherwise kills the daemon as it starts: so nothing is installed then.
macos_can_sign() {
	case "$(csrutil status 2>/dev/null)" in
	*disabled*) ;;
	*) die "System Integrity Protection is on: macOS does not run fanguard as this installer signs it. Turn it off first (csrutil disable, from Recovery); see \"macOS\" in README.md" ;;
	esac
}

macos_sign() {
	codesign --force --sign - --entitlements "$SRC/macos/fanguard.entitlements" "$BIN" ||
		die "cannot sign $BIN"
}

# Writes the launchd daemon, and starts it unless a profile has no key yet.
macos_service() { # MISSING-PROFILES
	{
		printf '%s\n' '<?xml version="1.0" encoding="UTF-8"?>' \
			'<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">' \
			'<plist version="1.0">' \
			'<dict>' \
			'	<key>Label</key>' \
			"	<string>$LABEL</string>" \
			'	<key>ProgramArguments</key>' \
			'	<array>' \
			"		<string>$BIN</string>" \
			'		<string>--user</string>' \
			"		<string>$user</string>" \
			'		<string>--dongle</string>' \
			"		<string>$DONGLE</string>" \
			'	</array>' \
			'	<!-- Protection starts before anyone can log in. -->' \
			'	<key>RunAtLoad</key>' \
			'	<true/>' \
			'	<!-- Started again if it stops for any reason but being told to:' \
			'	     while it is down, nothing is watched. -->' \
			'	<key>KeepAlive</key>' \
			'	<dict>' \
			'		<key>SuccessfulExit</key>' \
			'		<false/>' \
			'	</dict>' \
			'	<!-- Every open of a protected file waits for this daemon. -->' \
			'	<key>ProcessType</key>' \
			'	<string>Interactive</string>' \
			'	<key>StandardErrorPath</key>' \
			"	<string>$LOG</string>" \
			'</dict>' \
			'</plist>'
	} >"$UNIT"
	chmod 644 "$UNIT"
	launchctl bootout "system/$LABEL" 2>/dev/null || true

	if [ -n "$1" ]; then
		echo
		echo "Not started yet: these profiles have no dongle key:$1"
		echo "Plug the dongle in, then for each:"
		for p in $1; do
			echo "  sudo $BIN --dongle $DONGLE --enroll $p"
		done
		echo "and: sudo launchctl bootstrap system $UNIT"
		return 0
	fi

	launchctl bootstrap system "$UNIT" || die "launchd does not take $UNIT"
	sleep 3
	echo
	if launchctl print "system/$LABEL" 2>/dev/null | grep -q 'state = running'; then
		echo "fanguard is running, and starts at every boot. It protects the paths in $CONFIG."
		echo "Log: $LOG"
		echo "After editing $CONFIG: sudo launchctl kickstart -k system/$LABEL"
		return 0
	fi
	echo "fanguard is not running; its log:" >&2
	tail -n 20 "$LOG" >&2 || true
	if tail -n 20 "$LOG" 2>/dev/null | grep -q 'Full Disk Access'; then
		echo >&2
		echo "macOS asks you to let it watch files: in System Settings, Privacy & Security, Full Disk Access, add $BIN (press Cmd-Shift-G in the file dialog to type the path). launchd keeps starting fanguard, so it runs as soon as that is done." >&2
	fi
	return 1
}

user='' dongle='' uninstall=false
while [ $# -gt 0 ]; do
	case "$1" in
	--user) [ $# -ge 2 ] || die "--user needs a value"; user=$2; shift 2 ;;
	--user=*) user=${1#--user=}; shift ;;
	--dongle) [ $# -ge 2 ] || die "--dongle needs a value"; dongle=$2; shift 2 ;;
	--dongle=*) dongle=${1#--dongle=}; shift ;;
	--uninstall) uninstall=true; shift ;;
	-h | --help) usage; exit 0 ;;
	--) shift; break ;;
	-*) usage >&2; exit 2 ;;
	*) break ;;
	esac
done

[ "$(id -u)" -eq 0 ] || die "run as root: sudo $0 ..."
case "$OS" in
Linux)
	[ -d /run/systemd/system ] || die "this system does not run systemd; start $NAME some other way (see README.md)"
	[ -z "$dongle" ] || die "--dongle is for macOS: on Linux the dongle is $DONGLE, named by its udev rule"
	;;
Darwin)
	v=$(sw_vers -productVersion)
	[ "${v%%.*}" -ge 13 ] || die "fanguard needs macOS 13 or later; this is macOS $v"
	;;
*) die "fanguard runs on Linux and on macOS" ;;
esac

if $uninstall; then
	if [ -n "$user" ] || [ -n "$dongle" ] || [ $# -gt 0 ]; then
		die "--uninstall takes no other option or PATH"
	fi
	if [ "$OS" = Darwin ]; then
		launchctl bootout "system/$LABEL" 2>/dev/null || true
		rm -f "$UNIT" "$BIN" "$APPROVER"
		rmdir "$LIBDIR" 2>/dev/null || true
	else
		systemctl disable --now "$NAME.service" 2>/dev/null || true
		rm -f "$UNIT" "$BIN" "$APPROVER" "$RULES"
		rmdir "$LIBDIR" 2>/dev/null || true
		systemctl daemon-reload
		if command -v udevadm >/dev/null 2>&1; then
			udevadm control --reload || true
		fi
	fi
	echo "fanguard is uninstalled: nothing is protected any more."
	echo "$ETC (the configuration and the dongle's public keys) is still there; remove it by hand if you no longer need it."
	exit 0
fi

# ----------------------------------------------------- check, then install

# With no path, no configuration yet and a terminal, the console UI asks for
# the user and the files. Otherwise the user is --user, or whoever ran sudo.
ui=false
if [ ! -e "$CONFIG" ] && [ $# -eq 0 ] && [ -t 0 ]; then
	ui=true
fi
if ! $ui; then
	[ -n "$user" ] || user=$(sudo_user)
	[ -n "$user" ] || { usage >&2; exit 2; }
	problem=$(user_problem "$user")
	[ -z "$problem" ] || die "$problem"
fi
if [ "$OS" = Darwin ]; then
	macos_can_sign
	macos_dongle "$dongle"
fi

if [ -n "${FANGUARD_BIN:-}" ]; then
	[ -x "$BUILT" ] || die "FANGUARD_BIN: $BUILT is not an executable"
else
	build
fi

if [ -e "$CONFIG" ]; then
	[ $# -eq 0 ] || die "$CONFIG already exists: add the paths to it by hand, then run this again without PATH"
else
	if [ $# -eq 0 ]; then
		$ui || die "give the files or folders to protect, e.g. sudo $0 --user $user $(home_of "$user")/.ssh/id_ed25519"
		interact "${user:-$(sudo_user)}"
		while IFS= read -r p; do
			set -- "$@" "$p"
		done <"$work/chosen"
	fi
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

put 755 "$BUILT" "$BIN"
if [ "$OS" = Darwin ]; then
	macos_sign
	put 755 "$SRC/macos/approver.sh" "$APPROVER"
else
	put 755 "$SRC/approver.sh" "$APPROVER"
fi
install -d -o 0 -g 0 -m 755 "$ETC"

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
if [ "$OS" != Darwin ]; then
	put 644 "$SRC/dongle/70-fanguard-dongle.rules" "$RULES"
	udevadm control --reload
	udevadm trigger --subsystem-match=tty --action=add
	udevadm settle || true
fi
for p in $profiles; do
	[ -e "$ETC/$p.pub" ] && continue
	if [ -e "$DONGLE" ]; then
		echo "Enrolling profile \"$p\": hold the dongle's button down for 2 seconds."
		"$BIN" --dongle "$DONGLE" --enroll "$p" || missing="$missing $p"
	else
		missing="$missing $p"
	fi
done

if [ "$OS" = Darwin ]; then
	macos_service "$missing"
	exit
fi

{
	echo "[Unit]"
	echo "Description=fanguard: asks for approval before protected files are opened"
	echo "Documentation=https://github.com/gballet/dabao-fanguard"
	echo "# Protection starts before anyone can log in."
	echo "Before=systemd-user-sessions.service"
	echo
	echo "[Service]"
	echo "ExecStart=$BIN --user $user --dongle $DONGLE"
	echo "Restart=on-failure"
	echo "RestartSec=2"
	# Never chosen by the out-of-memory killer: if it were killed, every open
	# it holds would go through, and nothing would be watched until it restarts.
	echo "OOMScoreAdjust=-1000"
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
# fanguard checks its files and configuration as it starts, and exits if one
# is wrong; systemd then starts it again (Restart=on-failure). So one look
# right after the start proves little: it has started only if it is still
# running, never restarted, a few seconds later.
restarts=$(systemctl show --property=NRestarts --value "$NAME.service")
started=true
for _ in 1 2 3; do
	sleep 1
	if [ "$(systemctl show --property=ActiveState --value "$NAME.service")" != active ] ||
		[ "$(systemctl show --property=NRestarts --value "$NAME.service")" != "$restarts" ]; then
		started=false
		break
	fi
done
if $started; then
	echo
	echo "fanguard is running, and starts at every boot. It protects the paths in $CONFIG."
	echo "Log: journalctl -u $NAME"
	echo "After editing $CONFIG: sudo systemctl restart $NAME"
else
	systemctl stop "$NAME.service" 2>/dev/null || true
	echo "fanguard did not start; its log:" >&2
	journalctl -u "$NAME" -n 20 --no-pager >&2 || true
	exit 1
fi
