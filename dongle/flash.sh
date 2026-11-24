#!/bin/sh
# Copies the dongle firmware built by ./build.sh onto a Dabao board.
#
#   ./flash.sh [DIR]      DIR holds loader.uf2, xous.uf2, apps.uf2 and
#                         SHA256SUMS; default: out/ next to this script
#
# The board takes new firmware only from its bootloader, which shows up as a
# USB drive labelled BAOCHIP. To get there, hold PROG (the button next to the
# USB connector) while plugging the board in.
set -eu
dir=${1:-$(dirname "$0")/out}
label=BAOCHIP
dev=/dev/disk/by-label/$label
files="loader.uf2 xous.uf2 apps.uf2"

(cd "$dir" && sha256sum -c --quiet SHA256SUMS) || {
	echo "the files in $dir do not match SHA256SUMS; run build.sh again" >&2
	exit 1
}

if [ ! -e "$dev" ]; then
	echo "Hold PROG (next to the USB connector) and plug the board in."
	echo "Waiting for the $label drive..."
	while [ ! -e "$dev" ]; do sleep 0.5; done
fi

# The desktop may have mounted the drive already; otherwise mount it.
mounted_here=
mnt=$(findmnt -rno TARGET "$dev" | head -n 1)
if [ -z "$mnt" ]; then
	udisksctl mount -b "$dev" >/dev/null
	mounted_here=1
	mnt=$(findmnt -rno TARGET "$dev" | head -n 1)
fi
[ -n "$mnt" ] || { echo "cannot mount $dev" >&2; exit 1; }

for f in $files; do
	echo "copying $f"
	cp "$dir/$f" "$mnt/"
done
sync
# The board must not start before everything is written.
if [ -n "$mounted_here" ]; then
	udisksctl unmount -b "$dev" >/dev/null
else
	umount "$mnt" 2>/dev/null || udisksctl unmount -b "$dev" >/dev/null
fi

echo
echo "Done. Press PROG once to start the dongle firmware."
echo "It then appears as /dev/serial/by-id/usb-Baochip_Dabao_*"
