#!/bin/sh
# Checks the camera helper against a camera: the kernel's own test camera
# (the vivid driver), which needs no hardware. It shows colour bars, and no
# face: what is checked is that the helper sets a camera up, takes its
# pictures and reads their brightness, and that it waits, without a word,
# for a face that does not come. That it finds a face in a picture, and what
# it makes of it, is checked where the model is made (dongle/face-model).
#
# Needs root, to load the driver: run it where tests/gate-test.sh runs, in a
# throwaway VM whose kernel has the module (Debian's has):
#
#   FACECAM=/src/zig-out/bin/fanguard-facecam sh /src/tests/camera-test.sh

set -u
export LC_ALL=C
FACECAM=${FACECAM:-./zig-out/bin/fanguard-facecam}
W=/tmp/fanguard-camera-test

[ "$(id -u)" -eq 0 ] || { echo "run as root (in a VM)"; exit 2; }
rm -rf "$W"
mkdir -p "$W"
modprobe vivid n_devs=1 2>"$W/modprobe.log" || { echo "no vivid driver: $(cat "$W/modprobe.log")"; exit 2; }
CAMERA=
for _ in $(seq 25); do
	for dev in /sys/class/video4linux/video*; do
		if grep -qi vivid "$dev/name" 2>/dev/null && [ "$(cat "$dev/index")" = 0 ]; then
			CAMERA=/dev/${dev##*/}
		fi
	done
	[ -n "$CAMERA" ] && [ -e "$CAMERA" ] && break
	sleep 0.2
done
[ -n "$CAMERA" ] || { echo "the vivid driver gave no camera"; exit 2; }

fails=0
ok() { echo "ok    $1"; }
fail() { echo "FAIL  $1"; fails=$((fails + 1)); }

# One picture, as the face is looked for in it: 640 x 480 pixels of grey.
if timeout 20 "$FACECAM" --frame "$CAMERA" >"$W/frame.pgm" 2>"$W/frame.log" &&
	[ "$(head -c 14 "$W/frame.pgm")" = "P5
640 480
255" ] && [ "$(wc -c <"$W/frame.pgm")" -eq $((15 + 640 * 480)) ]; then
	ok "the helper takes a picture of the camera"
else
	fail "taking a picture of the camera: $(cat "$W/frame.log")"
fi
# Colour bars: many shades of grey, each in more than a few pixels. A picture
# read from the wrong bytes, or not at all, has one shade or all of them.
shades=$(tail -c +16 "$W/frame.pgm" | od -An -v -tu1 -w1 | sort -n | uniq -c | awk '$1 > 5000' | wc -l)
if [ "$shades" -ge 4 ] && [ "$shades" -le 64 ]; then
	ok "... and reads its brightness: $shades shades of grey in the colour bars"
else
	fail "the picture is not the camera's colour bars: $shades shades of grey"
fi

# Asked for a face, it waits for one, and ends when nobody asks any more.
(echo; sleep 3) | timeout 20 "$FACECAM" "$CAMERA" >"$W/faces" 2>"$W/serve.log"
rc=$?
if [ $rc -eq 0 ] && [ ! -s "$W/faces" ] && [ ! -s "$W/serve.log" ]; then
	ok "with no face in front of the camera, the helper writes nothing and waits"
else
	fail "waiting for a face: exit status $rc, $(wc -c <"$W/faces") bytes written: $(cat "$W/serve.log")"
fi

"$FACECAM" /dev/null >/dev/null 2>"$W/null.log"
rc=$?
if [ $rc -eq 1 ] && grep -q 'is not a camera' "$W/null.log"; then
	ok "what is not a camera is refused"
else
	fail "a device that is not a camera: exit status $rc: $(cat "$W/null.log")"
fi

echo
if [ $fails -eq 0 ]; then
	echo "all camera checks passed"
else
	echo "$fails camera check(s) failed; logs: $W/*.log"
fi
exit $((fails > 0))
