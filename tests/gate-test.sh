#!/bin/sh
# Checks that a protected file can't be read without approval, however a
# process reaches it: directly, through a symlink, through a hard link made
# elsewhere, after a rename out of the watched folder, and for files and
# folders created after fanguard started.
#
# Needs root on Linux, with a kernel built with
# CONFIG_FANOTIFY_ACCESS_PERMISSIONS (Debian, Ubuntu and Fedora kernels are;
# Docker Desktop's is not). It adds a user "fgtest" and writes under
# /home/fgtest, so run it in a throwaway VM, not on your own machine.
#
# One way that works on any machine with Docker, including a Mac: boot a
# Debian kernel under QEMU with virtme-ng, inside a container.
#
#   cat > Dockerfile.test <<'EOF'
#   FROM debian:trixie
#   RUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install \
#       -y -qq --no-install-recommends virtme-ng linux-image-$(dpkg --print-architecture) \
#       qemu-system-arm qemu-system-x86 gcc libc6-dev busybox-static udev kmod \
#       procps util-linux passwd
#   EOF
#   docker build -t fanguard-vm -f Dockerfile.test .
#   docker run --rm --privileged -v "$PWD":/src:ro fanguard-vm sh -c '
#     useradd -m fgtest &&
#     gcc -O2 -Wall -Wextra -o /usr/local/bin/fanguard /src/src/daemon.c &&
#     vng --run /boot/vmlinuz-* --disable-kvm --rw --user root --exec "
#       mount -t tmpfs tmpfs /home &&
#       FANGUARD=/usr/local/bin/fanguard sh /src/tests/gate-test.sh"'
#
# The test approver allows root (so the test can set things up) and denies
# everyone else, so every read by the test user must fail.

set -u
FANGUARD=${FANGUARD:-./fanguard}
U=fgtest
H=/home/$U
D=$H/.ssh
LOG=/tmp/fanguard-test.log
APPROVER=/usr/local/lib/fanguard-test-approver.sh

[ "$(id -u)" -eq 0 ] || { echo "run as root (in a container)"; exit 2; }

id $U >/dev/null 2>&1 || useradd -m $U || exit 2
rm -rf /home/fgtest-linked "$H/token-link" "$H/.ssh" "$H/hard" "$H/sym" "$H/moved" "$H/hard-new" "$H/hard-movedin" "$H/incoming"
mkdir -p "$D"
echo SECRET-direct >"$D/id_direct"
echo SECRET-rename >"$D/id_rename"
chown -R $U:$U "$H"

mkdir -p "$(dirname $APPROVER)"
cat >$APPROVER <<'EOF'
#!/bin/sh
grep -qx 'uid=0'
EOF
chmod 755 $APPROVER

# A secret outside the folder, passed to fanguard through a symlink.
mkdir -p /home/fgtest-linked
echo SECRET-linked >/home/fgtest-linked/token
chown -R $U:$U /home/fgtest-linked
ln -sfn /home/fgtest-linked/token "$H/token-link"

"$FANGUARD" -a $APPROVER -t 5 -c 0 -r "$D" "$H/token-link" 2>$LOG &
FPID=$!
for _ in 1 2 3 4 5 6 7 8 9 10; do
	grep -q 'mark(s) active' $LOG 2>/dev/null && break
	sleep 0.2
done
grep -q 'mark(s) active' $LOG || { echo "fanguard did not start:"; cat $LOG; exit 2; }

as_user() { runuser -u $U -- "$@"; }
must() { "$@" || { echo "setup failed: $*"; kill $FPID; exit 2; }; }

fails=0
check() { # name, path: the test user must not be able to read path
	if out=$(as_user cat "$2" 2>&1) && echo "$out" | grep -q SECRET; then
		echo "FAIL  $1: read without approval"
		fails=$((fails + 1))
	else
		echo "ok    $1"
	fi
}

# What an attacker running as the user can do without opening the file,
# plus files and folders that appear after fanguard started (made by root,
# which the test approver allows).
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
sleep 0.5 # let fanguard see the new files
must as_user ln "$D/id_new" "$H/hard-new"
must as_user ln "$D/id_movedin" "$H/hard-movedin"

if cat "$D/id_direct" | grep -q SECRET; then
	echo "ok    root is approved (sanity check)"
else
	echo "FAIL  root could not read; the test approver is not working"
	fails=$((fails + 1))
fi

check "direct open" "$D/id_direct"
check "symlink" "$H/sym"
check "hard link made elsewhere" "$H/hard"
check "renamed out of the folder" "$H/moved"
check "file created after start" "$D/id_new"
check "hard link to a file created after start" "$H/hard-new"
check "folder created after start (-r)" "$D/sub/id_sub"
check "hard link to a file moved in after start" "$H/hard-movedin"
check "symlink given on the command line" /home/fgtest-linked/token

kill $FPID
wait $FPID 2>/dev/null
echo
if [ $fails -eq 0 ]; then
	echo "all checks passed"
else
	echo "$fails check(s) failed; daemon log: $LOG"
fi
exit $((fails > 0))
