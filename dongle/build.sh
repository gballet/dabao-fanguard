#!/bin/sh
# Builds the dongle firmware and the dongle simulator in a container (podman,
# or docker with CONTAINER=docker), so no Rust code runs on this machine.
# Results land in dongle/out/:
#   loader.uf2 xous.uf2 apps.uf2   firmware, for ./flash.sh
#   fanguard-dongle-sim            simulator, for tests/gate-test.sh
#   SHA256SUMS
#
#   ./build.sh bench    the same into dongle/out-bench/, with the benchmark
#                       in place of the firmware: for ./flash.sh out-bench,
#                       then ./bench.sh
set -eu
cd "$(dirname "$0")"
case ${1-} in
"") out=out feature= ;;
bench) out=out-bench feature=bench ;;
*)
	echo "usage: $0 [bench]" >&2
	exit 2
	;;
esac
rm -rf "$out"
${CONTAINER:-podman} build -f Containerfile --build-arg "FEATURE=$feature" \
	--target artifacts --output "type=local,dest=$out" .
echo
cat "$out/SHA256SUMS"
