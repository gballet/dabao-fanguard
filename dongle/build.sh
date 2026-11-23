#!/bin/sh
# Builds the dongle firmware and the dongle simulator in a container (podman,
# or docker with CONTAINER=docker), so no Rust code runs on this machine.
# Results land in dongle/out/:
#   loader.uf2 xous.uf2 apps.uf2   firmware, for ./flash.sh
#   fanguard-dongle-sim            simulator, for tests/gate-test.sh
#   SHA256SUMS
set -eu
cd "$(dirname "$0")"
rm -rf out
${CONTAINER:-podman} build -f Containerfile --target artifacts --output type=local,dest=out .
echo
cat out/SHA256SUMS
