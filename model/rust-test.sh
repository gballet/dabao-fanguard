#!/bin/sh
# Runs the dongle crate's tests in the pinned Rust container (no Rust code
# runs on this machine, as in dongle/build.sh), on a copy of the crate.
set -eu
cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
cp -R dongle/fanguard-dongle-core "$tmp/"
${CONTAINER:-docker} run --rm -v "$tmp/fanguard-dongle-core:/src" -v fanguard-cargo-registry:/usr/local/cargo/registry \
	-e CARGO_TARGET_DIR=/tmp/target -w /src \
	docker.io/library/rust:1.100.0-slim-bookworm@sha256:476f6598b8d14a1f1bc7e58efc67af206ac8a559c37a3401ce512db2582d0ff7 \
	cargo test --release --features sim "$@"
rm -rf "$tmp"
