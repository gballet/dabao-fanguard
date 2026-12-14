#!/bin/sh
# Makes the dongle's face model: cuts the faces out of the training pictures,
# trains the model on them, turns it into the integers that the dongle
# computes with, and puts it, with its test pictures, where the firmware is
# built from (dongle/fanguard-dongle-core/src/face). No Python runs on this
# machine: all of it happens in a container (podman, or docker with
# CONTAINER=docker), with the network off.
#
#   dongle/face-model/make-model.sh DATA [EPOCHS]
#
# DATA is a folder with the pictures, which this script does not fetch:
#
#   DATA/celeba/*.parquet   CelebA with its identities: the 25 files in
#                           img_align+identity+attr of
#                           https://huggingface.co/datasets/flwrlabs/celeba
#                           (12 GB), to train on
#   DATA/lfw/lfw_funneled/  LFW, "funneled", unpacked from
#                           https://ndownloader.figshare.com/files/5976015
#   DATA/lfw/pairs.txt      and its pairs, .../files/5976006, to measure on
#
# What is made on the way is kept in DATA/out: the faces cut out (2 GB), the
# trained model and DATA/out/export, whose report.txt holds the measurements.
# Training takes about an hour on 16 cores (24 epochs, the default). It does
# not give the same model to the last bit each time, so the numbers in
# README.md are those of the model in the repository, not of the next run.
#
# The faces are found and cut out by the code that does it for the camera,
# src/facecrop.c: the model is trained on what it will be shown.
set -eu
[ $# -ge 1 ] || { sed -n '2,28p' "$0" >&2; exit 2; }
DATA=$(cd "$1" && pwd)
EPOCHS=${2:-24}
SRC=$(cd "$(dirname "$0")/../.." && pwd)
CONTAINER=${CONTAINER:-podman}
IMAGE=fanguard-face-model

mkdir -p "$DATA/out"
"$CONTAINER" build -q -t $IMAGE -f "$SRC/dongle/face-model/Containerfile" "$SRC/dongle/face-model"
# As the user who owns DATA, so that what is written there is theirs.
case "$CONTAINER" in
*podman) as_me="--userns=keep-id --user $(id -u):$(id -g)" ;;
*) as_me="--user $(id -u):$(id -g)" ;;
esac
run() {
	# Not relabelled for SELinux: the folders are the user's, and stay so.
	# shellcheck disable=SC2086 # $as_me is several words
	"$CONTAINER" run --rm --network=none --security-opt label=disable $as_me \
		-e HOME=/tmp -e OMP_NUM_THREADS="${THREADS:-16}" \
		-v "$SRC:/src:ro" -v "$DATA:/data:ro" -v "$DATA/out:/out" \
		-w /src/dongle/face-model $IMAGE python "$@"
}
run prepare.py /src /data /out
run train.py /out "$EPOCHS"
run export.py /out

cp "$DATA"/out/export/model.bin "$DATA"/out/export/answers.bin "$DATA"/out/export/*.gray \
	"$SRC/dongle/fanguard-dongle-core/src/face/"
echo
echo "The model is in $SRC/dongle/fanguard-dongle-core/src/face; build the firmware with dongle/build.sh."
