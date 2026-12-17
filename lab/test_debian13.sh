#!/usr/bin/env bash
# Dirty Wrap (CVE-2026-145930) end-to-end test on Debian 13, in a QEMU VM.
# Unpatched Debian 13 cloud image (6.12.121+deb13-cloud-amd64).
set -euo pipefail
LAB_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
source "$LAB_DIR/lib.sh"

IMG=$CACHE/debian-13-genericcloud-amd64-20261208-2686.qcow2
URL=https://cloud.debian.org/images/cloud/trixie/20261208-2686/debian-13-genericcloud-amd64-20261208-2686.qcow2
fetch "$URL" "$IMG"

run_suite "debian13" "$IMG" "${PORT:-2223}" \
	"=== DIRTY WRAP: Debian 13 OK ==="
