#!/usr/bin/env bash
# Dirty Wrap (CVE-2026-145930) end-to-end test on Ubuntu 24.04 LTS, in a QEMU VM.
# Unpatched Ubuntu 24.04 cloud image (6.8.0-155-generic).
set -euo pipefail
LAB_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
source "$LAB_DIR/lib.sh"

IMG=$CACHE/noble-server-cloudimg-amd64.img
URL=https://cloud-images.ubuntu.com/noble/20261213/noble-server-cloudimg-amd64.img
fetch "$URL" "$IMG"

run_suite "ubuntu2404" "$IMG" "${PORT:-2224}" \
	"=== DIRTY WRAP: Ubuntu 24.04 OK ==="
