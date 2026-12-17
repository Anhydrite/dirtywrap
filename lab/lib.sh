#!/usr/bin/env bash
# Shared QEMU helper for the Dirty Wrap test lab.
# Boots a cloud image with cloud-init, runs a command over SSH as an
# unprivileged user, then reboots and checks the on-disk su is untouched.
set -euo pipefail

LAB_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
REPO_DIR=$(cd -- "$LAB_DIR/.." && pwd)
CACHE=$LAB_DIR/cache
mkdir -p "$CACHE"

SSH_KEY=$CACHE/id_lab

log() { printf '[lab] %s\n' "$*"; }
die() { printf '[lab][!] %s\n' "$*" >&2; exit 1; }

need() {
	local b
	for b in "$@"; do
		command -v "$b" >/dev/null 2>&1 || die "missing tool: $b"
	done
	[ -r /dev/kvm ] || die "/dev/kvm unavailable: KVM is required"
}

ensure_key() {
	local lock=$CACHE/.key.lock
	mkdir -p "$CACHE"
	if [ -f "$SSH_KEY" ]; then return 0; fi
	# Serialize concurrent lab runs (both scripts share one cache dir).
	if command -v flock >/dev/null 2>&1; then
		(
			flock 9
			[ -f "$SSH_KEY" ] || ssh-keygen -q -t ed25519 -N '' -f "$SSH_KEY"
		) 9>"$lock"
	else
		[ -f "$SSH_KEY" ] || ssh-keygen -q -t ed25519 -N '' -f "$SSH_KEY"
	fi
}

fetch() {
	local url=$1 out=$2
	if [ ! -f "$out" ]; then
		log "downloading $(basename "$out")"
		curl -fL --retry 3 -C - -o "$out.part" "$url"
		mv "$out.part" "$out"
	fi
}

# vm_boot <name> <base-image> <ssh-port> <mem-mb> <cpus>
vm_boot() {
	local name=$1 base=$2 port=$3 mem=${4:-2048} cpus=${5:-2}
	local dir=$CACHE/vm-$name
	mkdir -p "$dir"
	ensure_key
	cat >"$dir/user-data" <<-EOF
	#cloud-config
	hostname: dw-$name
	users:
	  - name: lab
	    shell: /bin/bash
	    sudo: ALL=(ALL) NOPASSWD:ALL
	    lock_passwd: false
	    ssh_authorized_keys:
	      - $(cat "$SSH_KEY.pub")
	ssh_pwauth: false
	disable_root: true
	package_update: false
	EOF
	cat >"$dir/meta-data" <<-EOF
	instance-id: dw-$name
	local-hostname: dw-$name
	EOF
	cloud-localds "$dir/seed.iso" "$dir/user-data" "$dir/meta-data"
	qemu-img create -q -f qcow2 -F qcow2 -b "$base" "$dir/disk.qcow2" 8G
	qemu-system-x86_64 -enable-kvm -cpu host -smp "$cpus" -m "$mem" \
		-drive file="$dir/disk.qcow2",if=virtio,format=qcow2 \
		-drive file="$dir/seed.iso",if=virtio,format=raw \
		-netdev user,id=n0,hostfwd=tcp:127.0.0.1:$port-:22 \
		-device virtio-net-pci,netdev=n0 \
		-display none -serial file:"$dir/serial.log" \
		-pidfile "$dir/qemu.pid" -daemonize
	log "booting $name (pid $(cat "$dir/qemu.pid"), ssh 127.0.0.1:$port)"
	vm_wait_ssh "$port" 300
}

vm_ssh() {
	local port=$1; shift
	ssh -q -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
		-o LogLevel=ERROR -o ConnectTimeout=5 -i "$SSH_KEY" -p "$port" \
		lab@127.0.0.1 "$@"
}

vm_scp() {
	local port=$1 src=$2 dst=$3
	scp -q -O -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
		-o LogLevel=ERROR -i "$SSH_KEY" -P "$port" "$src" "lab@127.0.0.1:$dst"
}

vm_wait_ssh() {
	local port=$1 timeout=${2:-300} start=$SECONDS
	while (( SECONDS - start < timeout )); do
		if vm_ssh "$port" true >/dev/null 2>&1; then return 0; fi
		sleep 2
	done
	die "SSH did not come up on 127.0.0.1:$port"
}

vm_reboot() {
	local port=$1
	vm_ssh "$port" 'sudo reboot' >/dev/null 2>&1 || true
	sleep 5
	vm_wait_ssh "$port" 300
}

vm_stop() {
	local name=${1:-}
	[ -n "$name" ] || return 0
	local dir
	dir=$CACHE/vm-$name
	if [ -f "$dir/qemu.pid" ]; then
		kill "$(cat "$dir/qemu.pid")" 2>/dev/null || true
	fi
	rm -rf "$dir"
}

# run_suite <name> <base-image> <port> <banner>
# Copies dirtywrap.py into the guest, runs it as unprivileged user "nobody",
# feeds "id; ...; exit" to the spawned root shell, asserts uid=0 and that the
# on-disk su hash did not change, then reboots and asserts su is pristine.
run_suite() {
	local name=$1 base=$2 port=$3 banner=$4
	local dir=$CACHE/vm-$name out=$CACHE/result-$name.log
	need qemu-system-x86_64 qemu-img cloud-localds ssh scp curl
	SUITE_VM_NAME=$name
	trap 'vm_stop "${SUITE_VM_NAME:-}"' EXIT

	vm_boot "$name" "$base" "$port"
	local osinfo kernel before_disk
	osinfo=$(vm_ssh "$port" 'grep PRETTY_NAME /etc/os-release | cut -d= -f2-')
	kernel=$(vm_ssh "$port" 'uname -r')
	before_disk=$(vm_ssh "$port" 'sha256sum /usr/bin/su 2>/dev/null || sha256sum /bin/su')

	vm_scp "$port" "$REPO_DIR/dirtywrap.py" /tmp/dirtywrap.py
	local proof rc=0
	proof=$(vm_ssh "$port" "chmod 755 /tmp/dirtywrap.py
		echo 'id; grep PRETTY_NAME /etc/os-release; uname -r; echo DIRTYWRAP_ROOT_OK; exit' |
		sudo -u nobody env HOME=/tmp python3 /tmp/dirtywrap.py 2>&1") || rc=$?
	local patched_disk
	patched_disk=$(vm_ssh "$port" 'sha256sum /usr/bin/su 2>/dev/null || sha256sum /bin/su')

	printf '%s\n' "$proof" | tee "$out"
	if [ "$rc" -ne 0 ] || ! grep -q '^uid=0(root)' "$out" || ! grep -q 'DIRTYWRAP_ROOT_OK' "$out"; then
		die "$name: exploit did not yield a root shell"
	fi
	if [ "$before_disk" = "$patched_disk" ]; then
		die "$name: in-memory proof missing (disk hash unchanged, but page cache was not patched?)"
	fi
	log "$name: in-memory su patched (disk copy untouched so far)"

	vm_reboot "$port"
	local after_reboot
	after_reboot=$(vm_ssh "$port" 'sha256sum /usr/bin/su 2>/dev/null || sha256sum /bin/su')
	[ "$after_reboot" = "$before_disk" ] || die "$name: on-disk su changed!"
	log "$name: after reboot, /bin/su matches original on-disk hash"

	printf '%s\n' "$banner"
	printf 'distro : %s\n' "$osinfo"
	printf 'kernel : %s\n' "$kernel"
	printf 'su sha (disk, before/after): %s\n' "$before_disk"
	printf 'root shell proof:\n%s\n' "$proof"
}
