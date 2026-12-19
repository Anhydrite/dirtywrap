# Dirty Wrap — CVE-2026-145930

*Linux kTLS page-cache corruption / local privilege escalation PoC — Python 3, no
dependencies, tested on Ubuntu 24.04 LTS and Debian 13.*

A single-file proof-of-concept for **CVE-2026-145930 ("Dirty Wrap")**: an
unprivileged local user overwrites the in-memory page-cache pages of a root-owned
setuid binary (`/bin/su`) with shellcode, then runs it to get a root shell. The
file on disk is never modified.

> [!WARNING]
> Authorized testing only. Run it in a disposable VM or lab machine.

## Quick start

```sh
git clone https://github.com/Anhydrite/dirtywrap && cd dirtywrap
chmod +x dirtywrap.py

# as an unprivileged user on the target:
./dirtywrap.py
id        # in the root shell
```

No options are needed. The script finds `su`, loads `tls.ko` if it is not
loaded yet, corrupts `su`'s page cache, and `exec`s it to open a root shell.
Overriding the target is possible with `SU_TARGET=/path/to/setuid-binary`.

## Verified targets

Both tests run the PoC end-to-end as `nobody` in a fresh QEMU VM booted from
the stock cloud image:

| Distro | Kernel | Route | Result |
| --- | --- | --- | --- |
| Ubuntu 24.04.5 LTS | `6.8.0-155-generic` (unpatched) | deterministic (`splice_to_socket`) | root shell, `uid=0` |
| Debian 13 (trixie) | `6.12.121+deb13-cloud-amd64` (unpatched) | deterministic (`splice_to_socket`) | root shell, `uid=0` |

Test logs are in [`evidence/`](evidence/). In both cases the on-disk
`sha256sum` of `/usr/bin/su` is identical before and after the exploit and
after a reboot — only the page cache was changed.

Unpatched cloud images used by the lab:

- Ubuntu 24.04: [noble 20261213](https://cloud-images.ubuntu.com/noble/20261213/noble-server-cloudimg-amd64.img) (`linux-image-6.8.0-155-generic`)
- Debian 13: [trixie 20261208-2686](https://cloud.debian.org/images/cloud/trixie/20261208-2686/debian-13-genericcloud-amd64-20261208-2686.qcow2) (`linux-image-6.12.121+deb13-cloud-amd64`)

Fixed upstream in Linux `7.4-rc6` / stable `6.1.195`, `6.6.165`, `6.12.122`,
`6.18.68`, `7.3.9` (and Debian/Ubuntu security updates). Do not test against
patched kernels expecting a root shell.

## Reproduce the tests

Requirements: `qemu-system-x86_64` with KVM, `qemu-img`, `cloud-localds`,
`ssh`, `scp`, `curl`, `python3`. Images (~900 MB) are downloaded on first run
into `lab/cache/`.

```sh
./lab/test_ubuntu2404.sh    # Ubuntu 24.04 LTS
./lab/test_debian13.sh      # Debian 13
```

Each script boots the cloud image, copies `dirtywrap.py`, runs it as `nobody`,
feeds commands to the resulting root shell, asserts `uid=0`, checks the
on-disk `su` hash is unchanged in memory, reboots the VM and verifies `su` is
back to the original on disk. The VM is destroyed at the end.

Run both in parallel with `PORT=2223 ./lab/test_debian13.sh` and
`PORT=2224 ./lab/test_ubuntu2404.sh`.

## How it works

1. `splice()` the first bytes of `/bin/su` (its ELF entry point) into a kTLS
   record held open with `MSG_MORE`.
2. Splice 16 bytes from a TCP socket so they are contiguous with the next
   encryption buffer chunk, making `sk_msg_clone()` grow the existing entry
   instead of adding a new one. The splice path leaves the copy cursor
   (`sg.curr`) on an empty slot.
3. `send()` the 34-byte shellcode with `MSG_MORE`. The copy starts on the empty
   slot, wraps around the ring to `sg.start` — the spliced page-cache page of
   `su` — and writes there.
4. Run `su`: it executes the shellcode as root (`setuid(0)` + `/bin/sh`).

Kernels older than 6.5 (no `splice_to_socket()`) are covered by a race route
in the same script. The page cache is restored by reboot or
`echo 3 > /proc/sys/vm/drop_caches`.

## Credits

- Original vulnerability research, write-up and exploit: **Juan Agustín
  Niccolini** — <https://agus.red/DirtyWrap> (CVE-2026-145930, disclosed
  2026-12-16).
- Upstream fix: `80a141905909` ("tls: set the copy cursor before cloning
  plaintext"), authored after reports by Kyle Zeng, Eddy Tsalolikhin and Juan
  Agustín Niccolini.
- This repository packages a cleaned single-file version of the public PoC plus
  a reproducible QEMU test lab for Ubuntu 24.04 and Debian 13.
- Independent write-up with root-cause analysis and Sigma/auditd detection
  rules: <https://ahmedmemon.io/posts/dirty-wrap-cve-2026-145930/>.

## License

MIT — see [`LICENSE`](LICENSE). Original exploit copyright (c) 2026 Juan
Agustín Niccolini.

## Legal

For authorized security testing and research only. Use it on machines you own
or have explicit written permission to test. Never run it against production or
third-party systems.
