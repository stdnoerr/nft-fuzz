#!/usr/bin/env bash
# Boot the reference lane.  Single CPU, no KASLR, deterministic allocator.
set -euo pipefail
REPO_ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
B=$REPO_ROOT/.build

APPEND="console=ttyS0 panic=-1 oops=panic nokaslr nohz=off \
slab_nomerge \
slub_debug=U,kmalloc-32,kmalloc-64,kmalloc-96,kmalloc-128,kmalloc-192,kmalloc-256,kmalloc-512 \
rcupdate.rcu_expedited=1 \
rcutree.jiffies_till_first_fqs=0 rcutree.jiffies_till_next_fqs=0 \
kasan_multi_shot=1 \
${EXTRA_APPEND:-}"

exec qemu-system-x86_64 \
    -enable-kvm -cpu host -smp 1 -m 4G \
    -kernel "$B/bzImage" \
    -initrd "$B/initramfs.cpio.gz" \
    -append "$APPEND" \
    -nographic -no-reboot \
    -display none -serial mon:stdio \
    "$@"
