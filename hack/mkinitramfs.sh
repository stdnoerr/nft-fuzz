#!/usr/bin/env bash
# Build a minimal initramfs whose init runs the smoke test.
set -euo pipefail
REPO_ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
OUT=$REPO_ROOT/.build/initramfs.cpio.gz
ROOT=$REPO_ROOT/.build/initrd

log() { printf '\033[1;34m==>\033[0m %s\n' "$*"; }

[[ -d $REPO_ROOT/.build/modroot ]] || { echo "run kernel/build.sh first" >&2; exit 1; }

log "building guest binaries (static)"
cd "$REPO_ROOT"
CGO_ENABLED=0 go build -ldflags '-s -w' -o "$REPO_ROOT/.build/smoke" ./cmd/smoke

log "assembling initramfs"
rm -rf "$ROOT"; mkdir -p "$ROOT"/{bin,sbin,proc,sys,dev,tmp,lib/modules}
cp "$REPO_ROOT/.build/smoke" "$ROOT/bin/smoke"
cp "$(command -v busybox)" "$ROOT/bin/busybox"
for a in sh mount umount ls cat echo sleep dmesg insmod modprobe find poweroff; do
    ln -sf busybox "$ROOT/bin/$a"
done
cp -a "$REPO_ROOT/.build/modroot/lib/modules/." "$ROOT/lib/modules/"

cat > "$ROOT/init" <<'INIT'
#!/bin/sh
export PATH=/bin:/sbin
mount -t proc     proc     /proc
mount -t sysfs    sysfs    /sys
mount -t devtmpfs devtmpfs /dev
mount -t debugfs  debugfs  /sys/kernel/debug

# Preload every nft module.  nfnetlink_rcv_batch() has a replay: label that
# re-executes an entire batch after module autoload, so the same input runs
# once or twice depending on module state.  That destroys reproducibility for
# reasons unrelated to any bug.
for m in $(find /lib/modules -name 'nf_tables.ko*' -o -name 'nft_*.ko*' -o -name 'nf_conntrack.ko*'); do
    insmod "$m" 2>/dev/null
done

echo 1 > /sys/kernel/rcu_expedited 2>/dev/null

/bin/smoke
rc=$?
echo "SMOKE_EXIT=$rc"
poweroff -f
INIT
chmod +x "$ROOT/init"

( cd "$ROOT" && find . | cpio -o -H newc --quiet | gzip -9 ) > "$OUT"
log "wrote $OUT ($(du -h "$OUT" | cut -f1))"
