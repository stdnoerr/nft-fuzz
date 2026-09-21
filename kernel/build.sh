#!/usr/bin/env bash
# Fetch the pinned kernel, apply the state-oracle patch, build the KASAN lane.
set -euo pipefail

BASE_SHA=704340f1cd0dcef829eb62f5b48ae95a2ce17bdf     # v7.3-rc4 window, 2026-09-13
SRC=${SRC:-$HOME/src/linux}
JOBS=${JOBS:-$(nproc)}
REPO_ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)

log() { printf '\033[1;34m==>\033[0m %s\n' "$*"; }
die() { printf '\033[1;31mERROR:\033[0m %s\n' "$*" >&2; exit 1; }

if [[ ! -d $SRC/.git ]]; then
    log "cloning linux to $SRC (this is large and slow the first time)"
    mkdir -p "$(dirname "$SRC")"
    git clone --filter=blob:none https://github.com/torvalds/linux.git "$SRC"
fi

cd "$SRC"
log "checking out pinned base $BASE_SHA"
git fetch --filter=blob:none origin "$BASE_SHA" 2>/dev/null || true
git checkout -f "$BASE_SHA"
git clean -fdx -e .config -e '*.o' >/dev/null 2>&1 || true

log "applying state-oracle patch"
git checkout -- net/netfilter/nf_tables_api.c net/netfilter/Kconfig 2>/dev/null || true
git apply --check "$REPO_ROOT/kernel/patches/0001-nf_tables-research-state-oracle.patch" \
    || die "patch does not apply to $BASE_SHA — you are off the pin, see BASELINE.md"
git apply "$REPO_ROOT/kernel/patches/0001-nf_tables-research-state-oracle.patch"

log "configuring"
make defconfig
./scripts/kconfig/merge_config.sh -m .config "$REPO_ROOT/kernel/config-fragment"
make olddefconfig

for sym in NF_TABLES_STATE_ORACLE KASAN FAULT_INJECTION_STACKTRACE_FILTER RCU_STRICT_GRACE_PERIOD; do
    grep -q "^CONFIG_${sym}=y" .config || die "CONFIG_${sym} did not survive olddefconfig — check dependencies"
done
grep -q '^CONFIG_NF_TABLES=m' .config || die "NF_TABLES must be =m (fault-injection address range)"

log "building with $JOBS jobs — 20-90 min on first run"
make -j"$JOBS" bzImage modules

log "installing modules into a staging root"
rm -rf "$REPO_ROOT/.build/modroot"
mkdir -p "$REPO_ROOT/.build/modroot"
make INSTALL_MOD_PATH="$REPO_ROOT/.build/modroot" modules_install >/dev/null

cp arch/x86/boot/bzImage "$REPO_ROOT/.build/bzImage"
cp vmlinux "$REPO_ROOT/.build/vmlinux"
cp .config "$REPO_ROOT/.build/config"

cat <<DONE

Built.  Artifacts in .build/ :
  bzImage   the kernel
  vmlinux   keep this — drgn and any KASAN report decoding need it
  modroot/  modules, folded into the initramfs by hack/mkinitramfs.sh

  next:  ./hack/mkinitramfs.sh && ./hack/run-vm.sh
DONE
