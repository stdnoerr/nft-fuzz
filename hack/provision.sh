#!/usr/bin/env bash
# Provision a fresh Debian/Ubuntu host for the nft-fuzz reference lane.
set -euo pipefail

log() { printf '\033[1;34m==>\033[0m %s\n' "$*"; }
die() { printf '\033[1;31mERROR:\033[0m %s\n' "$*" >&2; exit 1; }

[[ $EUID -eq 0 ]] || die "run as root (or with sudo)"

log "checking KVM"
[[ -w /dev/kvm ]] || die "/dev/kvm not writable. Nested virt off, or user not in the kvm group."
grep -qE 'vmx|svm' /proc/cpuinfo || die "no hardware virtualisation flags in /proc/cpuinfo"

log "installing packages"
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y --no-install-recommends \
    build-essential bc bison flex libelf-dev libssl-dev \
    kmod cpio rsync git ccache pahole \
    qemu-system-x86 qemu-utils \
    busybox-static \
    python3 curl ca-certificates

log "checking go"
if ! command -v go >/dev/null; then
    GOVER=1.23.4
    curl -fsSL "https://go.dev/dl/go${GOVER}.linux-amd64.tar.gz" -o /tmp/go.tgz
    rm -rf /usr/local/go && tar -C /usr/local -xzf /tmp/go.tgz && rm /tmp/go.tgz
    ln -sf /usr/local/go/bin/go /usr/local/bin/go
fi
go version

log "disk check"
avail=$(df -BG --output=avail . | tail -1 | tr -dc '0-9')
(( avail >= 45 )) || die "need ~45 GB free for the kernel tree and build; have ${avail} GB"

log "enabling ccache for kernel builds"
mkdir -p /root/.ccache
ccache -M 20G >/dev/null

cat <<'DONE'

Provisioning complete.

  next:  ./kernel/build.sh
DONE
