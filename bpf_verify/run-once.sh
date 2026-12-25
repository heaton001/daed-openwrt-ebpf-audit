#!/bin/sh
ROOT="$1"
export BPF_EXPERIMENT=1
exec "$ROOT/toolchain/bin/bpf-elf-probe-amd64" "$ROOT/cache/verify-tproxy-stripped.o" > "$ROOT/cache/runlogs/kernel-tproxy-v2.txt" 2>&1