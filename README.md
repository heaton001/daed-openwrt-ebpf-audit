# daed-openwrt-ebpf-audit

`daed` (`2026.12.15-r1`) + `luci-app-daede` (`1.18.0-r1`) on OpenWrt (`aarch64_generic`, Linux `6.6.144`) full-stack audit, runtime verification, and isolated eBPF real-packet test suite.

## Overview

This repository documents and packages the verification harness, ELF extraction/BTF inspection scripts, and real-packet `BPF_PROG_TEST_RUN` probes developed during the audit of `daed` and `luci-app-daede` on OpenWrt:

1. **Router Runtime & Script Audit**
   - Verified `daed` (`2026.12.15-r1`), `daed-guard`, and `luci-app-daede` (`1.18.0-r1`) installation and `:2023` local management API (`healthCheck` + HTTP Web UI).
   - Verified kernel prerequisites via `check-kernel.sh` (`kernel=6.6.144`, `kernel_ok=1`, `bpffs=1`, `ip_forward=1`).
   - Audited all 15 shell scripts in `daede_share`, `daed.init`, `daed-guard`, and `cleanup.sh` with `sh -n` (0 syntax errors).
   - Confirmed `dae0` dataplane coexistence behavior when `OpenClash` is active (avoiding `:2023` port conflict and unconfigured dataplane collisions).

2. **eBPF ELF & Real-Packet Verification (`bpf_verify/`)**
   - Extracted embedded eBPF ELF (`fixtures/router_bpf_3.o`) from `/usr/bin/daed`.
   - Verified all **23 eBPF programs and 25 maps** load cleanly under Linux `6.18.58.1` inside an isolated WSL2 network/mount namespace (`unshare -n -m`), pinning `tproxy_lan_ingress` to `bpffs` with `Fallback -> DIRECT`.
   - Executed real-packet `BPF_PROG_TEST_RUN` against `tproxy_lan_ingress_l2` to confirm packet classification, DNS redirect (`TC_ACT_REDIRECT`), direct passthrough (`TC_ACT_OK`), and malformed packet dropping (`TC_ACT_SHOT`).

## Repository Structure

```text
daed-openwrt-ebpf-audit/
├── README.md
├── .gitignore
├── docs/
│   └── findings.md              # Sanitized audit timeline & technical findings
├── fixtures/
│   └── router_bpf_3.o           # Extracted daed eBPF ELF (23 progs, 25 maps)
├── scripts/
│   ├── btf_dump.py              # BTF type/struct inspector for extracted ELF
│   ├── inspect_ebpf.sh          # Readelf / llvm-objdump eBPF section inspector
│   ├── run_real_bpf_verify.sh   # WSL2 unshare -n -m runner for eBPF probes
│   ├── prepare.ps1              # Binary string/path offset locator helper
│   └── buildgen.ps1             # Probe build helper
└── bpf_verify/
    ├── tc_real_probe/           # Loads all 23 progs & 25 maps, pins bpffs & fallback rule
    ├── ebpf_pkt_test/           # BPF_PROG_TEST_RUN real-packet suite (TCP/UDP/malformed)
    ├── dataprober/              # eBPF map/data probing utility
    ├── kernelprobe/             # Kernel/eBPF feature & verifier probe
    ├── parseprobe/              # ELF/BTF parsing probe
    ├── tcprobe/                 # TC hook attachment probe
    ├── sketch.go                # Scratch reference probe
    └── run-once.sh              # Single-shot verification wrapper
```

## Verification Results

### 1. Isolated eBPF `BPF_PROG_TEST_RUN` (`tproxy_lan_ingress_l2`)

Tested in WSL2 (`unshare -n -m`, Linux `6.18.58.1`) against `fixtures/router_bpf_3.o`:

| Test Case | Packet Shape | Return Code | Action | Result |
| --- | --- | --- | --- | --- |
| `tcp_syn_direct` | IPv4 TCP SYN (`Fallback -> DIRECT`) | `0` | `TC_ACT_OK` | Pass |
| `udp_dns_direct` | IPv4 UDP port 53 | `7` | `TC_ACT_REDIRECT` | Pass |
| `udp_dns_proxy_fallback` | IPv4 UDP port 53 (proxy fallback) | `7` | `TC_ACT_REDIRECT` | Pass |
| `tcp_syn_proxy_fallback` | IPv4 TCP SYN (no `tproxy_port` set) | `2` | `TC_ACT_SHOT` | Pass |
| `malformed_ihl_lt_5` | IPv4 header with `IHL < 5` | `2` | `TC_ACT_SHOT` | Pass (safely dropped) |
| `malformed_trunc_tcp` | Truncated TCP header | `2` | `TC_ACT_SHOT` | Pass (safely dropped) |

### 2. Router Runtime (`OpenWrt aarch64_generic`, Linux `6.6.144`)

- `daed` service: listening on `0.0.0.0:2023`, serving Web UI (`<!doctype html>`) and GraphQL `healthCheck`.
- `check-kernel.sh`: `kernel=6.6.144`, `kernel_ok=1`, `bpffs=1`, `ip_forward=1`.
- Shell scripts (`sh -n`): 15/15 scripts in `daede_share`, `daed.init`, `daed-guard`, and `cleanup.sh` passed with 0 errors.

## Quick Reproduction (WSL2 / Linux)

> Requires Go 1.22+, `unshare` (util-linux), and root/CAP_BPF inside an isolated user/network/mount namespace.

```bash
# 1. Build the eBPF probes for Linux amd64
cd bpf_verify/tc_real_probe && GOOS=linux GOARCH=amd64 go build -o /tmp/tc_real_probe_amd64 .
cd ../ebpf_pkt_test && GOOS=linux GOARCH=amd64 go build -o /tmp/ebpf_pkt_test_amd64 .

# 2. Run inside an isolated network + mount namespace with bpffs
unshare -r -n -m bash -c '
  mount -t bpf bpf /sys/fs/bpf
  /tmp/tc_real_probe_amd64 -elf ../../fixtures/router_bpf_3.o -pin-dir /sys/fs/bpf/daed_test
  /tmp/ebpf_pkt_test_amd64 -elf ../../fixtures/router_bpf_3.o
'
```

## Notes

- All router-specific IPs and runtime databases (`wing.db`, compiled binaries) are excluded from this repository.
- See [`docs/findings.md`](docs/findings.md) for the full chronological audit log.
