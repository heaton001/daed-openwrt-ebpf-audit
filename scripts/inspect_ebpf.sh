#!/bin/bash
for f in /mnt/c/Users/xj/.gemini/antigravity/brain/b5b3655b-0be2-4e78-ad7f-f52bdf3fa467/scratch/router_bpf/router_bpf_2.o /mnt/c/Users/xj/.dsh/bot/workspace/.tmp/daed-audit-20261225/cache/verify-tproxy-stripped.o; do
  echo "=== $(basename "$f") ==="
  readelf -S "$f" | grep -E "rodata|tproxy" | head -n 12
  readelf -s "$f" 2>/dev/null | grep -E "PARAM|parse_transport|do_tproxy" | head -n 12
done
