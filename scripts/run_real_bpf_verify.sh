#!/bin/bash
set -e
cp /mnt/c/Users/xj/.gemini/antigravity/brain/b5b3655b-0be2-4e78-ad7f-f52bdf3fa467/scratch/real_bpf_verify/real_bpf_verify /tmp/real_bpf_verify
chmod +x /tmp/real_bpf_verify
sudo unshare -m -- bash -c 'mount -t bpf bpffs /sys/fs/bpf && /tmp/real_bpf_verify /mnt/c/Users/xj/.gemini/antigravity/brain/b5b3655b-0be2-4e78-ad7f-f52bdf3fa467/scratch/router_bpf/router_bpf_2.o 1'
