package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/cilium/ebpf"
)

func main() {
	elfPath := flag.String("elf", "", "path to tproxy BPF ELF")
	pinDir := flag.String("pin-dir", "/tmp/daed-bpffs", "bpffs directory to pin tproxy_lan_ingress")
	flag.Parse()

	if *elfPath == "" {
		fmt.Fprintln(os.Stderr, "missing -elf")
		os.Exit(2)
	}

	spec, err := ebpf.LoadCollectionSpec(*elfPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "LoadCollectionSpec error: %v\n", err)
		os.Exit(1)
	}

	if err := os.MkdirAll(*pinDir, 0755); err != nil {
		fmt.Fprintf(os.Stderr, "mkdir pinDir error: %v\n", err)
		os.Exit(1)
	}

	// Do NOT resize or mutate any map definitions; load the ELF unmodified.
	coll, err := ebpf.NewCollectionWithOptions(spec, ebpf.CollectionOptions{
		Maps: ebpf.MapOptions{
			PinPath: *pinDir,
		},
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "NewCollection error: %v\n", err)
		os.Exit(1)
	}
	defer coll.Close()

	// Configure 1 real routing rule: MatchType_Fallback (10) -> OUTBOUND_DIRECT (0)
	// so valid packets pass through route() with TC_ACT_OK, while malformed packets
	// fail in parse_lan_ingress_packet() BEFORE route() and return TC_ACT_SHOT.
	metaMap, ok := coll.Maps["routing_meta_map"]
	if !ok {
		fmt.Fprintln(os.Stderr, "missing routing_meta_map")
		os.Exit(1)
	}
	routingMap, ok := coll.Maps["routing_map"]
	if !ok {
		fmt.Fprintln(os.Stderr, "missing routing_map")
		os.Exit(1)
	}

	zero := uint32(0)
	one := uint32(1)
	if err := metaMap.Update(&zero, &one, ebpf.UpdateAny); err != nil {
		fmt.Fprintf(os.Stderr, "routing_meta_map update error: %v\n", err)
		os.Exit(1)
	}

	// struct match_set (24 bytes, enum MatchType is __attribute__((packed))):
	// 0..15: union (zeros)
	// 16: bool not (0)
	// 17: enum MatchType type = 10 (MatchType_Fallback)
	// 18: __u8 outbound = 0 (OUTBOUND_DIRECT)
	// 19: bool must = 0
	// 20..23: __u32 mark = 0
	var matchSet [24]byte
	matchSet[17] = 10
	matchSet[18] = 0
	if err := routingMap.Update(&zero, matchSet[:], ebpf.UpdateAny); err != nil {
		fmt.Fprintf(os.Stderr, "routing_map update error: %v\n", err)
		os.Exit(1)
	}

	if err := os.MkdirAll(*pinDir, 0755); err != nil {
		fmt.Fprintf(os.Stderr, "mkdir pinDir error: %v\n", err)
		os.Exit(1)
	}

	prog, ok := coll.Programs["tproxy_lan_ingress_l2"]
	if !ok {
		fmt.Fprintln(os.Stderr, "missing tproxy_lan_ingress_l2 program")
		os.Exit(1)
	}

	pinPath := filepath.Join(*pinDir, "tproxy_lan_ingress")
	_ = os.Remove(pinPath)
	if err := prog.Pin(pinPath); err != nil {
		fmt.Fprintf(os.Stderr, "Pin tproxy_lan_ingress error: %v\n", err)
		os.Exit(1)
	}

	fmt.Printf("OK: loaded %d progs, %d maps; pinned %s with 1 Fallback->DIRECT rule\n",
		len(coll.Programs), len(coll.Maps), pinPath)
}
