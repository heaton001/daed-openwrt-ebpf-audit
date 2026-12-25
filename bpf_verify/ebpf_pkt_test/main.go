package main

import (
	"encoding/binary"
	"flag"
	"fmt"
	"os"

	"github.com/cilium/ebpf"
)

func buildEthIPv4TCP(srcIP, dstIP [4]byte, sport, dport uint16, ihl byte, syn bool, truncLen int) []byte {
	pkt := make([]byte, 14+20+20)
	// Eth: dst, src, ethertype 0x0800
	pkt[12] = 0x08
	pkt[13] = 0x00
	// IPv4
	ip := pkt[14:]
	ip[0] = (4 << 4) | (ihl & 0x0f)
	binary.BigEndian.PutUint16(ip[2:4], 40)
	ip[8] = 64 // TTL
	ip[9] = 6  // TCP
	copy(ip[12:16], srcIP[:])
	copy(ip[16:20], dstIP[:])
	// TCP
	tcp := pkt[34:]
	binary.BigEndian.PutUint16(tcp[0:2], sport)
	binary.BigEndian.PutUint16(tcp[2:4], dport)
	tcp[12] = 5 << 4 // data offset = 5 (20 bytes)
	if syn {
		tcp[13] = 0x02
	}
	if truncLen > 0 && truncLen < len(pkt) {
		return pkt[:truncLen]
	}
	return pkt
}

func buildEthIPv4UDP(srcIP, dstIP [4]byte, sport, dport uint16) []byte {
	pkt := make([]byte, 14+20+8+12)
	pkt[12] = 0x08
	pkt[13] = 0x00
	ip := pkt[14:]
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:4], uint16(len(pkt)-14))
	ip[8] = 64
	ip[9] = 17 // UDP
	copy(ip[12:16], srcIP[:])
	copy(ip[16:20], dstIP[:])
	udp := pkt[34:]
	binary.BigEndian.PutUint16(udp[0:2], sport)
	binary.BigEndian.PutUint16(udp[2:4], dport)
	binary.BigEndian.PutUint16(udp[4:6], uint16(len(pkt)-34))
	return pkt
}

func main() {
	elfPath := flag.String("elf", "", "path to tproxy BPF ELF")
	flag.Parse()
	if *elfPath == "" {
		fmt.Fprintln(os.Stderr, "missing -elf")
		os.Exit(1)
	}
	spec, err := ebpf.LoadCollectionSpec(*elfPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "LoadCollectionSpec: %v\n", err)
		os.Exit(1)
	}
	pinDir := "/tmp/daed-bpffs"
	_ = os.MkdirAll(pinDir, 0755)
	coll, err := ebpf.NewCollectionWithOptions(spec, ebpf.CollectionOptions{
		Maps: ebpf.MapOptions{PinPath: pinDir},
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "NewCollection: %v\n", err)
		os.Exit(1)
	}
	defer coll.Close()

	prog := coll.Programs["tproxy_lan_ingress_l2"]
	if prog == nil {
		fmt.Fprintln(os.Stderr, "missing tproxy_lan_ingress_l2")
		os.Exit(1)
	}

	var zero uint32 = 0
	var one uint32 = 1
	if m := coll.Maps["routing_meta_map"]; m != nil {
		_ = m.Update(&zero, &one, ebpf.UpdateAny)
	}

	runCase := func(name string, outbound byte, pkt []byte) {
		var matchSet [24]byte
		matchSet[17] = 10 // MatchType_Fallback
		matchSet[18] = outbound
		if m := coll.Maps["routing_map"]; m != nil {
			_ = m.Update(&zero, matchSet[:], ebpf.UpdateAny)
		}
		opts := ebpf.RunOptions{Data: pkt, DataOut: make([]byte, len(pkt)+64)}
		ret, err := prog.Run(&opts)
		if err != nil {
			fmt.Printf("CASE %-28s ERR=%v\n", name, err)
			return
		}
		fmt.Printf("CASE %-28s ret=%d dataOutLen=%d\n", name, ret, len(opts.DataOut))
	}

	src := [4]byte{192, 168, 4, 100}
	dst1 := [4]byte{1, 1, 1, 1}
	dst2 := [4]byte{8, 8, 8, 8}

	runCase("tcp_syn_direct", 0, buildEthIPv4TCP(src, dst1, 54321, 443, 5, true, 0))
	runCase("udp_dns_direct", 0, buildEthIPv4UDP(src, dst2, 54322, 53))
	runCase("tcp_syn_proxy_fallback", 1, buildEthIPv4TCP(src, dst1, 54323, 443, 5, true, 0))
	runCase("udp_dns_proxy_fallback", 1, buildEthIPv4UDP(src, dst2, 54324, 53))
	runCase("malformed_ihl_lt_5", 0, buildEthIPv4TCP(src, dst1, 54325, 443, 2, true, 0))
	runCase("malformed_trunc_ip", 0, buildEthIPv4TCP(src, dst1, 54326, 443, 5, true, 20))
	runCase("malformed_trunc_tcp", 0, buildEthIPv4TCP(src, dst1, 54327, 443, 5, true, 40))
}
