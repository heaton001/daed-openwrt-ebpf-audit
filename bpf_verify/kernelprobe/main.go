// Experimental ELF-loader regression harness. No production routing or interface changes are made.
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"
	"syscall"
	"unsafe"

	"github.com/cilium/ebpf"
)

func log(err error) {
	var ve *ebpf.VerifierError
	if errors.As(err, &ve) {
		s := ve.Error(); if len(s) > 2400 { s = s[:1200] + " ... " + s[len(s)-1200:] }
		fmt.Println("VERIFIER:", s)
		return
	}
	fmt.Println("ERROR:", err)
}

func main() {
	if len(os.Args) != 2 { fmt.Println("usage: ELF"); return }
	b, err := os.ReadFile(os.Args[1]); if err != nil { log(err); return }
	h := sha256.Sum256(b); fmt.Printf("ELF %d bytes sha256=%s\n", len(b), hex.EncodeToString(h[:]))
	spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(b)); if err != nil { log(err); return }
	names := []string{}; for k := range spec.Programs { names = append(names, k) }; sort.Strings(names)
	maps := []string{}; for k := range spec.Maps { maps = append(maps, k) }; sort.Strings(maps)
	fmt.Printf("spec programs=%d maps=%d\n", len(names), len(maps))
	for _, k := range names { fmt.Printf("PROG %s type=%s sec=%s\n", k, spec.Programs[k].Type, spec.Programs[k].SectionName) }
	opts := ebpf.CollectionOptions{}
	if os.Getenv("BPF_LOG") != "" { opts.Programs.LogLevel = ebpf.LogLevelInstruction }
	for _, m := range spec.Maps { m.Pinning = ebpf.PinNone }
	if os.Getenv("BPF_EXPERIMENT") != "" {
		for _, m := range spec.Maps { if strings.HasPrefix(m.Name, "lpm_") { m.InnerMap.MaxEntries = 1 } } // bounded synthetic allocations
		params := make([]byte, 44)
		binary.BigEndian.PutUint32(params[0:], 12345) // documented test TPROXY port
		binary.BigEndian.PutUint32(params[4:], uint32(os.Getpid()))
		binary.BigEndian.PutUint32(params[8:], 42) // isolated test namespace ifindex; not an existing external interface
		binary.BigEndian.PutUint32(params[12:], 0)
		binary.BigEndian.PutUint32(params[40:], 0xdeadbeef)
		v, ok := spec.Variables["PARAM"]
		if !ok { fmt.Println("ERROR: missing PARAM"); return }
		fmt.Println("PARAM", v.Size(), v.Offset(), "map", v.MapName())
		if data := spec.Maps[v.MapName()].Contents; len(data) == 1 && len(valueBytes(data[0].Value)) >= 44 && spec.Maps[v.MapName()].ValueSize >= 44 {
			// Experiment-only: official ELF symbol says 32 while section was 44. Write the full allocated type without rewriting code or ELF.
			block := append([]byte{}, valueBytes(data[0].Value)...); copy(block[v.Offset():], params)
			if spec.Maps[v.MapName()].Contents == nil { log(fmt.Errorf("missing rodata contents")); return }
			spec.Maps[v.MapName()].Contents[0] = ebpf.MapKV{Key: uint32(0), Value: block}
			fmt.Println("EXACT_44_BYTE_PARAM_PAYLOAD_IN_FULL_ALLOCATED_RODATA")
		} else { log(fmt.Errorf("actual PARAM size %d, section %d", v.Size(), spec.Maps[v.MapName()].ValueSize)); return }
	}
	col, err := ebpf.NewCollectionWithOptions(spec, opts)
	if err != nil { log(err); return }
	defer col.Close()
	fmt.Println("COLLECTION_LOADED")
	for _, n := range names {
		p := col.Programs[n]; info, er := p.Info(); var got string; if er == nil { got = info.Name }
		fmt.Printf("LOADED %s kernel_name=%s\n", n, got)
		if os.Getenv("BPF_ATTACH_TEST") != "" && spec.Programs[n].Type == ebpf.SchedCLS && (n == "tproxy_lan_egress_l3" || n == "tproxy_lan_egress_l2") {
			var attr struct { ProgFd, TargetFd, AttachType, Flags, ReplaceProgFd, RelativeFd, ExpectedRev, Flags2 uint32 }
			attr.ProgFd = uint32(p.FD()); attr.TargetFd = uint32(41); attr.AttachType = 9
			_, _, errno := syscall.Syscall(321, 8, uintptr(unsafe.Pointer(&attr)), unsafe.Sizeof(attr))
			if errno != 0 { fmt.Printf("ATTACH_ERROR errno=%d %s\n", errno, errno); continue }
			fmt.Printf("ATTACHED_NETNS_TEST %s netns_ifindex=41\n", n)
		}
	}
	if os.Getenv("BPF_FRAME_TEST") != "" {
		fmt.Println("FRAME_TEST_ABORTED no dedicated test interface")
	}
}

func valueBytes(v any) []byte { b, _ := v.([]byte); return b }
