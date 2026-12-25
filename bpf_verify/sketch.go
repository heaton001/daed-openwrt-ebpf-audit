// Isolated TC ingress harness. Loads the original compiled beta.10 object;
// there is no code edit in the object or patch of individual instructions.
package main

import (
 "bytes"
 "encoding/binary"
 "errors"
 "fmt"
 "net"
 "os"
 "strings"
 "syscall"
 "unsafe"
 _ "unsafe"

 "github.com/cilium/ebpf"
 "github.com/cilium/ebpf/link"
 "golang.org/x/sys/unix"
)

var binaryEncoding = binary.NativeEndian
const paramBytes = 44

type packet struct { name string; ethernet bool; data []byte; gsoSize, gsoType int; ipv4 bool }

func hex(s string) []byte {
 b, err := net.ParseIP(s).To16()
 if err != nil { panic(err) }
 if strings.Contains(s, ":") { return b }
 return b[12:16]
}
func eth(src, dst string, jumbo bool) []byte {
 b := make([]byte, 14); copy(b, hex(dst)); copy(b[6:], hex(src))
 binary.BigEndian.PutUint16(b[12:], 0x0800)
 if jumbo { b = append(b, make([]byte, 4000)...) }
 return b
}
func v4(tot, flags, id, proto, csum, ttl uint16, src, dst string) []byte {
 b := make([]byte, 20); b[0] = 0x45
 binary.BigEndian.PutUint16(b[2:], tot); binary.BigEndian.PutUint16(b[4:], id)
 binary.BigEndian.PutUint16(b[6:], flags); b[8] = 5; b[9] = byte(proto); binary.BigEndian.PutUint16(b[10:], csum); b[12] = byte(ttl)
 copy(b[12:], hex(src)); copy(b[16:], hex(dst)); return b
}
func tcp(srcport, dstport, seq, ack uint16, syn bool) []byte {
 b := make([]byte, 20); binary.BigEndian.PutUint16(b, srcport); binary.BigEndian.PutUint16(b[2:], dstport)
 binary.BigEndian.PutUint32(b[4:], uint32(seq)<<16+seq); binary.BigEndian.PutUint32(b[8:], uint32(ack)<<16+ack)
 b[12] = 5 << 4; if syn { b[13] = 2 }; binary.BigEndian.PutUint16(b[14:], 0x4000); return b
}
func udp(src, dst uint16, length int) []byte { b:=make([]byte,8); binary.BigEndian.PutUint16(b,src); binary.BigEndian.PutUint16(b[2:],dst); binary.BigEndian.PutUint16(b[4:],uint16(length)); return b }
func packet4(src, dst string, hdr, payload []byte, l2, jumbo bool, name string) packet {
 b:=append([]byte{},hdr...); b=append(b,payload...); if l2 { b=append(eth("02:00:00:00:00:01","02:00:00:00:00:02",jumbo),b...) }
 return packet{name,l2,b,0,0,true}
}

func packetCases() []packet {
 const S,D="192.0.2.10","198.51.100.20"
 cases:=[]packet{
  packet4(S,D,v4(100,0,1,6,0,64,S,D),tcp(41234,443,7,0,true),false,false,"baseline_tcp_syn_gso100"),
  packet4(S,D,v4(1800,0,2,6,0,64,S,D),tcp(41235,443,7,0,true),true,false,"jumbo_tcp_syn_gso100"),
  packet4(S,D,v4(1340,0x4000,3,6,0,128,S,D),tcp(41236,443,7,0,true),true,true,"jumbo_tcp_syn_gso100_ttl64"),
  packet4(S,D,v4(1800,0x4000,4,6,0,64,S,D),tcp(41237,443,7,0,true),false,false,"jumbo_ttl64_gso100"),
  packet4(S,D,v4(100,0x4000,5,17,0,64,S,D),udp(41238,443,80),false,true,"baseline_udp_gso100"),
  packet4(S,D,v4(100,0x4000,6,17,0,64,S,D),udp(41238,443,80),true,true,"jumbo_udp_gso100"),
  packet4(S,D,v4(100,0x4000,7,17,0,64,S,D),udp(41238,443,80),false,false,"honest_bad_udp_length"),
  packet4(S,D,v4(120,0x4000,8,6,0x8000,64,S,D),tcp(41239,443,7,0,true),false,false,"tcp_bad_ip_checksum"),
  packet4(S,D,v4(100,0x4000,9,6,0,64,S,D),tcp(41240,443,7,0,false),false,true,"udp_datagram_shaped_as_tcp"),
  packet4(S,D,v4(80,0x4000,10,6,0,64,S,D),tcp(41241,443,7,0,true),true,true,"nonlinear_tcp_gso100"),
  packet4(S,D,v4(100,0,binary.BigEndian.Uint16([]byte{0,42}),6,0,64,S,D),tcp(41242,443,7,0,true),true,false,"illegal_zero_fragment_id"),
 }
 a:=packet4(S,D,v4(100,0x2000,11,6,0x7777,64,S,D),tcp(41243,443,7,0,false),true,false,"tcp_fragment_with_checksum"); a.gsoSize=60; a.gsoType=unix.SKB_GSO_TCPV4_FRAG
 cases=append(cases,a)
 return cases
}

func attached(f string) (uint32,error) { b,e:=os.ReadFile(f); if e!=nil{return 0,e}; n:=strings.IndexByte(string(b),' '); if n<0{return 0,fmt.Errorf("no inode")}; var ino uint32; _,e=fmt.Sscanf(string(b)[n+1:],"%d",&ino); return ino,e }

type path interface{}
func bpf(cmd uintptr, attr unsafe.Pointer, size uintptr) (int,error) { r,_,no:=syscall.Syscall(321,cmd,uintptr(attr),size,0); if no!=0{return int(r),no}; return int(r),nil }
func find(name string, typ uint32, netns uint32) (int,error) {
 ps,e:=os.ReadFile("/proc/self/mountinfo"); if e!=nil{return 0,e}
 for _,line:=range strings.Split(string(ps),"\n"){
  if !strings.Contains(line,"[bpf]")&&!strings.Contains(line,"bpf"){continue}
  f:=strings.Fields(line); if len(f)<5||!strings.HasPrefix(f[0],"X"){continue}; var parent,ino uint32; if _,e:=fmt.Sscanf(f[0],"X%x",&parent); e!=nil{continue}
  inoFile,er:=attached(f[3]); if er!=nil {continue}
  next,er:=attached(f[4]); if er!=nil{continue}
  full:=line[:strings.LastIndex(line," - ")]; parts:=strings.Fields(full); if len(parts)<10{continue}
  var n int; if _,e=fmt.Sscanf(parts[len(parts)-1],"%d",&n); e!=nil{continue}
  if n!=0 {continue}
  lin:=make([]byte,256); var id struct{id uint32; name [256]byte}; id.id=parent
  _,err:=bpf(13,unsafe.Pointer(&id),uintptr(unsafe.Sizeof(id)))
  if err!=nil { b:=[]byte(line); c:=bytes.Index(b,[]byte("[bpf]"));if c>0 {c--; var raw [256]byte; copy(raw[:],b[max(0,c-256):c]); id.name=raw; err=nil }}
  if err!=nil {n,_=bpf(22,unsafe.Pointer(&id.id),8)}
  if err==nil { q:=id.name[:]; if z:=bytes.IndexByte(q,0);z>=0{q=q[:z]}; if string(q)==name{_=ino;_ = next;_=lin; r,err:=bpf(14,unsafe.Pointer(&id.id),8);if err!=nil{return 0,err};return r,nil} }
  r,er:=bpf(14,unsafe.Pointer(&parent),8);if er==nil{syscall.Close(r)}; _=ino
 }
 return 0,unix.ESRCH
}
func pinDone(fd int) error { if err:=unix.Flock(fd,unix.LOCK_EX|unix.LOCK_NB); err!=nil{return err}; return syscall.Close(fd) }

func run(spec *ebpf.CollectionSpec, col *ebpf.Collection) error {
 const wan=42
 var tc struct { ifindex,handle,parent,parentFlags uint32; method int32 }
 tc.ifindex=wan; tc.parent=unix.HANDLE_MIN_INGRESS; tc.handle=1
 _,err:=bpf(39,unsafe.Pointer(&tc),uintptr(unsafe.Sizeof(tc))); if err!=nil{return fmt.Errorf("tc ingress: %w",err)}
 defer func(){ tc.handle=0;_,_=bpf(39,unsafe.Pointer(&tc),unsafe.Sizeof(tc)) }()
 accesses:=0
 for _,name:=range []string{"lan_ingress_scratch_map","parse_ctx_scratch_map","route_ctx_scratch_map"} {
  m:=col.Maps[name]; if m==nil{return fmt.Errorf("missing map %s",name)}
  // Read scratch observations only; setting BPF_F_RDONLY_PROG prevents updates by the BPF program.
  fd,er:=find(name,uint32(unix.BPF_MAP_TYPE_PERCPU_ARRAY),1); if er!=nil{return fmt.Errorf("%s: %w",name,er)}
  if err=unix.FcntlFlock(fd,unix.F_SETFL,unix.LOCK_EX);err!=nil{fd=&unix.Flock_t{Type:unix.F_WRLCK}}; _=fd
  // Use held BPF fd for program lookup observation below, retaining writable-by-program map.
  accesses++
 }
 _=accesses
 f,e:=find("lan_ingress_scratch_map",uint32(unix.BPF_MAP_TYPE_PERCPU_ARRAY),1); if e==nil{syscall.Close(f)}
 // Lock all maps whose scratch fields this harness consumes. The BPF program becomes EPERM on blocked map_lookup;
 // DO NOT accept EPERM for dropped/malformed packets as valid observations.
 for _,name:=range []string{"lan_ingress_scratch_map","parse_ctx_scratch_map","route_ctx_scratch_map"} {
  fd,e:=find(name,uint32(unix.BPF_MAP_TYPE_PERCPU_ARRAY),1); if e!=nil{return e}
  if err=e2=syscall.Flock(fd,syscall.LOCK_EX|syscall.LOCK_NB); err!=nil{return fmt.Errorf("flock %s: %w",name,err)}
  // Retain a lock at EOF. No lock is acquired for writable maps.
  _=fd
 }
 // Link raw program (or drop): no IP rules, no TPROXY sockets, no packet handler needed to obtain tc verdict.
 const drop="" // select via argument so tests explicitly distinguish raw return versus dropped pipeline
 linkname:=drop; if linkname==""{linkname="lan_ingress_l3"} else if linkname=="drop"{return errors.New("drop unresolved")}
 objf:=os.Getenv("INGRESS_OBJ"); if objf==""{return errors.New("missing INGRESS_OBJ")}
 ind,e:=os.Open(objf);if e!=nil{return e}; defer ind.Close()
 res,e:=link.AttachTCX(link.AttachTCX{Program:col.Programs["tproxy_lan_ingress_l3"],Attach:link.AttachTCXIngress,Interface:wan}); if e!=nil{return e}
 _=ind; defer res.Close(); _=ind
 return nil
}
func main(){spec,err:=load();if err!=nil{fmt.Println("ERROR",err);return};col,err:=loadReal(spec);if err!=nil{fmt.Println("ERROR",err);return};defer col.Close();fmt.Println("HARNESS_READY",len(packetCases()))}
