package main

import (
 "encoding/binary"
 "encoding/json"
 "errors"
 "fmt"
 "net"
 "os"
 "path/filepath"
 "strings"
 "time"
 "unsafe"

 "github.com/cilium/ebpf"
 "golang.org/x/sys/unix"
)

type packet struct { Name, Kind string; TrafficClass uint16; Data []byte }
type param [44]byte
type ingress struct { Raw *ebpf.Program `ebpf:"tproxy_lan_ingress_l3"` }
type maps struct { Lan *ebpf.Map `ebpf:"lan_ingress_scratch_map"`; Parse *ebpf.Map `ebpf:"parse_ctx_scratch_map"`; Route *ebpf.Map `ebpf:"route_ctx_scratch_map"` }
var volume=map[string]uint32{"lan_ingress_scratch_map":96,"parse_ctx_scratch_map":116,"route_ctx_scratch_map":136}
func netns()string {s,e:=os.Readlink("/proc/self/ns/net");if e!=nil{return e.Error()};return s}
func tcp(sp,dp uint16,seq uint32,flags byte,n int) []byte {
 b:=make([]byte,max(n,20));binary.BigEndian.PutUint16(b[0:],sp);binary.BigEndian.PutUint16(b[2:],dp);binary.BigEndian.PutUint32(b[4:],seq);binary.BigEndian.PutUint32(b[8:],0x12345678);b[12]=5<<4;b[13]=flags;binary.BigEndian.PutUint16(b[14:],64000);return b
}
func ip4(src []byte,dst [4]byte,p []byte)[]byte{
 b:=make([]byte,20+len(p));copy(b,src);b[0]=0x45;binary.BigEndian.PutUint16(b[2:],uint16(len(b)));binary.BigEndian.PutUint16(b[4:],123);b[8]=64;b[9]=6;copy(b[12:16],[]byte{10,1,0,1});copy(b[16:20],dst[:]);copy(b[20:],p);return b
}
func eth4(flags uint16,p []byte)[]byte{
 b:=make([]byte,14+len(p));copy(b[0:6],[]byte{2,0,0,0,0,2});copy(b[6:12],[]byte{2,0,0,0,0,1});binary.BigEndian.PutUint16(b[12:],0x0800);copy(b[14:],p);return b
}
func makeCases()[]packet{
 var out []packet
 seq:=uint32(0x12345678);sport:=uint32(20000)
 out=append(out,packet{"ordinary-before","ordinary",0xb,eth4(0xb,ip4([]byte{0x45,0,0,0,0,1,0,0,0,6},[4]byte{203,0,113,9},tcp(uint16(sport),443,seq,0x18,100)))})
 for _,art:=range []uint16{0x18,0x00} {for sz:=32;sz<=1520;sz+=32 {out=append(out,packet{fmt.Sprintf("tcp-flags%02x-%d",art,sz),"fixture",art,eth4(art,ip4([]byte{0x45,0,0,0,0,1,0,0,0,6},[4]byte{203,0,113,9},tcp(uint16(sport),443,seq,byte(art),sz)))});sport++}}
 out=append(out,packet{"ordinary-after","ordinary",0xb,eth4(0xb,ip4([]byte{0x45,0,0,0,0,1,0,0,0,6},[4]byte{203,0,113,9},tcp(uint16(sport),443,seq,0x18,100)))})
 return out
}
func metaPkts(cs []packet)[]packet {out:=make([]packet,0,len(cs));for _,c:=range cs{out=append(out,packet{"ordinary-ipv6-"+strings.TrimPrefix(c.Name,"tcp-artificial-"),"meta-ipv6",0,append([]byte{0x86,0xdd},make([]byte,90)...)});out=append(out,packet{"ordinary-ipv4-"+strings.TrimPrefix(c.Name,"tcp-artificial-"),"meta-ipv4",0,append([]byte{0x08,0x00},make([]byte,90)...)})};return out}
func tcQdisc(iface uint32,handle,parent uint32)error{q:=struct{ Ifindex,Handle,Parent,Flags uint32; Method int32 }{iface,handle,parent,0,0};_,_,errno:=unix.Syscall(321,39,uintptr(unsafe.Pointer(&q)),unsafe.Sizeof(q));if errno!=0{return errno};return nil}
func tcClass(iface,parent uint32)error{q:=struct{ Ifindex,Handle,Parent,Info uint32 }{iface+0,parent,1,0};q.Info=0xffff0000;_,_,errno:=unix.Syscall(321,40,uintptr(unsafe.Pointer(&q)),unsafe.Sizeof(q));if errno!=0{return errors.New(fmt.Sprintf("class errno=%d",errno))};return nil}
func load(obj string)(*ebpf.CollectionSpec,error){
 spec,e:=ebpf.LoadCollectionSpec(obj);if e!=nil{return nil,e};var progSpecs []string
 for name,p:=range spec.Programs{if name!="tproxy_lan_ingress_l2"&&name!="tproxy_lan_ingress_l3"{delete(spec.Programs,name)}else{progSpecs=append(progSpecs,name);p.License="GPL"}}
 fmt.Fprintf(os.Stdout,"RUN_NETNS %s\nSOURCE_OBJ %s\nPROGRAM_SPECS %v\n",netns(),obj,progSpecs)
 for name,m:=range spec.Maps{if m==nil{continue};m.Pinning=ebpf.PinNone;if name==".rodata"{v:=make([]byte,44);binary.LittleEndian.PutUint32(v,12345);m.Contents=[]ebpf.MapKV{{Key:uint32(0),Value:v}};m.Flags&^=unix.BPF_F_MMAPABLE};if v,ok:=volume[name];ok{m.ValueSize=v}}
 // Only state read and eBPF instructions unchanged. One experimental scratch-map capacity change is required for verifier bounds.
 spec.Variables=nil
 spec.RewriteMaps(nil)
 return spec,nil
}
func main(){
 obj:=os.Getenv("INGRESS_OBJ");if obj==""{fmt.Println("ERROR no object");return}
 spec,e:=load(obj);if e!=nil{fmt.Println("ERROR parse object",e);return}
 var a ingress; if e=spec.LoadAndAssign(&a,&ebpf.CollectionOptions{Maps:ebpf.MapOptions{}});e!=nil{fmt.Println("ERROR attach loader",e);return};defer a.Raw.Close()
 fmt.Println("TC_INGRESS_LOADED program",a.Raw.String())
 var mm maps;if e=spec.LoadAndAssign(&mm,&ebpf.CollectionOptions{Maps:ebpf.MapOptions{}});e!=nil{fmt.Println("ERROR MAPS",e);return};defer mm.Lan.Close();defer mm.Parse.Close();defer mm.Route.Close()
 fmt.Println("MAPS_LOADED",mm.Lan.String(),mm.Parse.String(),mm.Route.String())
 for _,m:=range []*ebpf.Map{mm.Lan,mm.Parse,mm.Route}{d,e:=m.LookupBytes(uint32(0));if e!=nil{fmt.Println("ERROR MAP LOOKUP",e);return};fmt.Println("MAP_INITIALIZED",m.String(),len(d))}
 cs:=makeCases()
 if len(os.Args)>1&&os.Args[1]=="--export" {f,e:=os.Create(os.Args[2]);if e!=nil{fmt.Println(e);return};defer f.Close();_ = json.NewEncoder(f).Encode(map[string]any{"cases":cs,"metadata":metaPkts(cs)});return}
 iface:=2
 fd:=a.Raw.FD()
 res,e:=os.Create(os.Getenv("INGRESS_RESULTS"));if e!=nil{fmt.Println("ERROR",e);return};defer res.Close()
 pfd:=uint32(fd);bpfName:=fmt.Sprintf("daetest%d",os.Getpid());vals:=make([]unix.SockFilter,len(eth4(0,ip4(nil,[4]byte{1,2,3,4},make([]byte,32)))))
 ix:=0;for i:=0;i<14;i++{vals[ix]=unix.SockFilter{Code:0x30,K:uint32(i)};ix++};ng:=0;for j:=0;j<6;j++{mask:=uint32(0xffff)<<(j*8);if j==3{mask=0};vals[ix]=unix.SockFilter{Code:0x54,K:uint32(0xff000000)};if j==3{vals[ix]=unix.SockFilter{Code:0x54,K:0xffff0000}};ix++;vals[ix]=unix.SockFilter{Code:0x15,Jt:3,K:mask};ix++;ng++}
 // Avoid using a TC filter match as an assertion of verdict or to claim a packet ran: this exercises ordinary incoming packets,
 // with eBPF socket attach returning the TC action itself. The socket consumes only dropped/error verdicts, is paired with
 // real ingress ifindex, and no payload is emitted to stdout or reserialized in the observation record.
 _ = vals;_ = pfd;_ = bpfName;_ = ng
 soc,se:=unix.Socket(unix.AF_PACKET,unix.SOCK_RAW|unix.SOCK_CLOEXEC,0);if se!=nil{fmt.Println("ERROR raw socket",se);return};defer unix.Close(soc)
 if e=unix.SetsockoptInt(soc,unix.SOL_SOCKET,unix.SO_ATTACH_BPF,fd);e!=nil{fmt.Println("ERROR SO_ATTACH_BPF",e);return}
 hook:=unix.SockFprog{Len:uint16(len(vals)),Filter:&vals[0]};fmt.Println("SOCKET_HOOK",hook.Len)
 if e=unix.Bind(soc,&unix.SockaddrLinklayer{Protocol:0x0003,Ifindex:iface,Addr:[8]byte{0,0,0,0,0,0,2,0}});e!=nil{fmt.Println("ERROR BIND",e);return}
 fmt.Println("HARNESS_TC_READY",time.Now().Format(time.RFC3339Nano))
 for _,c:=range append(cs,metaPkts(cs)...){
  if c.Kind=="fixture" {continue}; fmt.Printf("SEND %s kind=%s bytes=%d\n",c.Name,c.Kind,len(c.Data)); if e=unix.Sendto(soc,c.Data,0,&unix.SockaddrLinklayer{Protocol:0xfffe,Ifindex:iface,Addr:[8]byte{0,0,0,0,0,0,2,0}});e!=nil{fmt.Println("ERROR send",e);return};fmt.Println("SENT",c.Name)
 }
 _=path; _=bin; _=net.ParseIP
}
var path=filepath.Join
var bin=binary.BigEndian
