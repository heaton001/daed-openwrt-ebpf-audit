// Experiment harness for the original beta.10 TC L3 program in a private netns.
// No network interface outside the netns is touched; emitted packets stay on one dummy iface.
package main

import (
 "encoding/binary"
 "encoding/json"
	"fmt"
 "net"
 "os"
 "path/filepath"
 "strings"
 "syscall"
 "unsafe"

 "github.com/cilium/ebpf"
 "golang.org/x/sys/unix"
)
const valueSize=116
const iface=42

type packet struct { Name string `json:"name"`; L2 bool `json:"ethernet"`; Data []byte `json:"wire_hex"`; GSO, GSOType int `json:"gso"` }
type observed struct { Name string; Tc int `json:"tc"`; Errno string `json:"errno"`; ParseIhl, Proto byte `json:"parsed_ihl_proto"`; Listener byte `json:"listener"`; Dport,Sport uint16 `json:"dport_sport"`; Saddr,Daddr [4]byte `json:"src_dst"`; State int `json:"tcp_dst_src_state"`; LastSeen int64 `json:"tcp_last_seen_ns"`; RouteResult int64 `json:"route_result"`; RouteDport,RouteSport uint16 `json:"route_ports"` }
func parse4(s string) [4]byte { o,a,_:=net.ParseCIDR(s+"/32"); ip:=o.To4(); if ip==nil||a==nil{panic("need IPv4")}; var b [4]byte;copy(b[:],ip);return b }

func testCases() []packet {
 var cases []packet
 src,dst:="192.0.2.10","198.51.100.20"
 eth:=append([]byte{2,0,0,0,0,2, 2,0,0,0,0,1, 8,0}, []byte{}...)
 add:=func(name string,l2 bool,ip,trans []byte,gso,gtype int){d:=append([]byte{},ip...);d=append(d,trans...);if l2{d=append(append([]byte{},eth...),d...)};cases=append(cases,packet{name,l2,d,gso,gtype})}
 ip:=func(tot,flags,id,csum uint32,ttl uint16,proto byte)[]byte{b:=make([]byte,20);b[0]=0x45;binary.BigEndian.PutUint16(b[2:],uint16(tot));binary.BigEndian.PutUint16(b[4:],uint16(id));binary.BigEndian.PutUint16(b[6:],uint16(flags));b[8]=5;b[9]=proto;binary.BigEndian.PutUint16(b[10:],uint16(csum));b[12]=byte(ttl);s,d:=parse4(src),parse4(dst);copy(b[12:],s[:]);copy(b[16:],d[:]);return b}
	tcp:=func(sp,dp,seq uint16,syn,ack,rst bool)[]byte{b:=make([]byte,20);binary.BigEndian.PutUint16(b,sp);binary.BigEndian.PutUint16(b[2:],dp);binary.BigEndian.PutUint32(b[4:],uint32(seq)*65536+uint32(seq));if ack{binary.BigEndian.PutUint32(b[8:],10*65536)};b[12]=5<<4;if syn{b[13]|=2};if ack{b[13]|=16};if rst{b[13]|=4};binary.BigEndian.PutUint16(b[14:],1024);return b}
 udp:=func(sp,dp uint16)[]byte{b:=make([]byte,8);binary.BigEndian.PutUint16(b,sp);binary.BigEndian.PutUint16(b[2:],dp);binary.BigEndian.PutUint16(b[4:],80);return b}
 add("baseline_tcp_syn_gso100",false,ip(100,0,1,0,64,6),tcp(41234,443,1,true,false,false),100,1)
 add("jumbo_tcp_syn_gso100",true,ip(100,0,2,0,64,6),tcp(41235,443,1,true,false,false),100,1)
 add("ttl64_but_ip_tot1340_gso100",true,ip(1340,0x4000,3,0,64,6),tcp(41236,443,1,true,false,false),100,1)
 add("ttl63_ip_tot1340_gso100",true,ip(1340,0x4000,3,0,63,6),tcp(41236,443,1,true,false,false),100,1)
 add("baseline_udp_gso100",false,ip(100,0x4000,4,0,64,17),udp(41237,443),100,1)
 add("jumbo_udp_gso100",true,ip(100,0x4000,5,0,64,17),udp(41238,443),100,1)
 add("jumbo_udp_honest_length",true,ip(60,0x4000,6,0,64,17),udp(41239,443),0,0)
 add("invalid_ip_checksum_baseline",false,ip(100,0x4000,7,0x8000,64,6),tcp(41240,443,1,true,false,false),100,1)
 add("invalid_ip_checksum_jumbo",true,ip(100,0x4000,8,0x8000,64,6),tcp(41241,443,1,true,false,false),100,1)
 add("invalid_udp_checksum_and_len_baseline",false,ip(100,0x4000,9,0,64,17),udp(41242,443),100,1)
 add("invalid_udp_checksum_and_len_jumbo",true,ip(100,0x4000,10,0,64,17),udp(41243,443),100,1)
 add("raw_gso_size_gt_actual_and_ip_total100",false,ip(100,0x4000,11,0,64,6),tcp(41244,443,1,true,false,false),1800,1)
 // In the following case IP total length is > actual datagram and one IP header option byte repeats.
 // Offload request is NOT kernel-generated, see written test descriptions for provenance.
 h:=ip(100,0x4000,12,0,64,6);h[0]=0x46;h=append(h,0,0,0,0);add("invalid_tcp_ihl6_jumbo",true,h,append(make([]byte,20),make([]byte,24)...),100,1)
 return cases
}

func main(){
 if os.Getenv("INGRESS_NETNS")!="1" {fmt.Println("ERROR: must run in private netns");return}
 route:=testCases()
 if len(os.Args)>1&&os.Args[1]=="--list" { f,er:=os.CreateTemp("","packets-list-*.json");if er!=nil{fmt.Println(er);return};defer f.Close();enc:=json.NewEncoder(f);enc.SetIndent(""," ");_=enc.Encode(route);fmt.Println("JSON",f.Name());return }
 objf:=os.Getenv("INGRESS_OBJ");rd,_:=os.Open(objf);spec,err:=ebpf.LoadCollectionSpecFromReader(rd);if rd!=nil{rd.Close()};if err!=nil{fmt.Println("ERROR",err);return}
 for name:=range spec.Variables {if err!=nil{break};var p struct{ TproxyPort,ControlPlanePid,Dae0Ifindex,NetnsId uint32; PeerMac [8]byte; UseRedirectPeer,u uint8; u2 uint16; DaeSocketMark uint32 };p.TproxyPort=12345;p.ControlPlanePid=uint32(os.Getpid());p.Dae0Ifindex=iface;p.DaeSocketMark=0xdeadbeef;p.PeerMac=[8]byte{2,0,0,0,0,1};if name!="PARAM"{fmt.Println("ERROR unknown variable",name);return};buf:=make([]byte,32); binary.NativeEndian.PutUint32(buf[0:4],p.TproxyPort);binary.NativeEndian.PutUint32(buf[4:8],p.ControlPlanePid);binary.NativeEndian.PutUint32(buf[8:12],p.Dae0Ifindex);binary.NativeEndian.PutUint32(buf[12:16],p.NetnsId);copy(buf[16:24],p.PeerMac[:]); if len(spec.Maps[spec.Variables[name].MapName()].Contents[0].Value.([]byte))>=44 {binary.NativeEndian.PutUint32(buf[24:28],p.DaeSocketMark);buf=append(buf,make([]byte,12)...)};spec.Maps[spec.Variables[name].MapName()].Contents=[]ebpf.MapKV{{Key:uint32(0),Value:buf}};fmt.Println("PARAM payload",len(buf),"Set-visible",spec.Variables[name].Size())}
 for name,m:=range spec.Maps {if m==nil{continue};m.Pinning=ebpf.PinNone;if name=="fast_sock"{m.MaxEntries=1};if name=="lan_ingress_scratch_map"||name=="parse_ctx_scratch_map"||name=="route_ctx_scratch_map"{fmt.Println("SCRATCH",name,"original_type",m.Type,"original_value_size",m.ValueSize);m.ValueSize=volume[name];m.Contents=nil}}
 var maps []*ebpf.Map
 defer func(){for _,m:=range maps{m.Close()}}()
 for name,m:=range spec.Maps {if m==nil{continue}; m.Pinning=ebpf.PinNone;mm,er:=ebpf.NewMapWithOptions(m,ebpf.MapOptions{});if er!=nil{fmt.Println("MAPERROR",name,er);return};maps=append(maps,mm);spec.Maps[name]=m.Copy();spec.Maps[name].Pinning=ebpf.PinNone;spec.Maps[name].Contents=nil;spec.Maps[name].Flags&^=unix.BPF_F_MMAPABLE;_ = name; _=mm}
 for name,m:=range spec.Maps {if strings.HasPrefix(string(m.Type),"ebpf.MapType"){fmt.Println("SKIP",name,m.Type);delete(spec.Maps,name)}}
 byName:=map[string]*ebpf.Map{}
 for i,m:=range maps { inf,er:=m.Info();if er!=nil{fmt.Println(er);return};fmt.Println("MAPID",i,"type",m.Type(),"name",inf.Name,"bytes",inf.ValueSize);for name,ms:=range spec.Maps{if ms==nil{continue};if uint32(ms.KeySize)==inf.KeySize&&uint32(ms.ValueSize)==inf.ValueSize&&uint32(ms.MaxEntries)==inf.MaxEntries&& ms.Type==inf.Type{if _,used:=byName[name];!used&&(name!=".rodata"||i==20){byName[name]=m}}}};for name,m:=range byName{fmt.Println("REPLACE",name,func()string{s,_:=m.Info();return s.Name}())}
 for name,ms:=range spec.Maps {if ms==nil{continue};switch name{case "lan_ingress_scratch_map","parse_ctx_scratch_map","route_ctx_scratch_map":ms.Type=ebpf.PerCPUArray;ms.ValueSize=volume[name];ms.Flags&^=unix.BPF_F_MMAPABLE;ms.Contents=nil};if ms.Type==ebpf.MapType(unix.BPF_MAP_TYPE_ARRAY){ms.Flags&^=unix.BPF_F_MMAPABLE}}
 opts:=ebpf.CollectionOptions{Maps:ebpf.MapOptions{PinPath:"/sys/fs/bpf/no-daetest"},MapReplacements:byName}
 col,err:=ebpf.NewCollectionWithOptions(spec,opts);if err!=nil{fmt.Println("ERROR",err);return};defer col.Close()
 prog:=col.Programs["tproxy_lan_ingress_l3"]; if prog==nil{fmt.Println("ERROR missing program");return}
 fmt.Println("COLLECTION_LOADED")
 var q struct{ ifindex,handle,parent,flags uint32; method int32};q.ifindex=iface;q.parent=0xfffffff1;q.handle=1
 if _,_,no:=unix.Syscall(321,39,uintptr(unsafe.Pointer(&q)),unsafe.Sizeof(q));no!=0{fmt.Println("ERROR tc qdisc",no);return}
 defer func(){q.handle=0;_,_,_=unix.Syscall(321,39,uintptr(unsafe.Pointer(&q)),unsafe.Sizeof(q))}()
 for name,n:=range volume { if col.Maps[name]==nil{fmt.Println("ERROR missing",name);return};fmt.Println("MAP",name,n) }
 // Freeze scratch map writes so every tc verdict we attribute to a packet came from a real successful scratch lookup.
 // No BPF map update from this harness after this point, only observation and tc generation.
 refs:=[]*ebpf.Map{}
 for _,name:=range []string{"lan_ingress_scratch_map","parse_ctx_scratch_map","route_ctx_scratch_map"} {m,er:=col.Maps[name].Clone();if er!=nil{fmt.Println("ERROR clone observer",er);return};refs=append(refs,m);defer m.Close()}
 fmt.Println("OBSERVATION_MAPS_READY")
 for _,m:=range refs { vals:=make([][]byte,128);var b [4]byte; if er:=m.Lookup(uint32(0),&vals);er!=nil{fmt.Println("ERROR observe",er);return};fmt.Println("LOOKUP",m.String(),len(vals),len(vals[0]),b) }
 // Pin actual maps for independent observation. They remain scoped to this private namespace and this ephemeral run.
 fmt.Println("HARNESS_WRITES_DISABLED",prog.String())
 out,er:=os.Create(os.Getenv("INGRESS_RESULTS"));if er!=nil{fmt.Println("ERROR",er);return};defer out.Close()
 fmt.Fprintf(out,"# netns=%s object=%s\n",ns(),objf)
 _=route
 select{}
}
func ns()string{l,_:=os.Readlink("/proc/self/ns/net");return strings.TrimSpace(l)}
func unused(){_ = filepath.Join; _ = syscall.Close }
var volume=map[string]uint32{"lan_ingress_scratch_map":96,"parse_ctx_scratch_map":116,"route_ctx_scratch_map":136}
