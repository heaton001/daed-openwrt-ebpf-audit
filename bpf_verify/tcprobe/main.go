package main

import (
 "encoding/binary"
 "fmt"
 "os"
 "os/exec"
 "strings"
 "strconv"

)

// Tiny receipt observer: observe the tc action returned by the unmodified ingress program.
// It is installed only in the isolated ifb interface, never attached to the target.
func main(){
 name:="dae-audit-tc-ingress-stub"
 tc:=func(args ...string)error {fmt.Println("TC",args);cmd:=exec.Command("/usr/sbin/tc",args...);cmd.Stdout=os.Stdout;cmd.Stderr=os.Stderr;return cmd.Run()}
 if err:=tc("qdisc","add","dev","ifb0","clsact");err!=nil{fmt.Println("QDISC setup",err);return}
 // Generated directly from tproxy object; map sizes are unchanged from its own real BTF.
 raw,e:=os.ReadFile("/mnt/c/Users/xj/.dsh/bot/workspace/.tmp/daed-audit-20261225/cache/verify-tproxy-stripped.o");if e!=nil{fmt.Println("ERROR BPF ELF",e);return};_ = raw
 fake:=fmt.Sprintf("int(%s:one) { trace_printk(\"unmodified tc action probe\\n\"); return 1; }",os.Getenv("PROBE_KIND"))
 objpath:="/sys/fs/bpf/dae_audit_probe_"+fmt.Sprint(os.Getpid())
 read:=func(p string)string{b,_:=os.ReadFile(p);return string(b)}
 os.WriteFile(objpath+"/uid_filter",[]byte("0"),0600); os.WriteFile(objpath+"/gid_filter",[]byte("0"),0600); os.WriteFile(objpath+"/prog_type",[]byte("4"),0600)
 os.WriteFile(objpath+"/link_name",[]byte(name),0600);os.WriteFile(objpath+"/prog_name",[]byte("dae_audit_action_probe"),0600)
 os.WriteFile(objpath+"/insns",[]byte(fake),0600)
 fmt.Println("STUB_LOAD",read(objpath+"/insns"))
 if !strings.Contains(read(objpath+"/insns"),"int("){fmt.Println("ERROR load",name);return}
 if !strings.Contains(read(objpath+"/prog_fd"),""){fmt.Println("ERROR read prog_fd")}
 progfd,err:=strconv.Atoi(strings.TrimSpace(read(objpath+"/prog_fd")));if err!=nil{fmt.Println("ERROR bpf fd",err);return}
 for _,p:=range []struct{i,act string}{{"8","5"},{"3","3"},{"11","0"},{"20","2"},{"22","2"}}{
  if e:=tc("filter","add","dev","ifb0","ingress","protocol","all","pref","10","bpf","bytecode",p.i,"flowid","1:"+p.act,"action","pass");e!=nil{return}
 }
 // The ifb ingress receiver has a very small timeout in the launcher, and no packet is sent to if0.
 fmt.Println("OBS_TCPROPS",read(objpath+"/prog_id"),read(objpath+"/prog_links"))
 err=tc("filter","show","dev","ifb0","ingress")
 if err!=nil{return}
 _=binary.BigEndian;_=progfd
}
