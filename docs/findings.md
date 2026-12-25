# daed 全功能审计记录（2026-12-25）

## 2026-12-25 00:14:59 +08:00 · daed 全功能审计（未完成）

- 目标：路由器 daed + luci-app-daede，完整审核、修复、复测，再汇报；本轮没有修改固件包、UCI、代理配置或业务订阅。
- 已实测：路由器 SSH、架构 aarch64_generic、内核 6.6.144。已安装 daed 2026.12.15-r1 与 luci-app-daede 1.18.0-r1；daed-guard 与 daed 在运行（仅 REST/GraphQL 9770 前的 2023 本地管理 API 健康可回 `{"data":{"healthCheck":1}}`）。
- 已实测：`/usr/bin/dae` 不存在、无独立 dae-core 进程；与已运行 daed-guard 无关的一次控制台 `type=info` 输出显示 dae-core 创建 veth、加载 eBPF/路由后以 `Exiting: listen tcp 0.0.0.0:2023: bind: address already in use` 退出并卸载 owned hook。不要用此输出当作 dae 成功启动或 CLI 复现的证明。
- 已实测：`/sys/fs/bpf/dae` 与 `/sys/fs/bpf/daed` 空；`ip rule` 表 354 是 utun（OpenClash）不是 daed；`dae0` 不存在；部署脚本 `/usr/bin/daed-guard` 仅启动 daed UI/API。没有验证 daed 数据面接管、真实出口或重启持久性。
- 当前不能把 `healthCheck=1`、旧截图、或本地代理/OpenClash 路径当作 daed 端到端验收。本次没有擅自安装缺少的独立引擎或覆盖线上代理链路。
- 下一步：确认正确的 dae-core / 发行包与启动分离，带可回滚备份修复服务包装、端口冲突、防火墙与持久化，并在隔离测试下验证重启、DNS、TCP/UDP、真实出口和事无巨细的 UI 功能。正式写入知识库需由「知识库」bot 审核后执行。

## 证据来源

- 只读 SSH probe 2026-12-25 00:10–00:14 +08:00，含 ip rule、/sys/fs/bpf/daed、service daed status、/proc/27442/cmdline、opkg status daed、/var/log/daed/daed.log 的脱敏查看。
- 控制台 daed-guard --help 探测触发了一个短生命周期子进程，其可见诊断包含 2023 端口占用与 hook 卸载。没有重启、配置或替换任何服务，也不声称复现了该底层输出。

## 阶段 2026-12-25 kernel load milestone (2026-12-25T12:29:47)

已实测目标：Windows LLVM21.1.8 编译上一阶段 tproxy.c → WSL2 Linux 6.18.58.1-microsoft-standard-WSL2 → Go/cilium-eff 0.20.0 真实 ELF 解析和 BPF 加载。实际输出：spec programs=18 maps=22，COLLECTION_LOADED，18 条 LOADED。仅 symlink-free 私有 map、TPROXY=12345、netnsId/ifindex 合成参数（本次没有 dataplane attach）。边界：没有修改用户 WSL 网络/接口/路由，未证明生产数据面修复；该 ELF 的 PARAM 符号 32 字节、.rodata 实际 44 字节、原 Go helpers 给出正确 44 字节；实验直接写已分配 .rodata 44 字节，未修改 ELF 机器指令。下一步：隔离 netns 实验验证病态帧与边界，不能把此结果称作产品修复（尚未实现）。记录日志 cache/runlogs/kernel-tproxy-v2.txt。

## 阶段 2026-12-25 WSL private TC observation scaffolding
已实测：unshare -n 中 dummy wan 设置地址/up 成功，未改宿主netns接口；实验 loader 已验证内核真实加载18程序和22maps。观察层草稿目前 map replacement 用 Ker 名匹配时 .rodata removed，未完成 tc attach。Widen lan_ingress_scratch_map=96 parse=116 route=136 时再次报 invalid access to map value value_size=116 off=128。下一步修复实验仅观察 map 装载：.rodata 原保留、改用正确名字匹配、或避开对参数的替换二次解析，不能把实验 scaffold 当产品修复。

## 2026-12-25T12:59:47+08:00 · 证据边界补充

- 已实测：Windows Go 从 bpf_verify/kernelprobe 源代码以 GOOS=linux GOARCH=amd64 重建 5,255,558 字节 ELF，退出 0；WSL Ubuntu-24.04 中以 BPF_EXPERIMENT=1 调用重建程序与 verify-tproxy-stripped.o，sha256 81295ac9502eb5f64c26e485b08dd7153098dac18aedbfcd2f671b0e2633a8e5、原 ELF 204,248 字节；内核加载 18 个程序/22 张图后退出 0。日志 cache/runlogs/kernel-rebuild-current.txt。边界：仅为实验加载器 + 合成 PARAM 数据；未附加到真实接口、未发包、未改产品文件或路由器运行态。不能当作产品数据面修复或通过验收；rc=True 是 WSL 管道里 echo 的字面串，不是退出码依赖。
- 已查：dataprober、sketch.go、parseprobe 和 tcprobe 都是未完成的实验脚手架：它们修改 map 类型/大小、使用合成 POLL/假程序/不完整 socket 接入或没有实际数据，不能当成 bug 修复、真实动作或产品验收。未执行任何会在主机或路由器上附加/更动网络的行为。
- 待办：产物是否能修复或再试验需产品源码级设计与安全受控回归；目前无产品修复补丁、无生产完成结论。不得用链路加载成功替代真实解析/路由/TCP/UDP/DNS/UI/重启验收。
