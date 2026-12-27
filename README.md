# 应急轻 YingJiLite 2.0

**问渠安全实验室 WenQuSec 出品 · Windows x64 · MIT 开源**

一键排查 Windows 主机。按进程实例整理文件写入、模块加载、启动配置与网络活动，保留时间线和原始证据。无需事先提供样本。单个 EXE，报告生成到桌面。

[组织主仓库](https://github.com/WenQuSec/YingJiLite) · [个人副本](https://github.com/yishuizhe/YingJiLite)

[下载 Windows 单 EXE](https://github.com/WenQuSec/YingJiLite/releases/latest)

## 目录

[使用](#使用) · [报告怎么读](#报告怎么读) · [检测范围](#检测范围) · [源码构建](#源码构建) · [测试](#测试) · [边界与隐私](#边界与隐私) · [许可](#许可)

## 使用

1. Windows 10/11 x64，安装系统自带的 Windows PowerShell 5.1 与 .NET Framework 4.8。
2. 以管理员身份运行 `YingJiLite.exe`，选择回溯时间，点击检查。检查通常需要数分钟，耗时随文件数量、权限和系统负载变化。
3. 打开桌面 `应急轻报告\IR-时间-随机标识\report.html`。

交付时只需 EXE。运行中内嵌脚本在进程内执行，不释放 PS1、辅助 DLL，不启动 powershell.exe，不在现场动态编译 C#。报告目录仍会产生 HTML、JSON、ETL 与日志，它们是取证成果。

命令行检查（默认回溯 72 小时）：

```powershell
.\YingJiLite.exe --scan C:\IR-Reports
```

已有本工具生成的证据可以离线回放；这是开发与复核入口，日常一键检查无需提供样本：

```powershell
.\YingJiLite.exe --scan C:\IR-Replay C:\Evidence\evidence.json
```

## 报告怎么读

先看首页的风险与检查完整性。红色表示有需要优先核验的高风险证据，黄色表示异常待核实、历史线索或检查有缺口。绿色仅表示本轮核心检查完成且未见明确异常。出现风险时也会同时显示采集缺口。

1. **攻击链与核验**按时间列出父子进程、文件写入、注册表变更和通信活动。无确切时间的配置、模块快照单独标注。历史记录和当前状态分别展示。
2. **落地文件**区分写入、存在、加载和静态引用。进程路径相同不能证明两次运行使用了同一份文件。
3. **权限维持**核对计划任务完整路径、注册表键和值名、服务名及启动账号。不要因为两条任务都用同一个解释器就一起处置。
4. **网络证据**在未命中异常规则时也可独立查看。查询失败、解析成功、连接尝试、已建立连接、入站与静态字符串分别记录。地址与域名默认都需要复核，未验证归属的连接不会附到具体进程。

报告目录包含 `evidence.json`（采集证据）、`analysis.json`（发现与关系）、`chains.json`（按对象导出的时间线）、`response-plan.json`（人工核验）、`network-evidence.json`（独立网络记录）和 `manifest.json`（文件 SHA-256）。页面对长列表作摘要，完整记录以证据数据为准。JSON 中的时间优先保留 UTC，报告按 UTC+8 展示。

## 检测范围

- 进程路径、命令行、启动时间与模块。当前实例以 PID、映像及创建时间交叉确认，历史事件按 Sysmon ProcessGuid 关联，沿明确的父子标识最多追踪三层。
- Windows Security 4688 与 Sysmon 进程创建记录。若系统未开启命令行审核或日志已轮转，只能使用实际留存的数据。
- 注册表启动项、服务、计划任务、WMI 永久事件订阅及常见加载位置。
- 实际加载 DLL、隐藏目录、签名摘要异常、伪装或编码 PE、脚本执行线索。
- 实时 TCP/UDP、DNS 缓存与 DNS/AFD ETW 观察；断网时也保留能观察到的失败 DNS。
- 非映像可执行内存与线程起点、主映像差异、已有 USN 与执行/崩溃历史。
- 挖矿参数、可疑执行、历史安全告警及可核验的对象关联。

采用通用证据与行为规则，不内置本次样本名称、哈希或 C2答案。缺少运行、通信或历史日志时，无法补出不存在的证据。DNS缓存不含进程归属；静态地址不等同已成功连接的C2。

## 源码构建

需要 Windows x64、.NET Framework 4.8、Windows PowerShell 5.1、Python 3.10+。无需 NuGet、额外 Python 包或其他版本的本项目。

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\build.ps1
```

输出到新的 `build-时间-随机标识` 目录。只分发 `YingJiLite.exe`；`payload.bin` 是构建中间资源，已嵌入 EXE。脚本拒绝复用已有构建目录，保留所有输入和中间文件。

`src/scripts` 是取证与规则源码，`src/native` 是预编译只读探测器，`src/Collector.cs` 创建进程内 PowerShell 运行空间，`assets` 包含界面、原始盾牌图标与实验室标识。压缩用于减小体积，不提供保密或防逆向保证。

## 测试

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tests\smoke.ps1 -Binary .\build-目录\YingJiLite.exe
```

再用新的输出目录做采集边界测试，并用不同种子重放合成事件。

```powershell
.\tests\collection.ps1 -Binary .\build-目录\YingJiLite.exe -Work .\test-output-scope
.\tests\regression.ps1 -Binary .\build-目录\YingJiLite.exe -Output .\test-output-replay -Seed 731029
```

在 Windows PowerShell 5.1 下执行。每次选用全新目录。测试在本地生成无害文件与事件数据，覆盖乱序日志、同路径多实例、共享解释器、历史执行、网络归属、检查缺口与清单校验。回放不执行记录里的程序或命令。测试通过只说明这些输入符合预期，不能换算为真实检出率。

主仓库 main 分支推送还会在 GitHub 托管的 Windows 测试机上执行一次只读采集。工作流仅提供构建程序和汇总统计，不上传测试机的取证目录。

## 边界与隐私

仅采集和给出人工核验计划，不自动删除、隔离、结束进程、清日志或修改服务/注册表。ETW 使用本工具创建的观察会话，结束时停止自己的会话。Windows 签名验证组件可能按系统策略联网；本工具无云端上传接口。

无法保证识别所有病毒、银狐、后门或无文件攻击，也不提供勒索解密与恢复。内核隐匿、已消失的网络记录、日志未启用和权限受限都可能造成漏检。启发式异常需人工核实，合法插件、调试器和运维脚本可能命中。

报告包含主机、账户、路径、命令和通信数据，请在本地保管，公开前脱敏。本仓库不包含真实应急报告、恶意样本、虚拟机、账户凭据或个人数据。

## 许可

源码使用 [MIT](LICENSE)。Lucide 图标使用 ISC，见 [第三方说明](THIRD_PARTY_NOTICES.md)。实验室名称与标识用于标示项目来源，不表示对第三方修改版背书。
