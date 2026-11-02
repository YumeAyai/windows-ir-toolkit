# Windows IR Toolkit

Windows 应急响应取证包：现场采集 → 分析研判 → 证据整理与报告。

## 我该点哪个

| 你在哪 | 做什么 | 点这个 |
|---|---|---|
| 受害 Windows 主机 | 采集现场证据 | `01_collection\run_collect.bat` |
| 分析机 | 拿到新案件，一次跑完 | **`run_pipeline.bat <案件目录>`** |
| 分析机 | 只重出报告（改了规则/想再看） | `03_report\run_report.bat <案件目录>` |
| 分析机 | 只验真、不跑内存插件 | `02_analysis\run_analysis.bat <案件目录> -SkipVolatility` |

分析机上只需要记住 `run_pipeline.bat` 这一个；另外两个是"只做一半"的调试入口。

## 先记住这条

记录时间与操作者 → 隔离网络（不要关机）→ 接入工具包 → **管理员桌面**运行 `01_collection\run_collect.bat` → 等完成 → 只读复制整个案件目录到分析机。

- 不要在受害机上安装分析工具、打开样本、清理文件或反复重启。
- 机器已经关机，就不要为了「采集内存」再次开机，改走磁盘镜像流程。
- **不要在受限沙箱、容器或远程会话里运行采集**。权限被降级后进程列表、WMI、Security 日志会静默失败，采出来的案件「看起来完整」其实是残缺的。

## 三个阶段

| 阶段 | 运行位置 | 输入 | 输出 |
|---|---|---|---|
| `01_collection` | 受害 Windows 主机 | 工具包、现场授权 | `IR-时间戳` 案件目录 |
| `02_analysis` | 隔离分析机 | 案件目录的只读副本 | `<案件名>-analysis` |
| `03_report` | 分析机 | 案件目录 + analysis 输出 | `<案件名>-report` |

## 01_collection — 现场采集

```bat
01_collection\run_collect.bat
```

**交互**：默认询问案件目录、回溯天数（只影响安全事件明细）、是否采集内存，并给出预计耗时；回车即用默认值。自动化（计划任务、CI）加 `-Yes` 跳过问询。

**默认输出**：`C:\IR_Evidence\IR-时间戳\`。客户机常常只有一个盘，默认写 C: 是刻意的；问询里会显示目标卷剩余空间与本次预计写入量（内存镜像≈物理内存大小），空间不够会要求二次确认——写满系统盘比采不到证据更糟。

**采集顺序**：建目录 → 内存 → 系统/进程/网络/持久化 → 日志/文件痕迹 → 元数据 → SHA256 清单。

```text
IR-时间戳/
├── 00_meta/        collection.log、collection.json、collection_summary.csv、
│                   tool_manifest.txt、sha256_manifest.csv
├── 01_memory/      mem.raw、memory.log
├── 02_system/      主机、资产标识、账户与管理员组、补丁、驱动、网卡、Defender、时间
├── 03_process/     进程、命令行、进程签名、服务、计划任务、登录会话、ETW 内核事件
├── 04_network/     连接、DNS、路由、防火墙、SMB、共享
├── 05_persistence/ registry\（Run/RunOnce/Winlogon/IFEO/USBSTOR/NetworkList）、
│                   hives\（SYSTEM/SOFTWARE/SAM/SECURITY/NTUSER）、WMI、计划任务 XML
├── 06_logs/        EVTX 与近期安全事件明细
└── 07_files/       Prefetch、hosts、PowerShell 历史、SSH 配置、浏览器历史、近期文件
```

**每项都会校验**：文件缺失、为空、或 CSV 没有数据行记 `FAIL`；本机不存在记 `SKIP` 并写明原因（未安装 Sysmon、组策略键不存在、无登录会话、W32Time 未运行）。完整结果在 `00_meta\collection_summary.csv`，`SKIP` 不计入失败。

**退出码**：`0` 全部成功；`2` 有采集项失败（已采到的证据仍然可用）；其它为异常中断。

**实测耗时**：提权完整采集约 **159 秒 / 320 MB**（注册表 hive 约 200 MB、evtx 约 90 MB，最后对全部产物算 SHA256 还要几十秒）。

**没有提权时**：内存、Security 日志、注册表 hive、Prefetch 必然缺失；`collection.json` 的 `Elevated=false`，报告开头会给出警告。

**采集被中断**：没有 `sha256_manifest.csv` 的目录等于未封存，需要重采。

**内存镜像**：用 Velocidex 的 go-winpmem，`acquire --progress <镜像路径>`，会临时创建服务并加载驱动读取物理内存。该 exe 本身**没有 Authenticode 签名**（上游命名里的 `signed` 指它加载的驱动有签名），在装了 EDR 的机器上可能被拦。失败原因写入 `01_memory\memory.log`。

**观察窗口**（可选）：`-WatchSeconds N` 在采集开始时记录一次进程/连接基线，结束后再等 N 秒重扫，把窗口内**新出现**的进程与连接输出到 `03_process\new_processes.csv` 和 `04_network\new_connections.csv`。只抓得到结束扫描时仍存活的进程。

**ETW 内核事件**（默认开启，`-NoEtw` 关闭）：采集开始时启动 `Microsoft-Windows-Kernel-Process` 会话，结束时用系统自带的 `tracerpt` 转成 `03_process\etw_process.xml`。这是 Windows 版的"统一内核日志"——它默认是关的，不开就看不到采集窗口内**启动后立刻退出**的进程。需要管理员；启动失败会记为 `SKIP` 并写明原因，不会中断采集。

ETW 里**创建过、但进程快照里没有**的进程会进入候选（`etw-process-not-in-snapshot`）——这正是"跑完就退"的行为特征。`C:\Windows` 下的系统组件不计入，避免 `conhost` 这类正常进程刷屏。
ETW 只能覆盖采集期间，补不回历史；要历史进程创建记录仍然只能靠事前部署 Sysmon 或开启 4688 审计。

**敏感数据**：`05_persistence\hives\` 含 SAM/SECURITY/NTUSER，按敏感证据保管和传递。

**Sysmon**：只能事件前部署。`sysmon\install_sysmon.bat` 应用同目录的 `sysmon_config.xml`；应事先按组织白名单和日志保留周期审核配置。应急发生后安装补不回之前的事件，而且会修改主机，必须记录在案。

## 02_analysis — 分析研判

```powershell
powershell -ExecutionPolicy Bypass -File .\02_analysis\run_analysis.ps1 -EvidenceDir D:\Cases\IR-001
```

顺序是：**验 SHA256 → 归一化 → Volatility**。

- **归一化**把进程、连接、服务、7045 服务安装、Run 键、计划任务 XML 合成一张表：`behavior\events.jsonl`（统一事件）与 `behavior\rollup.csv`（按进程聚合），并完成 pid→父进程、pid→外联、pid→镜像这些 join。`events.jsonl` 是派生数据，每条都带 `evidence_path` 指回原件，证据链仍以 `sha256_manifest.csv` 为准。
- **Volatility** 默认跑 `windows.info / pslist / psscan / pstree / netscan / cmdline / malfind`。其中 **psscan** 用池扫描找出被摘链或已终止的进程，是排查"隐藏进程"的关键一步；pslist 只列活动链表。`-Plugins` 自选插件，`-Offline` 在符号缺失时快速失败而不是等网络，结果与退出码在 `00_meta\volatility_summary.csv`。
- **缓存**固定写到 `<案件名>-analysis\volatility-cache\`；如果 `%APPDATA%\volatility3` 不可写（只读介质、受限账户），脚本会把本进程的 `APPDATA` 临时指向该目录，否则 Volatility 在 import 阶段就会崩溃。
- **symbols**：`02_analysis\symbols\` 默认是空的。没有符号时 Volatility 需要联网解析，隔离环境请先预热或加 `-Offline`。预热用 `02_analysis\tools\get_symbols.ps1 -Image <mem.raw>`：它让 Volatility 解析镜像的内核版本，只拉这一套符号（几十 MB）收进 `symbols\`；加 `-Pack` 才下载整包（GB 级）。
- **Python 只用于内存分析**：验真、归一化、报告都是纯 PowerShell。找不到 Python、或找到的 Python 里没有 `volatility3` 时，只跳过内存部分并记 `SKIP`（退出码 2），其余结果照常产出。恢复办法：用随包的 `02_analysis\python`，或在该 Python 里 `pip install volatility3`。
- **capa** 只对显式传入 `-SamplePath` 的样本运行，不会自动扫描案件目录。

## 03_report — 证据整理与报告

```powershell
powershell -ExecutionPolicy Bypass -File .\03_report\build_report.ps1 -CaseDir D:\Cases\IR-001
```

```text
<案件名>-report/
├── INDEX.md               读包入口：文件清单、覆盖声明、结论规则、PRELIMINARY.md 结构
├── digest.md              事实摘要：数量、活跃进程、外联、候选线索
├── coverage.md            哪些证据没采到、为什么（未采集 ≠ 不存在）
├── candidates.csv         规则命中的候选线索（待核实，不是结论）
├── report.md              报告骨架与证据引用
├── report.json            机器可读的案件摘要
├── timeline.csv           时间线（预置采集开始/结束两条客观事实）
├── ioc.csv                IOC 与处置状态
└── chain_of_custody.csv   证据移交、验真、存储记录（预置清单 SHA256 一条）
```

`INDEX.md` 是给读包方的任务书；结论由读包方按它写进 `PRELIMINARY.md`，工具本身不下结论。`timeline.csv`、`ioc.csv`、`chain_of_custody.csv` 已存在则不覆盖，避免冲掉人工填写。

## 分析机上一键跑完

```bat
run_pipeline.bat D:\Cases\IR-001
```

按顺序执行 `02_analysis` 与 `03_report`，分别产出 `<案件名>-analysis` 和 `<案件名>-report`。采集不在这里做——那是受害机上的 `01_collection\run_collect.bat`。分析阶段的退出码优先返回，因为它决定报告里的证据是否可信。

也可以单独跑某一阶段，额外参数会原样传给对应的 `.ps1`：

```bat
02_analysis\run_analysis.bat D:\Cases\IR-001 -SkipVolatility
03_report\run_report.bat    D:\Cases\IR-001
```

## 交给模型分析

把 `INDEX.md`、`digest.md`、`coverage.md`、`behavior\rollup.csv`、`behavior\events.jsonl`、`candidates.csv` 一起交出。规则已经写在 `INDEX.md` 里：

- 先给判断，再给依据，不要从罗列事件开始
- 每条结论引用 `event_id`，没有引用视为无效
- 每条可疑链写**反证条件**：看到什么就说明这个判断是错的
- `coverage.md` 里标为未采集的类型，不得推断为「不存在」

## 常见失败

| 现象 | 原因 | 处理 |
|---|---|---|
| 退出码 2 | 有采集项失败 | 看 `collection_summary.csv` 的 FAIL 行；已采到的证据仍可用 |
| 只有几十个进程、WMI 拒绝访问 | 在受限沙箱/容器里运行 | 换管理员桌面重跑 |
| Security 日志或 hive 失败 | 未提权 | 管理员运行 |
| Sysmon 通道不存在（SKIP） | 未安装 Sysmon | 正常；需要进程创建记录就事前部署 |
| 内存镜像失败 | Secure Boot、驱动加载、磁盘空间 | 看 `memory.log`；必要时换自动卷或改用其他采集器 |
| 目录里没有 `sha256_manifest.csv` | 采集被中断 | 未封存，重采 |
| Volatility 全部失败 | symbols 缺失、缓存不可写 | 预热符号；缓存已自动重定向 |
| 读包模型给出大段模糊结论 | 没按 `INDEX.md` 的规则 | 要求引用 `event_id` 并写反证条件 |

## 目录与编码

```text
01_collection/   采集入口、collect.ps1、tools\（WinPmem）、sysmon\
02_analysis/     分析入口、normalize.ps1、便携 Python、Volatility 3、symbols\、tools\（capa）
03_report/       报告生成
```

`.bat` 为 GBK/CRLF；`.ps1` 为 UTF-8 **带 BOM**（Windows PowerShell 5.1 读取无 BOM 的中文脚本会解析失败），改完请用 5.1 验证。

工具二进制不入库（`.gitignore` 已排除），由 `.github/workflows/fetch-tools.yml` 自动获取，或手动执行 `install_tools.ps1` / `install_tools.sh`。

## 重要限制

- 这是现场 triage 工具包，不替代经授权的完整磁盘镜像、网络侧取证或法律证据保全流程。
- 采集与分析目前都**依赖 Windows + PowerShell**。`install_tools.sh` 只负责在 Mac/Linux 上准备一个给 Windows 用的工具包，不能用来在 Mac/Linux 上做分析。
- 证据目录应使用只读副本进行分析；原始目录和 SHA256 清单不得覆盖。
- U 盘、传输介质和分析机都要记录操作者、时间、路径和 SHA256。

MIT License
