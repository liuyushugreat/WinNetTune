# WinNetTune · 网络动态优化工具

> 一个面向 Windows 的网络动态优化桌面工具：为 Chrome 启用并动态守护安全 DNS（DoH），实时检测网络异常并自动优化；内置带时间戳的「网络优化日志」，并支持通过 DeepSeek 分析打不开的网址、动态增删优化策略。

[![Platform](https://img.shields.io/badge/platform-Windows%2010%2F11-blue)](#运行环境)
[![Python](https://img.shields.io/badge/python-3.10%2B-3776AB)](https://www.python.org/)
[![License](https://img.shields.io/badge/license-personal%20use-lightgrey)](#说明与免责声明)

---

## 目录

- [解决什么问题](#解决什么问题)
- [功能特性](#功能特性)
- [界面与使用](#界面与使用)
- [运行环境](#运行环境)
- [安装与启动](#安装与启动)
- [工作原理](#工作原理)
- [动态优化策略](#动态优化策略)
- [运行时生成的文件](#运行时生成的文件)
- [DeepSeek 与隐私说明](#deepseek-与隐私说明)
- [项目结构](#项目结构)
- [常见问题](#常见问题)
- [说明与免责声明](#说明与免责声明)

---

## 解决什么问题

在部分网络环境下，系统 DNS 会间歇性地把一些境外域名解析到被污染/伪造的地址（例如 `2001::1`、`2a03:2880:...` 等）。Chrome 默认使用系统 DNS，连接到这些错误 IP 后就会出现：

- TLS 证书不匹配、TLS 握手被重置；
- TCP 连接超时（尤其是优先尝试不可用的伪造 IPv6 地址时卡住数秒）；
- 典型表现：**上一会儿网之后，很多国外网站突然打不开**。

WinNetTune 的做法是给 Chrome 写入安全 DNS 策略（DoH），让 Chrome 通过加密 DNS 解析域名，绕开被污染的系统 DNS；同时在隧道断开 / DoH 不可达时自动切回系统 DNS，避免"所有网站都打不开"。

## 功能特性

- **Chrome 安全 DNS 动态守护**
  - 持续探测 DoH 节点（Cloudflare `1.1.1.1` / Google `8.8.8.8`）可用性；
  - 自动为 Chrome 写入 `DnsOverHttpsMode=secure`、`DnsOverHttpsTemplates=https://<节点>/dns-query`；
  - DoH 不可达或 VPN 隧道断开时自动切回系统 DNS（`DnsOverHttpsMode=off`），恢复后自动切回；
  - 退出或点击「一键恢复默认」时，把 Chrome 策略还原为启动前状态。
- **实时网络检测与自动优化**
  - 关键网站解析对比：系统 DNS 返回 vs 安全 DNS 返回（DoH），并验证异常 IP 的 TCP/TLS 连通性；
  - VPN 隧道 / 默认路由实时守护、IPv4 优先检查；
  - 发现新的 DNS 污染域名时，可按策略自动刷新系统 DNS 缓存；
  - 发现 Chrome 策略被外部改动时自动重新写入。
- **网络优化日志（`网络优化日志.md`）**
  - 按时间戳记录上网问题、本地诊断、原因分析、解决策略、策略变更与执行结果；
  - 条目同时保存为 JSON，软件与 DeepSeek 分析模块随时读取，也可直接当 Markdown 文档查看。
- **输入打不开网址 + DeepSeek 智能分析**
  - 粘贴打不开的网址 → 本地探测（系统 DNS / 安全 DNS / TLS / 代理 / hosts / 隧道 / Chrome 策略）→ 调用 DeepSeek 分析原因 → 自动生成策略增删方案 → 写入网络优化日志；
  - **DeepSeek 仅在你点击「发送」时调用一次**，每次为独立短连接，分析并更新策略后自动断开；后台动态监控不会调用 DeepSeek。
- **动态优化策略库**
  - 策略以结构化数据保存在 `策略库.json`，支持界面手动增删/启停，也支持 DeepSeek 在分析后自动增删；
  - 新增/修改策略后守护引擎立即按新策略重新对齐，无需重启程序。
- **桌面体验**
  - Tkinter 图形界面 + 系统托盘；关闭主窗口会收起到托盘继续守护；
  - 支持以管理员身份重启、重启 Chrome 使策略生效、打开日志/日志文件夹。

## 界面与使用

### 主界面

- **状态卡片**：守护状态、Chrome 安全 DNS、隧道 / 网络路径、系统 DNS 污染；
- **诊断结论**：当前防护是否生效、根因与优化原理说明；
- **关键网站解析对比**：双击任意一行查看完整解析与失败原因；
- **动态优化事件**：最新在上，双击查看完整事件；
- **工具栏**：`立即全面检测`、`刷新系统 DNS 缓存`、`一键恢复默认`、`重启 Chrome 使其生效`、`打开优化日志`、`打开日志文件夹`；
- **智能分析栏**：`输入打不开网址`、`优化策略管理`、`DeepSeek 设置`、`打开网络优化日志`。

### 输入打不开网址

1. 点击主界面「输入打不开网址」；
2. 粘贴网址（可省略 `https://`）后点击「发送」，或直接回车；
3. 软件先做本地探测，再调用 DeepSeek 分析（未配置 API Key 时只做本地诊断并记录）；
4. 分析结果、策略变更与执行情况会显示在对话框中，并写入 `网络优化日志.md`；
5. 若策略需要重启 Chrome 才能立即生效，会弹出确认提示；
6. 分析完成并更新策略后，DeepSeek 连接自动关闭。

### DeepSeek 设置

- 点击「DeepSeek 设置」，填写 **API Key**（必填）、模型（默认 `deepseek-chat`，可选 `deepseek-reasoner`）、API 地址（默认 `https://api.deepseek.com`）与超时时间；
- 可点击「测试连接」验证配置，测试连接同样用完即关；
- 配置仅保存在本机日志目录的 `deepseek_config.json`，**不会随代码仓库提供**，请勿把包含 Key 的配置文件提交到任何公开仓库。

### 优化策略管理

- 查看策略库中的全部策略（ID、名称、动作、状态、来源、最近执行时间）；
- 支持新增策略（选择动作类型并填写 JSON 参数）、启用/停用、删除；
- 内置 3 条核心策略（Chrome 安全 DNS 动态守护、VPN 隧道与默认路由守护、IPv4 优先检查）标记为「锁定」，不可删除；
- 默认策略「发现新的 DNS 污染时自动刷新系统 DNS 缓存」可停用或删除。

## 运行环境

- Windows 10 / 11（需要管理员权限才能写入 Chrome 策略与执行部分系统优化）；
- Python 3.10+（开发与验证环境为 Python 3.12）；
- 依赖：`psutil`（见 `requirements.txt`）；
- GUI 使用 Python 自带的 `tkinter`，无需额外安装。

## 安装与启动

```powershell
git clone https://github.com/liuyushugreat/WinNetTune.git
cd WinNetTune
pip install -r requirements.txt
python src\netguard_app.py
```

> 启动时程序会按需请求管理员权限（UAC）。首次运行会在日志目录生成 `网络优化日志.md`、`策略库.json` 等文件。

常用命令行参数：

| 参数 | 说明 |
|---|---|
| `--log-dir=<目录>` | 指定日志目录（默认：exe 所在目录；源码运行时为 `release\网络动态优化\`） |
| `--diag-interval=<秒>` | 全面检测间隔（默认 45 秒，最小 5 秒） |
| `--probe-interval=<秒>` | DoH 探测间隔（默认 5 秒，最小 2 秒） |
| `--no-elevate` | 不自动提权（仅诊断模式，不修改系统设置） |
| `--no-guard` | 启动时不开启自动守护 |
| `--no-tray` | 不创建系统托盘图标 |

## 工作原理

```text
┌─────────────────────┐
│   netwatch_core.py  │  网卡 / 路由 / DNS / 代理 / hosts / 站点 TCP+TLS 探测（仅元数据）
└─────────┬───────────┘
          │
┌─────────▼───────────┐        ┌──────────────────────┐        ┌────────────────────┐
│  netguard_core.py   │◄───────┤   strategy_store.py  │◄───────┤ 优化策略管理 / DeepSeek │
│  GuardEngine 守护   │  策略   │ 动态策略库 策略库.json │  增删改 │ (仅「发送」时调用)      │
└─────────┬───────────┘        └──────────────────────┘        └─────────▲──────────┘
          │ 事件/快照                                                      │
┌─────────▼───────────┐   「发送」   ┌──────────────┐   DeepSeek JSON    │
│  netguard_gui.py    │────────────►│  url_diag.py │───────────────────►│
│  Tkinter 主界面      │◄────────────│ 本地诊断      │◄───────────────────┘
└─────────┬───────────┘   结果/日志   └──────────────┘   deepseek_ai.py
          │
┌─────────▼───────────┐
│     optlog.py       │──────► 网络优化日志.md / 网络优化日志.json（带时间戳）
└─────────────────────┘
```

Chrome 策略（仅修改以下两个值）：

| 值 | 位置 | 含义 |
|---|---|---|
| `DnsOverHttpsMode` | `HKLM\Software\Policies\Google\Chrome` | `secure`：强制 Chrome 使用 DoH；`off`：暂用系统 DNS |
| `DnsOverHttpsTemplates` | `HKLM\Software\Policies\Google\Chrome` | DoH 节点，例如 `https://1.1.1.1/dns-query` 或 `https://8.8.8.8/dns-query` |

优化流程：

1. 定期探测 DoH 节点与 VPN 隧道状态，并比对关键站点的系统 DNS / 安全 DNS 解析结果；
2. DoH 可用时写入 `secure` 策略，Chrome 绕过被污染的系统 DNS；
3. DoH 不可用或隧道断开时自动写入 `off`，避免全部网页打不开；恢复后自动切回；
4. 发现新的 DNS 污染域名时按策略刷新系统 DNS 缓存，并把问题与处理方式写入网络优化日志；
5. 程序退出或用户点击「一键恢复默认」时，还原为启动前的策略状态。

## 动态优化策略

策略由 `{id, name, description, action, enabled, source, ...}` 构成，`action.type` 支持：

| 动作类型 | 作用 | 参数 | 生效方式 |
|---|---|---|---|
| `watch_site` | 把域名加入持续实时监测列表 | `domain`（必填）、`label`（可选） | 持续生效，修改后立即刷新监测站点 |
| `chrome_doh` | 覆盖 Chrome 安全 DNS 策略 | `mode`: `auto` / `off`；`endpoint`: `1.1.1.1` / `8.8.8.8`（可选） | 持续生效，守护引擎按覆盖值写入策略 |
| `flush_dns` | 刷新系统 DNS 缓存 | `trigger`: `immediate`（默认）/ `on_poison`；`min_interval_sec`（30–3600，默认 120） | `immediate` 添加时执行一次；`on_poison` 在发现新污染时执行 |
| `ipv4_prefer` | 设置系统 IPv4 优先（`netsh interface ipv6 set prefixpolicy ::ffff:0:0/96 60 4`） | `enable: true` | 添加时执行一次（需管理员权限） |
| `restart_chrome` | 重启 Chrome 使策略立即生效 | 无 | 需用户在界面确认后执行 |
| `advisory` | 仅记录建议，不自动执行 | `text` | 仅记录到事件日志 |

> DeepSeek 返回的策略增删改会统一走 `StrategyStore.apply_batch()`，非法项会被跳过并在结果中说明；锁定策略不可删除或修改。

## 运行时生成的文件

默认位于日志目录（exe 模式为 exe 所在目录；源码运行为 `release\网络动态优化\`；可用 `--log-dir` 指定）：

| 文件 | 说明 |
|---|---|
| `网络优化日志.md` / `网络优化日志.json` | 上网问题、原因分析与解决策略（带时间戳），供软件与 DeepSeek 随时读取 |
| `优化日志.md` | 守护引擎的实时状态、解析对比与动态事件（约每 2 秒刷新） |
| `历史日志/` | 历史 `优化日志.md` 归档 |
| `策略库.json` | 动态优化策略库 |
| `deepseek_config.json` | DeepSeek API Key 等本机配置（**含密钥，切勿上传**） |
| `运行状态.json` | 被接管的 Chrome 策略原始状态（用于退出时还原） |
| `错误日志.txt` | 启动/运行异常时的错误堆栈 |

## DeepSeek 与隐私说明

- **调用时机**：只有在你于「输入打不开网址」对话框点击「发送」（或在「DeepSeek 设置」点击「测试连接」）时，才会调用 DeepSeek；后台动态监控（`GuardEngine`）不引用、不调用 DeepSeek。
- **自动关闭**：每次调用建立独立 HTTPS 短连接（`Connection: close`），分析完成、策略更新并写入日志后立即关闭连接，不保留任何会话或长连接。
- **数据范围**：发送给 DeepSeek 的内容仅包含该网址的域名与本地网络诊断元数据（DNS 解析结果、TCP/TLS 探测结果、代理/隧道/Chrome 策略状态）、现有策略列表与近期网络优化日志摘要；**不读取、不上传网页内容、Cookie、账号密码或任何个人数据**。
- **密钥保存**：API Key 只保存在本机 `deepseek_config.json`，仓库中不包含任何密钥或配置文件。
- **网络日志**：本仓库不包含任何个人网络日志或历史日志文件。

## 项目结构

```text
WinNetTune/
├─ README.md
├─ requirements.txt
├─ .gitignore
├─ assets/
│  └─ guard.ico              # 应用/托盘图标
└─ src/
   ├─ netguard_app.py        # 入口：DPI 感知、单实例互斥、管理员提权、启动异常兜底
   ├─ netguard_core.py       # GuardEngine 核心引擎：DoH 守护、Chrome 策略、策略执行、优化日志写入
   ├─ netguard_gui.py        # Tkinter 图形界面：主界面、输入打不开网址、DeepSeek 设置、优化策略管理
   ├─ netguard_tray.py       # 系统托盘图标（纯 ctypes，无第三方依赖）
   ├─ netwatch_core.py       # 网络监听/探测基础库：网卡、路由、DNS、TLS、代理、hosts
   ├─ optlog.py              # 网络优化日志（网络优化日志.md / .json）读写
   ├─ strategy_store.py      # 动态优化策略库（增删改查、持久化、动作校验）
   ├─ deepseek_ai.py         # DeepSeek 客户端（仅发送时调用、用完即关）与配置
   └─ url_diag.py            # 打不开网址的本地诊断
```

## 常见问题

**Q：为什么启动时需要管理员权限？**
写入 `HKLM\Software\Policies\Google\Chrome` 下的策略值、刷新系统 DNS 缓存等操作需要管理员权限。若未授权，程序会进入「仅诊断模式」，只展示检测结果而不修改系统设置。

**Q：提示"安全 DNS 当前不可用"？**
通常是 VPN / 代理工具未连接、未接管默认路由，或 DoH 节点暂时不可达。此时程序会自动让 Chrome 切回系统 DNS，避免所有网页都打不开；隧道恢复后会自动切回安全 DNS。

**Q：写入策略后 Chrome 还是打不开？**
Chrome 一般几秒内会自动读取新策略；若仍不生效，点击「重启 Chrome 使其生效」或完全退出 Chrome 后重新打开（已打开标签页通常会自动恢复，也可按 `Ctrl+Shift+T` 恢复）。

**Q：如何撤销全部优化？**
点「一键恢复默认」只撤销设置不退出程序；右键托盘图标选择「退出并恢复默认设置」则退出并还原。也可以手动删除注册表 `HKLM\Software\Policies\Google\Chrome` 下的 `DnsOverHttpsMode` 与 `DnsOverHttpsTemplates` 两个值（不会动其它策略）。

**Q：DeepSeek 调用失败怎么办？**
检查「DeepSeek 设置」中的 API Key、模型与 API 地址，可先点「测试连接」。401 一般为 Key 无效，402 为余额不足，429 为请求过于频繁。调用失败时软件仍会保存本地诊断结果并写入网络优化日志。

**Q：为什么我新增的策略没有生效？**
确认策略已勾选「启用」；`restart_chrome` 需要确认重启；`ipv4_prefer` 需要管理员权限。对于 `watch_site`，新域名会在下一次（或手动触发）全面检测时纳入实时监测。

## 说明与免责声明

- 本项目基于个人使用的「网络动态优化工具 v2.0.0」进行逆向还原与二次开发，仅供学习与个人使用。
- 本工具只会写入/还原上述两个 Chrome 策略值、刷新系统 DNS 缓存，以及执行你在策略库中明确启用的优化策略（如设置 IPv4 优先）。使用前请确认符合所在环境的规定。
- 本项目不提供任何明示或暗示的担保，因使用或无法使用本软件造成的任何损失由使用者自行承担。
- 本工具不替代 VPN / 代理工具：隧道未连接时境外网站本身无法访问。
