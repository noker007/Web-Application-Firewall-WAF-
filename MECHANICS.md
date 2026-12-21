# 网站安全狗(IIS版) 4.0 重写 — 机制记录

从原安装包静态分析得到（未运行原程序）。地址为原文件中的位置，
新版代码据此写成自己的实现，不含原代码。

## 安装包结构（NSIS 2.45）

- 外层 `safedogIISV4.0.exe` 只是 NSIS 安装器外壳：入口 `0x403121`，
  71 个函数、236 个字符串，全是 NSIS stub 代码。
- PE 资源版本信息：FileDescription=网站安全狗(IIS版)，
  ProductVersion=4.0.31523，V4.0 正式版（ev_b3ca649d…）。
- 真实载荷在 PE overlay 的 NSIS 数据块里：firstheader 在 0xD000
  （512 字节对齐），length_of_header=162722，
  length_of_all_following_data=36117923。头部块是非 solid LZMA
  （压缩头 15252 字节 → 解压 162722 字节），数据块逐文件 LZMA。
- 静态解出的载荷共 220 个唯一文件（约 116 MB）。

## 登录为什么失效

- 主程序 `SafeDogSiteIIS.exe`（Qt5，x86，34771 函数）里有
  字符串「登录服云」「登录监控」「请输入当前登录的服云账户密码」
  （函数 0x57f300 等引用，ev_5b550c48…）。
- 也就是说登录校验走安全狗自己的云账号服务器
  （安装脚本里有 http://update.safedog.cn/…），服务器下线后
  就永远登录不上去了，和本地密码无关。
- 新版替代：纯本地账户。首次运行设置密码，哈希（加盐）只存
  本地 state.json；不联网、不注册、不扫码。

## 防护规则分类（主界面字符串命中）

七大类、二十余条规则名（ev_fcafc795… 等）：

1. IP 防护：IP黑名单、IP临时黑名单、IP白名单、爬虫白名单
2. 内容防护：网站后台防护、响应内容防护、敏感内容过滤
3. 流量防护：CC攻击防护、下载控制
4. 资源防护：资源防盗链、特定资源防护、环境信息隐藏、撞库行为防护
5. 行为防护：敏感函数防护、危险组件防护、禁止IIS执行程序、
   一句话后门防护、TCP/UDP发包
6. 文件防护：浏览防护
7. 漏洞防护：HTTP安全检测、上传防护
   （上传防护界面提示暗语示例后缀：asp,asa）

每类可增删改规则、开关启用、设置处置动作（拦截/仅记录/放行）。
原版规则配置是加密二进制 .dat 文件（WPC*.dat），新版用明文
JSON 保存（用户能看懂、能备份）。

## 日志

- 防护日志 + 操作日志审计两类（字符串命中：防护日志设置、
  日志保存设置、日志文件大小、导出日志、日志类型：）。
- 拦截记录字段：字符串命中确认有「攻击类型」；
  时间 / 来源IP / 请求URL / 命中规则 / 处理方式 为同类产品
  惯例字段（estimated，新版按此实现）。
- 原版拦截提示页文案示例：「您的请求带有不合法参数，已被
  网站管理员设置拦截！」（新版日志页不照搬长文案，只做记录）。

## 网页木马扫描

- 字符串命中：全站扫描、自定义网站扫描、自定义路径扫描、
  扫描网页木马、扫描网页挂马/黑链、扫描畸形目录/文件、
  自动扫描与清理三档（不自动扫描 / 自动扫描不清理 /
  自动扫描并清理危险文件）、扫描文件类型/大小。
- 界面提示示例：扫描文件类型输入后缀如 php、jsp（逗号分隔）。
- 新版真实实现：在所选目录递归扫描脚本文件，按特征串
  （eval+请求参数、assert+base64、shell_exec 系、反弹 shell、
  Execute/Request 的 ASP 动态执行等）判定风险，支持隔离
  （复制到 quarantine 目录并改名，不删除原文件）。

## 设置（SafeDogSite.ini 实测原文）

```
[System]
CloseToHide=false      关闭时隐藏到托盘
CloseNoTipDlg=false    关闭不再提示
SkinType=1
FilterType=0
AutoScan=0             自动扫描档位
```

## Apache 版与 Linux 版（1.1 新增）

原厂软件另有 Apache 版（Linux 上以 httpd/mod 安全模块形式运行）。
本版 1.1 起同一份代码支持两种服务器：

- 站点自动识别：新增 Apache 配置解析（`detect_apache_from`），
  依次查主配置文件：Windows 的 `C:\Apache24\conf\httpd.conf`、
  XAMPP 等路径；Linux 的 `/etc/apache2/apache2.conf`
  （Debian/Ubuntu，含 sites-enabled）和 `/etc/httpd/conf/httpd.conf`
  （RHEL/CentOS，含 conf.d）、`/usr/local/apache2/conf/httpd.conf`；
  macOS 查 Homebrew 的 httpd.conf。环境变量 `SAFEDOG_APACHE_CONF`
  可指定任意路径。解析 VirtualHost、ServerName、DocumentRoot、
  Listen、ServerRoot、Include/IncludeOptional（含 `*.conf` 通配，
  相对路径按 ServerRoot 或配置文件所在目录解析），全局
  DocumentRoot 作为默认站点；IIS 识别只在 Windows 生效。
- 站点模型新增 `kind` 字段（IIS / Apache / 手动），旧版
  state.json 无此字段时按「手动」加载，兼容不丢数据；网站页
  增加「类型」列，概览的案例与设置文案改为 IIS/Apache 通用。
- Linux 运行：图形界面需要桌面环境或 Xvfb（egui/winit 限制）；
  无桌面的服务器可用命令行模式 `--scan 目录`（与界面共用同一
  扫描引擎）、`--detect-sites`、`--help`。数据目录在 Linux 默认
  `$XDG_DATA_HOME/safedog_data` 或 `~/.local/share/safedog_data`，
  Windows 沿用旧的 `safedog_data`；均可用 `SAFEDOG_DATA_DIR` 覆盖。
  中文字体候选增加 Noto CJK、文泉驿等 Linux 常见字体路径，
  文件夹选择在 Linux 尝试 zenity/kdialog。构建脚本
  `build-linux.sh` 与桌面文件 `safedog-local-console.desktop`
  已随代码提供（见 LINUX.md）。

## 不能复刻的部分（必须说清）

原版真正的实时拦截在 IISModule.dll / IISModule64.dll（ISAPI
过滤器）+ WPCPlugin.dll + 驱动里，需要注册到 IIS 并常驻系统
服务，还可能带内核驱动；Apache 版对应的是服务器模块常驻拦截，
本版同样未包含。本版是用户态控制台：规则管理、
日志、木马扫描（IIS/Apache 站点识别与命令行扫描也在内）
都是真的，但不会像原版那样在 IIS/Apache
管道里实时拦截请求。要恢复实时拦截，需要另行以管理员权限
安装 ISAPI 过滤器/Apache 模块并常驻运行，超出本版范围。

## 代码级核对（Deep 模式，内层主程序 SafeDogSiteIIS.exe，sha256 07f2343d…）

内层主程序重新打开为 target t_07f2343d2e54，以下地址均在该文件中。

- **系统设置页 `sub_7d64c0`（0x7d64c0，3694 条指令）**：构造函数，一次性
  翻译并设置全部设置页标题：系统常规设置、网马扫描设置、漏洞防护设置、
  文件防护设置、IP黑白名单设置、防护日志设置、开机启动设置
  （ev_2fbcfb51… 反汇编；ev_d991430f… Ghidra 伪代码）。
- **防护日志设置**（同一函数内）：有「日志文件大小：」（0xcd2e6c，引用
  自 0x7da1fc）、「日志保存设置」（0xcd2e48）、「详细日志内容」
  （0xcd2e9c）以及 `lineEdit_logPath` / `lineEdit_logCapacity` /
  `lineEdit_logDay` 三个输入框名（0xcd79d0 / 0xcd7aac / 0xcd7b6c）。
  说明日志设置含 路径、容量、保留天数 三项。三个框名在文件里没有静态
  引用（按地址字节搜索为 0 处，ev_334671e3…/ev_4bc21598…），所以具体
  默认值和上下限目前**未能确认**，新版沿用旧的估计值（30 天 / 10 MB）。
- **网马扫描设置**：有「扫描文件大小」（0xcd28b4）与「跳过大于」
  （0xcd28c8，均引用自 sub_7d64c0），即扫描时按文件大小跳过；具体阈值
  未能在对话框中读出，新版仍用估计值 2 MB。
- **撞库行为防护规则对话框 `sub_64bd70`（0x64bd70）**：标题「添加撞库
  行为防护规则」（0xc9b344），字段为「防护路径：」（0xc9b364）、
  「防护模式：」（0xc9b3d4，选项「单IP」0xc9b3e4）、以及两次出现的
  「分钟内（1-60）post请求数不得超过」（0xc9b3ec，单位「次」0xc9b41c）
  （ev_11462dae… 伪代码；ev_40f592e3… 等字符串）。
  → **实测规则：时间窗 1–60 分钟，窗口内 POST 请求次数上限可配置**，
  对单 IP 计数。新版 CC 防护对话框按此提供 分钟数（1-60）+ 次数上限。
- 「建议冻结时长不超过30分钟」（0xc76a44，sub_5252d0）说明 IP 临时
  封禁/冻结时长的建议上限是 30 分钟。

## WAF 请求检测与网页防篡改（1.2 新增）

### WAF 请求检测

- 依据：原版的实时检测在 IIS/Apache 进程内（IISModule.dll 等），管理端
  可见的检测类别与规则名来自主程序字符串（见「防护规则分类」）：
  HTTP安全检测（0xc77618 附近）、SQL注入/XSS特征检测、一句话后门防护、
  上传防护、浏览防护、资源防盗链（0xc7763c）等。
- 新版实现：`waf_inspect(method, url, body)` 把 URL 与参数/请求体拼成小写
  文本，逐条套用 `WAF_SIGS` 特征（SQL注入、XSS、命令注入、路径穿越、
  一句话后门、上传可疑脚本、敏感文件访问、站点目录执行脚本）。命中高危
  特征的请求处置为「拦截」，中/低危为「仅记录」，都不命中为「放行」；
  命中时按原版拦截日志的字段（时间/来源IP/请求URL/攻击类型/命中规则/
  处理方式）追加一条记录。规则名与类别沿用原版七大类。
- 说明：这是本地检测引擎，不是 HTTP 代理；它不会自动拦截真实流量
  （原版的流量拦截依赖服务器模块，见「不能复刻的部分」）。

### 网页防篡改

- 依据：在原版主程序里搜索「防篡改」「篡改」均为 0 条字符串
  （native_strings_find，仅数据段，ev_51e87769…、ev_14447861…），
  所以这一块是按需求新增的功能，不是从原版还原的机制。
- 新版实现：
  1. 「添加目录并建立基线」：递归枚举目录（按文件后缀过滤，默认
     html,htm,js,css,php,asp,aspx,jsp,inc），对每个文件计算 64 位
     FNV-1a 内容指纹、大小、修改时间，存入 state.json 的 `ft_records`
     （记录格式 `根目录\x01相对路径`），并把原始内容备份到数据目录
     `ft_backup/<根目录指纹>/<相对路径>`。
  2. 「校验全部」：`ft_diff` 重算每个基线文件的指纹，列出「已修改」
     （指纹变化，附大小对比）、「已删除」（文件不存在）和「新增」
     （目录里出现基线没有的文件）。
  3. 「恢复」：从备份拷回原内容并重新校验。
- 上限：每次枚举最多 50000 个文件；基线保存在本机，不联网。

## 防火墙（1.3 新增）

- 依据：原版的实时拦截依赖 IIS/Apache 进程内的过滤模块（IISModule.dll
  等）加常驻驱动（安装/卸载时会短暂影响网站）；管理端可见 CC 防护、
  IP 黑白名单等规则（见「防护规则分类」）。本版在控制台层做主机防火墙，
  并检查 IIS 模块的安装状态。
- 新版实现：
  1. 规则（`FwRule`，存入 state.json 的 `fw_rules`）：类型为 IP / 端口 /
     程序，方向 入站 / 出站 / 双向，处置 拦截 / 放行。IP 支持单地址与
     CIDR（`192.0.2.0/24`），端口支持 `443`、`8000-8100`、`*`，程序支持
     完整路径、后缀或带 `*` 的路径模式。匹配顺序：按列表顺序，第一条
     命中生效，都不命中则放行。
  2. 当前连接：Windows 读 `netstat -ano -p TCP` 并用 `tasklist` 把 PID
     映射到程序名；Linux 读 `ss -tnp`。对每条连接套用规则给出处置，并
     标记可疑外连（出站端口不常见，或程序位于临时/上传目录）。
  3. 临时封禁（`fw_bans`）：记录 IP、到期时间与原因，同时添加一条 IP 拦截
     规则；时长沿用 CC 防护的冻结时长（默认 30 分钟，原版建议上限）。
  4. 应用到系统防火墙：Windows 用
     `netsh advfirewall firewall add rule ...`，Linux 用
     `iptables -A INPUT/OUTPUT ...`；都需要管理员/root，失败时把命令
     输出原样显示在界面上。
  5. IIS 模块状态：检查 `%WINDIR%\System32\inetsrv\IISModule.dll` 是否
     存在、`applicationHost.config` 是否注册了 ISAPI 过滤器。
- 说明：这是规则管理与连接审计，不替换系统防火墙，也不在 IIS 内拦截
  请求；要实时拦截 IIS 流量仍需 IIS 模块。

## CC 防护引擎（1.4 新增）

- 依据：原版 CC 规则对话框 `sub_64bd70`（0x64bd70）的字段「防护路径」
  「防护模式：单IP」「分钟内（1-60）post请求数不得超过…次」
  （0xc9b3ec / 0xc9b41c），以及「建议冻结时长不超过30分钟」
  （0xc76a44，sub_5252d0）。即按单 IP 在时间窗口内统计 POST 请求数，
  超限即冻结该 IP。
- 新版实现（用户态控制台）：
  1. `CcEngine`：按来源 IP 的滑动窗口计数。窗口（1-60 分钟）、单 IP 上限、
     封禁时长沿用设置项。超限返回 `Block` 并临时封禁；封禁期内后续请求
     返回 `Banned` 并计入 `rejected`；`unban_expired` 到期解封；
     `prune` 每秒清理窗口外计数，防止内存增长。
  2. 请求来源：WAF 检测页提交的请求；Web 访问日志的增量读取（`LogTail`）。
     支持的日志格式：IIS W3C（按每个文件的 `#Fields:` 列名解析 c-ip /
     cs-method / cs-uri-stem / cs-uri-query）、Apache/Nginx combined/common。
     首次监控某文件时从末尾开始（不重复统计历史）；文件变小视为日志轮转、
     从头读取；只消费完整的行，半行留到下次。
  3. 处置：尊重「CC攻击防护」规则的动作（拦截 = 临时封禁并写拦截日志；
     仅记录 / 放行 = 只写日志）。规则被停用时视为放行。
  4. 封禁写入 `fw_bans` 并生成一条 IP 拦截规则（备注「临时封禁」），可选
     同步系统防火墙（设置 `cc_sync_firewall`）。解封（手动或到期自动）会
     同时清掉封禁记录和该规则，已同步到系统防火墙的规则会被撤销
     （`FwRule.applied` 标记是否同步过）。
- 说明：引擎运行在控制台进程内，不是服务器模块；只有被喂进来的请求
  （WAF 页手动检测或访问日志）会被统计。

## 1.5 变更（控制台整合）

- **WAF 自动检测**：WAF 页选定网站后，自动读取该站点的访问日志新请求并逐条套用
  内置特征。站点日志路径来源：IIS 从 applicationHost.config 的 `<site id>` 与
  `<logFile directory>`（默认 `%SystemDrive%\inetpub\logs\LogFiles`）拼出
  `W3SVC<id>\*.log`；Apache 解析 vhost 的 `CustomLog`（相对路径按 ServerRoot），
  全局 CustomLog 作为默认站点的日志。命中写入拦截日志，并显示在自动检测记录表。
- **网页防篡改并入网站管理**：取消独立菜单页。每个站点一个防篡改开关，开启时对该
  站点的物理路径建立基线并备份原文；按设置间隔（默认 30 分钟）自动校验；详情区
  可单个或全部恢复。旧版独立页留下的受保护目录在启动时按路径自动绑定到站点，
  匹配不上的显示为「未绑定目录」。
- **去掉「加入云安全计划」**：设置页删除该项（云端服务器已下线），`cloud_plan`
  字段从数据模型中移除；旧 state.json 里的该字段会被 serde 忽略。

## 系统补丁与病毒库（1.6 新增）

### Windows 补丁（Windows Update Agent）

- 接口：WUA COM（wuapi.dll）：`IUpdateSession` → `IUpdateSearcher`
  （`Search("IsInstalled=0 and IsHidden=0 and Type='Software'")`）→
  `IUpdateDownloader` → `IUpdateInstaller`。Rust 侧用 windows crate 的
  `Win32::System::UpdateAgent`。
- 行为：所有 COM 调用都在后台线程（MTA）执行，界面通过通道接收进度和
  结果；可切换 Microsoft Update（服务 ID
  `7971f918-a847-4430-9279-4a52d1efe18d`，WSUS 组策略下无效）；
  安装需要管理员权限，界面检测高完整性令牌并提供 UAC 提权重启；
  安装后若要求重启只提示，不自动重启。
- 命令行：`--wu-scan` 只查询并打印（无需图形界面）。

### 病毒库（ClamAV）

- 配置项：freshclam 路径、病毒库目录、更新镜像、HTTP 代理（host:port）。
- 状态：读取 main/daily/bytecode 的 512 字节头部
  （`ClamAV-VDB:<构建时间>:<版本>:…`）显示版本与日期。
- 更新：按配置生成 `freshclam.conf`（DatabaseDirectory / DatabaseMirror /
  HTTPProxyServer / HTTPProxyPort），后台运行 `freshclam --stdout`，
  输出原样显示。
- 离线导入：校验 `.cvd/.cld` 头部 → 旧库备份为 `<name>.bak-<时间>` →
  拷贝到病毒库目录。

## IIS 实时拦截模块（1.7 新增）

- 结构：`iis-filter/` 是独立的 Rust cdylib crate（ISAPI 过滤器），导出
  `GetFilterVersion` / `HttpFilterProc`，注册 `SF_NOTIFY_PREPROC_HEADERS`
  （HTTP 与 HTTPS），在 IIS 工作进程内对每个请求套用 WAF 规则，命中即返回
  403 并写拦截日志。属于用户态过滤器，不含内核驱动。
- 布局与 `httpfilt.h` 一致（mingw-w64 的头文件为准：HTTP_FILTER_CONTEXT /
  HTTP_FILTER_PREPROC_HEADERS / HTTP_FILTER_VERSION，状态码 0x08000000 系列）。
- 配置与日志都放在 DLL 同目录：
  - `waf_rules.json`：规则，由控制台按内置 `WAF_SIGS` 导出；
  - `allow_ips.txt`：放行 IP/CIDR，每行一个；
  - `waf_blocks.log`：拦截记录（epoch 秒、IP、方法、URL、命中规则，TSV）。
- 控制台：「WAF 检测」页的「IIS 实时拦截模块」区：显示模块文件与注册状态，
  安装/更新（复制 DLL 到 `%ProgramData%\WebGuard\iis`，用 `appcmd` 注册全局
  `isapiFilters`）、卸载、导出规则、增量读取拦截记录。安装/卸载需要管理员
  权限，`iisreset` 后生效。
- 位宽：32/64 位 IIS 工作进程需要对应位宽的 DLL；32 位构建需要
  `rustup target add i686-pc-windows-gnu` 和 32 位 mingw。
- 说明：没有安装 IIS 的机器也能构建模块，但只能在真实 IIS 环境里验证拦截效果。

### 1.7 补充：木马扫描默认目标

- 扫描目录留空时，默认扫描内存（Windows）与系统关键目录：System32、
  SysWOW64、Windows\Temp、ProgramData、TEMP/TMP、APPDATA、LOCALAPPDATA、
  用户与全局启动目录（非 Windows 为 /tmp、/var/tmp、/etc 等）。
- 内存扫描：Toolhelp32 枚举进程，只扫脚本宿主（w3wp、httpd、php-cgi、java、
  dotnet、powershell、cmd、mysql 等），OpenProcess + VirtualQueryEx +
  ReadProcessMemory 读取可读的已提交区域，只匹配高危 webshell 特征，
  每进程最多 256 MB。需要相应权限，读不到的区域跳过；结果不可隔离。
- 命令行：`--scan-default [--exts ...]` 可在无界面环境执行同一逻辑。

## 1.7.1 修复（数据可靠性与正确性）

- **原子保存**：state.json 先写临时文件再 rename，崩溃不会写坏配置；
  保存失败会在界面提示（以前静默忽略）。
- **损坏文件保护**：state.json 解析失败时备份为 `state.json.corrupt-<时间>` 并提示，
  不再静默回落默认值、下次保存覆盖原文件。
- **数据目录固定**：Windows 改为 `%LOCALAPPDATA%\WebGuard\data`（不再随启动目录变化），
  首次运行自动从旧的「当前目录\safedog_data」迁移；`SAFEDOG_DATA_DIR` 仍可覆盖。
- **本地时间**：时间显示改用 chrono 的本地时区（以前是按 UTC 换算，中国区差 8 小时）。
- **Unicode 文件对话框**：文件夹/文件选择改用 `SHBrowseForFolderW` /
  `GetOpenFileNameW`，中文路径不再乱码。
- **单实例**：GUI 模式用命名互斥量（Windows）/ lock 文件（Linux）防止两个窗口
  互相覆盖 state.json；截图与命令行模式不受限制。
- **封禁状态恢复**：启动时把持久化的 `fw_bans` 恢复进 CC 引擎，重启后封禁仍然
  生效，过期记录会在第一次 tick 自动解封。

## 数值一览

见 mechanics.json（同一份数值的机器可读版）。
