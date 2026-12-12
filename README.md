# AntiWipe KSU 防格机卫士 v1.0（公开测试版 Beta）

- **版本**：`v1.0` (`versionCode=1000`)
- **作者**：`0xwlx`
- **适用环境**：**锁 Bootloader 临时 Root**（靠软重启维持环境）以及 **KernelSU 及其分支（SukiSU / SukiSU-Ultra / KernelSU-Next / MKSU）**

> 当前为 **v1.0 公开测试版（Beta）**。本模块专注于**防止恶意脚本/模块擦除底层物理分区（硬格机）与清空核心用户目录（软格机）**，**不防**已获 Root 授权后的隐私数据读取或外传窃密（如读取应用数据库/相册上传）。

> GitHub：https://github.com/0xwlx/AntiWipe-KSU ｜ 下载：[Releases](https://github.com/0xwlx/AntiWipe-KSU/releases)
>
> 真机验证：vivo Y200t / Android 14 / SukiSU（L1 内核硬拦截已实测）。

## 截图

| WebUI 总览 | WebUI 防线 |
|---|---|
| ![WebUI 总览](docs/screenshots/overview.jpg) | ![WebUI 防线](docs/screenshots/defense.jpg) |

## 下载与哈希校验

从 [Releases](https://github.com/0xwlx/AntiWipe-KSU/releases) 下载 `antiwipe-ksu-v1.0-beta.zip` 和 `antiwipe-ksu-v1.0-beta.zip.sha256`，刷入前校验完整性：

```sh
sha256sum -c antiwipe-ksu-v1.0-beta.zip.sha256
# 或手动比对
sha256sum antiwipe-ksu-v1.0-beta.zip
```

输出应与 `.sha256` 文件 / Release 说明中的哈希一致，不一致请勿刷入，重新下载。

模块内置 `updateJson`，KernelSU / SukiSU 管理器可据此检查更新。

---

## 一、为什么专门针对临时 Root 设计

### 1.1 临时 Root 场景长什么样

锁 BL（Bootloader 未解锁）的设备没法刷改 `boot` 镜像，常见的临时 Root 做法是：开机后利用内核漏洞提权，在运行时把 KernelSU / SukiSU 加载进内核，靠**软重启**（只重启 Android 框架 / zygote，不重启内核）维持这个临时 Root 环境。它的特点是：

- **Root 只活在内存里**：内核和策略都是运行时状态，设备一旦**硬重启**（完整冷重启），临时 Root 就没了，回到干净的原厂无 Root 状态，要重新走提权流程。
- **不能碰物理分区**：`boot`、`init_boot`、`vendor_boot`、`system`、`vendor` 等分区一旦被改，锁 BL 下轻则校验失败不开机，重则直接变砖且没法靠刷机救。
- **怕的正是「格机脚本」**：网上流传的伪装清理脚本、恶意模块拿到 Root 后，用 `dd` 擦 `boot`/`userdata` 等分区、或 `rm -rf` 清空核心目录。锁 BL 设备被擦分区后往往无解，所以要在**运行时**就把这类动作拦住。

### 1.2 AntiWipe 的针对性设计

- **纯内存 SELinux 策略**：L1 通过 `ksud sepolicy` 只在内核内存里改策略，不落盘、不写分区。硬重启后策略与临时 Root 一起 100% 归零——这既是救砖手段（出任何问题硬重启就干净），也是能力边界（硬重启后没有 Root，也就没有防护，需要重新提权并软重启加载模块）。
- **无持久化注入**：**无 `sepolicy.rule`、无 `post-fs-data.sh`**，不在开机早期阶段注入策略，避免影响临时 Root 的提权/加载流程，也避免卡开机。
- **默认零挂载、零阻断起步**：首次安装带 `skip_mount`（不挂载任何文件到系统分区）和 `MODE="audit"`（观察模式，只记录不阻断），先让你看清状态再手动开拦截，不会一刷进去就误伤正常模块。
- **软重启重新加载**：软重启后内核和临时 Root 还在，模块服务会重新启动并按配置重新上锁；L4 的 `full` 挂载模式也需要一次软重启才能把包装器挂到 `/system/bin` 生效。硬重启则一切归零（见上）。
- **免 Root 救砖开关**：在内置存储根目录放 `/sdcard/antiwipe_disable`，下次启动/软重启时模块跳过上锁。默认只在启动阶段响应这个文件、运行时不响应，防止有存储权限的普通应用或脚本偷偷解锁。
- **依赖全局 SELinux Enforcing**：L1 硬拦截靠内核 SELinux 鉴权，前提是全局 SELinux 处于 **Enforcing**。如果你的临时 Root 方案把全局 SELinux 置为 Permissive，内核不会真正阻断写入，L1 会自动降级为仅检测、记录和告警，L2/L3/L4 仍按配置工作。刷入后先用 `antiwipe status` / `antiwipe diag` 确认全局状态。

### 1.3 核心安全承诺（锁 BL 红线）

1. **零分区写入**：绝不修改 `boot`、`init_boot`、`vendor_boot`、`system`、`vendor` 等任何物理分区。
2. **零早期注入**：无 `sepolicy.rule`、无 `post-fs-data.sh`，默认 `skip_mount` + `audit`。
3. **硬重启 100% 归零复原**：所有策略驻留内存，长按电源键硬重启即可彻底清空、恢复原厂状态。

---

## 二、各个 L 的用处（四层纵深防线）

| 层级 | 防什么 | 怎么防 | 防不住什么 |
|---|---|---|---|
| **L1 内核 SELinux 硬锁** | `dd` 擦分区、原生程序直写块设备、强行 `setenforce 0` 关 SELinux 后再格机 | 运行时剥离 Root 域对 37 类块设备（`blk_file`）的写/创建权限，封锁 `setenforce 0`（可选连 `load_policy` 一起锁）；排除 `loop`/`zram`/`ram` 等虚拟设备保模块镜像挂载；哨兵块节点闭环自检确认真的拦得住 | 全局 Permissive 时不阻断；同级 Root 专门调用 `ksud` supercall 定向改策略对抗；普通文件删除（那是 L2/L4 的事） |
| **L2 守护 + Canary 诱饵** | `.sh` 软格机 `rm -rf` 清目录、违规行为事后无据可查 | 后台守护捕获内核 AVC 违规并回溯进程链；在 `/data/adb` 与 `/data/media/0` 布设首位诱饵文件，`inotifyd` 毫秒级监听，被删立即报警、取证并补种；多因子评分确认恶意后可强杀违规进程（需开启） | 诱饵被绕开、只删特定目录的定向脚本可能晚发现；强杀默认关，只记录时靠 L1/L4 阻断 |
| **L3 静态查杀** | 恶意模块/脚本还没运行就先识别，伪装清理脚本、混淆载荷 | 纯静态扫描（绝不执行被测文件）：开机巡检模块与 KSU `.d` 脚本目录，手动 `antiwipe scan` 扫任意文件；识别 `dd` 擦分区、`rm -rf` 软格机、Base64/`gzexe` 混淆等特征，纯注释行不误报；`audit` 模式只记录、绝不自动禁用模块 | 高度混淆、运行时才解密的载荷可能漏检；静态判定是参考不是保证，陌生脚本仍要谨慎授权 |
| **L4 安全命令拦截** | `.sh` 里 `rm`/`chmod`/`dd` 等命令软格机、参数乱序与 `..` 路径跳转绕过 | 可选包装 `rm`/`chmod`/`dd`/`blkdiscard`/`wipefs` 等高危命令，规范化路径后判定，拦核心目录删除与分区写入；普通 App/非 Root 进程零开销透传原版 `toybox` | 只管走这些命令的脚本，原生二进制直写块设备靠 L1；`path` 档可被绝对路径 `/system/bin/rm` 绕过，要防遮蔽用 `full` 档 |

### L1 内核 SELinux 硬锁（核心边界）

开机完成并缓冲约 15 秒后，通过 `ksud sepolicy` 在内核内存中对当前 Root 域（如 `su` / `ksu`）剥离底层块设备写权限（自动排除 `loop_device`、`loop_control_device`、`ram_device`、`zram_device`，否则会影响 KSU 模块镜像挂载），并封锁 `setenforce 0`，阻断原生 C/C++ 程序用 `dd`/`BLKDISCARD`/改 GPT 破坏分区。写入会被内核直接硬拒（`Permission denied`）。内置哨兵块节点做闭环自检：状态里能看到哨兵是否「已阻断」，确认策略真的生效而不是假装上锁。配置项 `LOCK_LOAD_POLICY="1"` 可连 `load_policy` 一起封锁（默认关，保第三方工具兼容）。

### L2 守护进程 + Canary 诱饵

低功耗守护进程实时捕获 AVC 违规事件并记录取证日志（WebUI「审计」页可看时间线），同时在 `/data/adb` 与 `/data/media/0`（及 `/sdcard`）布设首位诱饵文件（如 `000_antiwipe_guard.tmp`）：软格机脚本 `rm -rf` 扫目录时通常会先删到诱饵，`inotifyd` 毫秒级响应 + 多因子评分（不凭单个 `rm` 进程名误杀）确认恶意后报警、补种诱饵。开启 `KILL_ON_VIOLATION="1"` 后（仅 `enforce` 模式）还会强杀确认的恶意进程/父脚本；三级应急「紧急完整冷重启」默认关闭，需主动开启且有多重防重启循环保护，原理是冷重启瞬间剥离临时 Root、终止恶意脚本。

### L3 静态查杀引擎

纯静态分析，绝不执行被测文件。覆盖已安装/待更新模块、KSU `.d` 脚本目录（`service.d` 等）、`/data/local/tmp`，可手动扫下载目录。识别 `dd of=/dev/block/...`、`rm -rf` 核心目录、Base64/`gzexe` 混淆载荷与常见恶意符号，支持 `gzexe` 静态解包再扫，纯注释行降噪防误报。判定分 CLEAN / SUSPICIOUS / MALICIOUS。**`audit` 模式下严格只记录、绝不自动禁用模块**；`enforce` 模式下可按 `AUTO_DISABLE_MALICIOUS_MODULE` 配置自动禁用判定恶意的新模块。

### L4 安全命令拦截（包装器）

三档，WebUI「防线」页或 `antiwipe wrapper <off|path|full>` 切换：

- **`off`（默认）**：`skip_mount` 零挂载，什么都不拦，兼容性最高。
- **`path`**：零挂载，仅对 PATH 前置环境（如 KSU 的 bin 目录）生效，脚本写绝对路径 `/system/bin/rm` 能绕过。
- **`full`（推荐）**：把包装器挂载到 `/system/bin` 遮蔽原版 `rm`/`chmod`/`dd`/`blkdiscard`/`wipefs`，防绝对路径绕过；**需要软重启一次才挂载生效**。非 Root/普通 App 进程直接透传原版 `toybox`，零开销、不影响日常使用。`audit` 模式下 L4 只记录不拦截。

---

## 三、怎么设置模块

### 3.1 首次安装（推荐流程）

1. **刷入**：在 KernelSU / SukiSU 管理器刷入 `antiwipe-ksu-v1.0-beta.zip`（安装时可用音量键选择是否执行首次巡检）。
2. **软重启**：刷完点管理器的 ****（不要硬重启，硬重启临时 Root 就没了）。进桌面后等约 15~20 秒缓冲，模块服务自动启动。
3. **先看状态（默认观察模式）**：打开模块 WebUI「总览」，确认守护运行、全局 SELinux 为 Enforcing、四层防线状态正常；或终端执行：
```sh
su -c antiwipe status
su -c antiwipe selftest
```
默认 `audit` 只记录不阻断，先确认无异常告警、无误报，再开拦截。
4. **开强制拦截 + L4**：WebUI 点「开启强制拦截」，「防线」页把 L4 切到「全量 full」；或终端等价命令：
```sh
su -c "antiwipe enforce && antiwipe wrapper full"
```
5. **再软重启一次**让 L4 `full` 挂载生效，回来确认总览页显示「防护运行中」、L1 哨兵已阻断、L4 `full` 已挂载。再跑一遍 `su -c antiwipe selftest` 和 `su -c antiwipe diag` 做闭环确认。

### 3.2 常用命令

```sh
su -c antiwipe status # 查看防护状态（模式/哨兵/守护/Canary/L4/生命周期）
su -c antiwipe selftest # 8 项零风险无害自检
su -c antiwipe diag # 深度诊断：内核策略、哨兵原始报错、setenforce 拦截探测
su -c antiwipe enforce # 强制拦截模式
su -c antiwipe audit # 观察模式（从 enforce 降级需音量减键确认）
su -c antiwipe unlock 300 # 临时解锁 5 分钟（音量减键确认，到期自动重锁）
su -c antiwipe lock # 提前结束解锁、立即重锁
su -c antiwipe scan # 扫描全部模块与扩展脚本
su -c antiwipe scan --scripts # 专项扫.d 目录、/data/local/tmp、Download 的.sh
su -c antiwipe scan /sdcard/Download/某脚本.sh # 扫单个可疑文件（纯静态不执行）
su -c antiwipe log 30 # 看最近运行日志；log json 看取证记录
su -c antiwipe wrapper status # 看 L4 档位；wrapper full|path|off 切换
su -c antiwipe config show # 看完整配置
su -c antiwipe whitelist list # 看白名单
```

### 3.3 推荐设置组合

配置文件在 `/data/adb/antiwipe/config.conf`（首次安装由 `config.default.conf` 复制，升级不覆盖），WebUI「防线」页的开关与之对应，也可用 `su -c antiwipe config set <KEY> <VALUE>` 修改，改完执行 `su -c antiwipe lock` 立即重载。

**日常推荐档（大多数人）**：

- `MODE="enforce"` + L4 `full`：L1 硬锁 + L4 防删全开。
- `CANARY_ENABLED="1"`（默认开）：诱饵监测。
- `KILL_ON_VIOLATION="0"`（默认关）：先只阻断+记录，确认无误报后再考虑开强杀。
- `EMERGENCY_REBOOT_ENABLED="0"`（默认关）、`BLOCK_SU_REBOOT="0"`（默认关）：不折腾重启相关。
- `REQUIRE_HW_KEY_CONFIRM="1"`（默认开）：解锁/降级要按音量减键，防脚本偷偷解锁。
- `SCAN_EXTRA_SCRIPTS="1"`（默认开）、`SCAN_SDCARD_DOWNLOADS="0"`（默认关）：巡检范围够用且省电，下载目录手动扫。

**保守档（先观察、怕误伤）**：

- `MODE="audit"` + L4 `off` 或 `path`：纯检测记录，跑几天看审计日志无误报，再切 `enforce` + `full`。
- 其余保持默认。注意 `audit` 下不阻断任何操作，这段时间别运行来路不明的脚本。

**进阶可选（懂了再开）**：

- `KILL_ON_VIOLATION="1"`：确认恶意时强杀进程（仅 `enforce` 生效）。
- `LOCK_LOAD_POLICY="1"`：连 `load_policy` 一起锁。
- `BLOCK_SU_REBOOT="1"`：封锁 Root 域直接触发重启进 Recovery（可能影响终端手动 `reboot`）。
- `EMERGENCY_REBOOT_ENABLED="1"`：高危确认时紧急冷重启脱离临时 Root（默认关，有冷却/熔断保护，开启前想清楚会丢临时 Root）。
- `STRICT_DATA_PROTECT="1"`：严格数据区锁，效果因 ROM 而异（见能力边界）。
- `PROTECT_CONFIG_IMMUTABLE="1"` / `ENABLE_TRUSTED_DOMAIN="1"`：配置防篡改 / KSU App Profile 可信域，按需开启。

不要改 `EXCLUDE_BLK_TYPES` 里移除 `loop_device`，会影响 KSU 模块镜像挂载；不要开 `ALLOW_RUNTIME_SDCARD_DISABLE`，那会让有存储权限的应用能在运行时静默解锁。

### 3.4 日常使用习惯

- **陌生 `.sh` / 模块先扫再授权**：下载后先在 WebUI「审计」页点扫描，或 `su -c antiwipe scan <路径>`，判定 MALICIOUS 就别给 Root；SUSPICIOUS 也要看清命中原因再决定。
- **临时维护解锁**：刷机/调试需要临时放开时，WebUI 点「解锁 5m」或 `su -c antiwipe unlock 300`，10 秒内按物理音量减键确认，到期自动重锁，也可 `antiwipe lock` 提前锁。解锁期间防护是放开的，别在这段时间运行陌生脚本。
- **白名单**：确认误报的模块/文件可加白名单（WebUI「白名单」页，或 `antiwipe whitelist add-mod <模块ID>` / `add-sha256 <哈希>`，`enforce` 下添加需音量键确认）。白名单等于放行，只加自己确认安全的。
- **看审计日志**：WebUI「审计」页有拦截时间线；终端 `antiwipe log` / `antiwipe log json`。出现拦截先看是哪个进程触发，别急着关防护。

### 3.5 出问题救砖（按顺序试）

1. **运行时立即解锁（需 Root）**：创建 `/data/adb/antiwipe/disable`，守护进程 10 秒内自动解除 L1/L4 锁。
2. **启动期免 Root 救砖**：用电脑 MTP/ADB 在内置存储根目录放 `/sdcard/antiwipe_disable`，然后软重启，启动阶段跳过上锁（运行时默认不响应这个文件，必须重启/软重启才生效）。
3. **终极兜底**：长按电源键**硬重启**。零分区修改、无持久化策略，硬重启后临时 Root 与防护策略 100% 归零，回到原厂状态，再按你的临时 Root 流程重新提权即可。

---

## 四、能力边界与已知局限（诚实说明）

1. **核心内核边界 vs 纵深辅助层**：
- **已通过真机内核级闭环验证的核心能力**：底层块设备写保护（`blk_file`）与防强行关闭全局 SELinux（`setenforce 0`）。
- **通用文件/属性规则限制**：`STRICT_DATA_PROTECT`、Recovery 文件、`input_device` 及 `powerctl_prop` 受 KernelSU 父属性按位或（`|=`）放行机制限制，效果因具体 ROM 策略存在差异，不承诺绝对内核阻断；软格机与双清拦截依赖 L2 Canary + L3 静态扫描 + L4 包装器纵深协同。
2. **不防已授权 Root 后的隐私窃密**：本模块定位为防格机/防数据毁灭，无法阻止已被用户授予 Root 权限的程序读取应用数据或通过网络外传，未知脚本运行前请务必先执行 `antiwipe scan`。
3. **同级 Root 定向对抗边界**：本模块无法拦截具备同级受控域且专门针对 AntiWipe 调用 `/data/adb/ksud` supercall 的定向对抗。
4. **依赖全局 SELinux `Enforcing`**：若设备全局 SELinux 处于 `Permissive`，内核不会阻断违规写入，L1 自动降级为仅审计与通知告警，L2/L3/L4 仍按配置工作。
5. **硬重启即无防护**：临时 Root 的固有边界——硬重启后 Root 与防护一起消失，重新提权后记得软重启让模块重新上锁，并确认状态为「防护运行中」再运行陌生脚本。

欢迎提 Issue 反馈混淆绕过思路与机型兼容情况，反馈时请附 `antiwipe status` / `antiwipe diag` 输出（注意脱敏）。

---

## 五、开源协议 / License

Copyright (C) 2026 0xwlx

本项目以 **GNU General Public License v3.0（GPL-3.0）** 发布，协议全文见仓库根目录 [LICENSE](LICENSE) 文件。

协议要点简述（不替代协议全文）：

- 你可以自由使用、复制、修改和分发本项目，包括用于商业用途；
- 修改或衍生作品在分发时必须同样以 GPL-3.0 开源，并保留原作者的版权声明与协议声明，注明你所做的修改；
- 本项目**不提供任何担保**（无适销性或特定用途适用性的明示/默示担保）。

**免责声明**：本模块按「现状」提供。刷机、Root 及运行涉及系统底层的模块本身存在风险，包括但不限于数据丢失、系统损坏或设备变砖；使用前请自行备份重要数据并确认机型/环境兼容性。因使用本模块造成的任何数据丢失、设备损坏或其他后果，由使用者自行承担，作者不承担责任。本模块的能力边界见上文「能力边界与已知局限」一节——它降低格机风险，但不保证拦截一切攻击。

---

Copyright (C) 2026 0xwlx

This project is licensed under the **GNU General Public License v3.0 (GPL-3.0)**; see the [LICENSE](LICENSE) file in the repository root for the full text.

In short (not a substitute for the license text): you may freely use, copy, modify, and distribute this project, including commercially; derivative works, when distributed, must remain open source under GPL-3.0 with the original copyright and license notices preserved and changes noted. This project comes with **no warranty** of any kind.

**Disclaimer**: This module is provided "as is". Flashing, Root, and running low-level system modules carry inherent risks, including data loss, system damage, or bricking. Back up your data and verify compatibility before use. The author is not liable for any data loss, device damage, or other consequences arising from its use. See the capability-boundaries section above — it reduces wipe risk but does not guarantee blocking every attack.
