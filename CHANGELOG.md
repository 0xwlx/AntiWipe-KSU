# Changelog

## v1.0-beta (versionCode 1000) - 2026-12-12

首个公开测试版，面向锁 Bootloader 临时 Root（KernelSU / SukiSU）环境。

- **L1 内核 SELinux 硬锁**：运行时剥离 Root 域对 37 类块设备的 `blk_file` 写权限（排除 loop/zram/ram），封锁 `setenforce 0` 与 `load_policy`，内核硬拒 `Permission denied`。
- **L2 守护与 Canary 诱饵**：AVC 违规捕获与父进程链回溯，`/data/adb` 与 `/data/media/0` 诱饵被删报警补种，三级应急响应（紧急冷重启默认关）。
- **L3 静态查杀**：`antiwipe scan` 识别 dd 擦分区、rm -rf 软格机、Base64/gzexe 混淆载荷与常见恶意符号，纯静态不执行。
- **L4 安全命令拦截**：可选 `wrapper full` 挂载 rm/chmod/dd，普通进程零开销透传 toybox。
- **锁 BL 友好**：零物理分区修改、无持久化 `sepolicy.rule`、默认 audit 观察模式、默认 `skip_mount` 零挂载，硬重启 100% 归零，`/sdcard/antiwipe_disable` 救砖开关。
- WebUI 暗夜安全面板（总览 / 防线 / 审计 / 白名单四页）。
- 真机验证：vivo Y200t / Android 14 / SukiSU，L1 硬拦截实测通过。

能力边界：防格机变砖，不防已授权 Root 后的隐私窃密或联网上传。
