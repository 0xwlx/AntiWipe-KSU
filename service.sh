#!/system/bin/sh
# AntiWipe KSU 启动服务脚本 (service.sh)
# 设计特性：
#   1. 晚加载（等待 sys.boot_completed=1 + 缓冲延迟），绝不干扰早期挂载、FBE 解密与软重启流程
#   2. 可重入（幂等），支持冷启动、软重启、以及临时 Root 提权后手动热拉起

MODDIR="${0%/*}"
AW_DATA_DIR="/data/adb/antiwipe"

# 确保基础运行目录与软链接存在
mkdir -p "$AW_DATA_DIR/logs" "$AW_DATA_DIR/run" "$AW_DATA_DIR/quarantine" 2>/dev/null
if [ -d "/data/adb/ksu/bin" ] && [ ! -L "/data/adb/ksu/bin/antiwipe" ]; then
    ln -sf "$MODDIR/bin/antiwipe" "/data/adb/ksu/bin/antiwipe" 2>/dev/null
fi

. "$MODDIR/lib/env.sh"
. "$MODDIR/lib/log.sh"
. "$MODDIR/lib/policy.sh"
. "$MODDIR/lib/scanner.sh"
. "$MODDIR/lib/canary.sh"

aw_detect_env
aw_load_config

# 1. 等待系统完全进入桌面（最多等待 180 秒；若系统卡开机则主动放弃上锁，绝不雪上加霜）
BOOT_WAIT=0
WAS_ALREADY_BOOTED=0
if [ "$(getprop sys.boot_completed 2>/dev/null)" = "1" ]; then
    WAS_ALREADY_BOOTED=1
fi

while [ "$(getprop sys.boot_completed 2>/dev/null)" != "1" ]; do
    sleep 2
    BOOT_WAIT=$((BOOT_WAIT + 2))
    if [ "$BOOT_WAIT" -ge 180 ]; then
        aw_log "ERROR" "service" "等待 sys.boot_completed 超时(180s)，为保障锁BL安全，本次放弃自动上锁"
        aw_update_prop_desc "异常: 开机超时未上锁"
        exit 1
    fi
done

# 2. 缓冲延迟：刚开机/软重启完成时按 BOOT_DELAY_SEC 等待；若是开机后手动热启动则仅短延迟 2 秒
DELAY_SEC="${BOOT_DELAY_SEC:-15}"
case "$DELAY_SEC" in
    ''|*[!0-9]*) DELAY_SEC=15 ;;
esac
if [ "$WAS_ALREADY_BOOTED" = "1" ]; then
    sleep 2
else
    sleep "$DELAY_SEC"
fi

# 2.5 检测临时 Root 启动生命周期：精确区分完整冷重启 (cold_boot)、软重启 (soft_reboot) 与热启动 (hot_restart)
aw_detect_boot_lifecycle "$WAS_ALREADY_BOOTED"
aw_log "INFO" "service" "生命周期识别: type=${AW_BOOT_LIFECYCLE}, boot_id=${AW_BOOT_ID}, uptime=${AW_UPTIME_SEC}s, zygote=${AW_ZYGOTE_PID}"

# 3. 检查启动期紧急禁用开关（boot 阶段允许响应内置存储根目录救援标记以便 MTP/ADB 救砖）
if aw_is_emergency_disabled "boot"; then
    REASON="$AW_DISABLE_REASON"
    aw_log "WARN" "service" "检测到紧急禁用开关 (${REASON})，跳过上锁并保持解锁状态"
    aw_policy_unlock "emergency_switch:${REASON}" >/dev/null 2>&1
    aw_update_prop_desc "已暂停 (${REASON})"
    exit 0
fi

# 4. 启动时执行一次模块与扩展脚本目录静态巡检（Audit 模式下严格只记录告警、绝不自动禁用！）
aw_log "INFO" "service" "AntiWipe 服务启动 (框架=${AW_KSU_VARIANT}, 域=${AW_ROOT_DOMAIN}, 生命周期=${AW_BOOT_LIFECYCLE}, 配置模式=${MODE})"
aw_scan_all_modules "boot" >/dev/null 2>&1

# 4.5 部署 Canary 金丝雀软格机诱饵（仅在启用时，绝不触碰 /data/adb/modules）
if [ "${CANARY_ENABLED:-1}" = "1" ]; then
    aw_canary_init >/dev/null 2>&1 || true
fi

# 5. 应用 L1 运行时 SELinux 策略
rm -f "$AW_DATA_DIR/run/unlock_until" 2>/dev/null
if aw_policy_apply "$MODE"; then
    aw_log "INFO" "service" "L1 运行时策略加载成功 (当前模式: ${MODE}, BLOCK_SU_REBOOT=${BLOCK_SU_REBOOT:-0})"
else
    aw_log "ERROR" "service" "L1 运行时策略加载出现异常，请执行 antiwipe status 检查"
fi

# 6. 重启拉起 L2 后台守护进程（先彻底回收上一轮软重启残留的主进程及 logcat/inotifyd 子进程，杜绝旧代码滞留与进程堆积）
sh "$MODDIR/lib/daemon.sh" restart >/dev/null 2>&1 &

exit 0
