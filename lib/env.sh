#!/system/bin/sh
# AntiWipe 环境识别与配置管理库 (lib/env.sh)
# 兼容 POSIX sh (ash / mksh / dash)
# shellcheck disable=SC2034

export PATH="/data/adb/ksu/bin:/data/adb/ap/bin:/data/adb/magisk:/system/bin:/system/xbin:${PATH}"

AW_MOD_ID="antiwipe_ksu"
AW_DATA_DIR="/data/adb/antiwipe"
AW_CONF_FILE="${AW_DATA_DIR}/config.conf"
AW_WHITELIST_FILE="${AW_DATA_DIR}/whitelist.conf"
AW_RUN_DIR="${AW_DATA_DIR}/run"
AW_LOG_DIR="${AW_DATA_DIR}/logs"
AW_SENTINEL_DEV="/dev/antiwipe_sentinel"

if [ -z "${MODDIR:-}" ]; then
    if [ -n "${MODPATH:-}" ] && [ -d "${MODPATH}" ]; then
        MODDIR="${MODPATH}"
    else
        MODDIR="/data/adb/modules/${AW_MOD_ID}"
    fi
fi

# 探测 KernelSU 及其分支环境、当前 SELinux 域与 ksud 工具路径
aw_detect_env() {
    AW_IS_KSU="0"
    AW_KSU_VARIANT="Unknown"
    AW_KSUD_BIN=""
    AW_BUSYBOX_BIN=""

    if [ -x "/data/adb/ksud" ]; then
        AW_KSUD_BIN="/data/adb/ksud"
    elif command -v ksud >/dev/null 2>&1; then
        AW_KSUD_BIN="$(command -v ksud)"
    fi

    if [ -x "/data/adb/ksu/bin/busybox" ]; then
        AW_BUSYBOX_BIN="/data/adb/ksu/bin/busybox"
    elif command -v busybox >/dev/null 2>&1; then
        AW_BUSYBOX_BIN="$(command -v busybox)"
    fi

    if [ "${KSU:-}" = "true" ] || [ -n "$AW_KSUD_BIN" ] || [ -d "/data/adb/ksu" ]; then
        AW_IS_KSU="1"
        KSUD_VER_STR=""
        if [ -n "$AW_KSUD_BIN" ]; then
            KSUD_VER_STR="$("$AW_KSUD_BIN" --version 2>/dev/null || "$AW_KSUD_BIN" -V 2>/dev/null || true)"
        fi
        UNAME_STR="$(uname -r 2>/dev/null || true)"

        if [ "${KSU_SUKISU:-}" = "true" ] || printf '%s %s' "$KSUD_VER_STR" "$UNAME_STR" | grep -qi "suki"; then
            AW_KSU_VARIANT="SukiSU"
        elif [ "${KSU_NEXT:-}" = "true" ] || printf '%s' "$KSUD_VER_STR" | grep -qi "next"; then
            AW_KSU_VARIANT="KernelSU-Next"
        elif printf '%s' "$KSUD_VER_STR" | grep -qi "mksu\|magic"; then
            AW_KSU_VARIANT="MKSU"
        elif printf '%s' "$KSUD_VER_STR" | grep -qi "wild"; then
            AW_KSU_VARIANT="Wild-KSU"
        else
            AW_KSU_VARIANT="KernelSU"
        fi
    fi

    # 读取当前 root 进程的 SELinux 上下文与域 (通常为 u:r:su:s0 -> su)
    AW_SELF_CONTEXT=""
    if [ -r "/proc/self/attr/current" ]; then
        AW_SELF_CONTEXT="$(tr -d '\000\r\n' < /proc/self/attr/current 2>/dev/null || true)"
    fi
    if [ -z "$AW_SELF_CONTEXT" ]; then
        AW_SELF_CONTEXT="$(id -Z 2>/dev/null | tr -d '\r\n' || true)"
    fi

    AW_ROOT_DOMAIN="$(printf '%s' "$AW_SELF_CONTEXT" | awk -F: '{if (NF>=3) print $3; else print ""}')"
    case "$AW_ROOT_DOMAIN" in
        ''|*[!a-zA-Z0-9_]*)
            AW_ROOT_DOMAIN="su"
            ;;
    esac

    # 探测 ksud sepolicy 支持的子命令 (patch / apply / check)
    AW_SEPOLICY_METHOD="none"
    if [ -n "$AW_KSUD_BIN" ]; then
        SEP_HELP="$("$AW_KSUD_BIN" sepolicy --help 2>&1 || true)"
        if printf '%s' "$SEP_HELP" | grep -q "patch"; then
            AW_SEPOLICY_METHOD="ksud_patch"
        elif printf '%s' "$SEP_HELP" | grep -q "apply"; then
            AW_SEPOLICY_METHOD="ksud_apply"
        else
            # 默认尝试 ksud sepolicy patch
            AW_SEPOLICY_METHOD="ksud_patch"
        fi
    fi
}

# 获取全局 SELinux 模式: Enforcing / Permissive / Disabled
aw_get_selinux_mode() {
    if [ -r "/sys/fs/selinux/enforce" ]; then
        ENF_VAL="$(cat /sys/fs/selinux/enforce 2>/dev/null || true)"
        if [ "$ENF_VAL" = "1" ]; then
            printf 'Enforcing\n'
            return 0
        elif [ "$ENF_VAL" = "0" ]; then
            printf 'Permissive\n'
            return 0
        fi
    fi
    if command -v getenforce >/dev/null 2>&1; then
        GE_VAL="$(getenforce 2>/dev/null | tr -d '\r\n' || true)"
        if [ -n "$GE_VAL" ]; then
            printf '%s\n' "$GE_VAL"
            return 0
        fi
    fi
    printf 'Disabled\n'
}

# 安全加载配置（仅解析白名单配置项，防止配置文件被注入任意 Shell 命令）
aw_load_config() {
    MODE="audit"
    STRICT_DATA_PROTECT="0"
    LOCK_LOAD_POLICY="0"
    KILL_ON_VIOLATION="0"
    CANARY_ENABLED="1"
    CANARY_CHECK_INTERVAL_SEC="5"
    BLOCK_SU_REBOOT="0"
    EMERGENCY_REBOOT_ENABLED="0"
    EMERGENCY_REBOOT_COOLDOWN_SEC="600"
    EMERGENCY_REBOOT_MIN_UPTIME_SEC="90"
    EMERGENCY_REBOOT_MAX_PER_HOUR="2"
    BOOT_DELAY_SEC="15"
    WATCHDOG_INTERVAL_SEC="30"
    AUTO_DISABLE_MALICIOUS_MODULE="1"
    SCAN_EXTRA_SCRIPTS="1"
    SCAN_SDCARD_DOWNLOADS="0"
    NOTIFY_ON_ALERT="1"
    EXCLUDE_BLK_TYPES="loop_device loop_control_device ram_device zram_device"
    REQUIRE_HW_KEY_CONFIRM="1"
    ALLOW_RUNTIME_SDCARD_DISABLE="0"
    ENABLE_TRUSTED_DOMAIN="0"
    PROTECT_CONFIG_IMMUTABLE="0"
    LOG_MAX_BYTES="1048576"

    if [ ! -f "$AW_CONF_FILE" ]; then
        return 0
    fi

    while IFS= read -r raw_line || [ -n "$raw_line" ]; do
        line="$(printf '%s' "$raw_line" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')"
        case "$line" in
            ''|'#'*) continue ;;
            *=*) ;;
            *) continue ;;
        esac
        key="${line%%=*}"
        val="${line#*=}"
        # 去除首尾单双引号
        val="$(printf '%s' "$val" | sed 's/^"//;s/"$//;s/^'\''//;s/'\''$//')"
        case "$key" in
            MODE)
                case "$val" in
                    audit|enforce) MODE="$val" ;;
                esac
                ;;
            STRICT_DATA_PROTECT) [ "$val" = "1" ] && STRICT_DATA_PROTECT="1" || STRICT_DATA_PROTECT="0" ;;
            LOCK_LOAD_POLICY) [ "$val" = "1" ] && LOCK_LOAD_POLICY="1" || LOCK_LOAD_POLICY="0" ;;
            KILL_ON_VIOLATION) [ "$val" = "1" ] && KILL_ON_VIOLATION="1" || KILL_ON_VIOLATION="0" ;;
            CANARY_ENABLED) [ "$val" = "0" ] && CANARY_ENABLED="0" || CANARY_ENABLED="1" ;;
            CANARY_CHECK_INTERVAL_SEC)
                case "$val" in ''|*[!0-9]*) ;; *)
                    [ "$val" -lt 2 ] && val=2
                    CANARY_CHECK_INTERVAL_SEC="$val"
                    ;;
                esac
                ;;
            BLOCK_SU_REBOOT) [ "$val" = "1" ] && BLOCK_SU_REBOOT="1" || BLOCK_SU_REBOOT="0" ;;
            EMERGENCY_REBOOT_ENABLED) [ "$val" = "1" ] && EMERGENCY_REBOOT_ENABLED="1" || EMERGENCY_REBOOT_ENABLED="0" ;;
            EMERGENCY_REBOOT_COOLDOWN_SEC)
                case "$val" in ''|*[!0-9]*) ;; *)
                    [ "$val" -lt 60 ] && val=60
                    EMERGENCY_REBOOT_COOLDOWN_SEC="$val"
                    ;;
                esac
                ;;
            EMERGENCY_REBOOT_MIN_UPTIME_SEC)
                case "$val" in ''|*[!0-9]*) ;; *)
                    [ "$val" -lt 30 ] && val=30
                    EMERGENCY_REBOOT_MIN_UPTIME_SEC="$val"
                    ;;
                esac
                ;;
            EMERGENCY_REBOOT_MAX_PER_HOUR)
                case "$val" in ''|*[!0-9]*) ;; *)
                    [ "$val" -lt 1 ] && val=1
                    EMERGENCY_REBOOT_MAX_PER_HOUR="$val"
                    ;;
                esac
                ;;
            AUTO_DISABLE_MALICIOUS_MODULE) [ "$val" = "0" ] && AUTO_DISABLE_MALICIOUS_MODULE="0" || AUTO_DISABLE_MALICIOUS_MODULE="1" ;;
            SCAN_EXTRA_SCRIPTS) [ "$val" = "0" ] && SCAN_EXTRA_SCRIPTS="0" || SCAN_EXTRA_SCRIPTS="1" ;;
            SCAN_SDCARD_DOWNLOADS) [ "$val" = "1" ] && SCAN_SDCARD_DOWNLOADS="1" || SCAN_SDCARD_DOWNLOADS="0" ;;
            NOTIFY_ON_ALERT) [ "$val" = "0" ] && NOTIFY_ON_ALERT="0" || NOTIFY_ON_ALERT="1" ;;
            REQUIRE_HW_KEY_CONFIRM) [ "$val" = "0" ] && REQUIRE_HW_KEY_CONFIRM="0" || REQUIRE_HW_KEY_CONFIRM="1" ;;
            ALLOW_RUNTIME_SDCARD_DISABLE) [ "$val" = "1" ] && ALLOW_RUNTIME_SDCARD_DISABLE="1" || ALLOW_RUNTIME_SDCARD_DISABLE="0" ;;
            ENABLE_TRUSTED_DOMAIN) [ "$val" = "1" ] && ENABLE_TRUSTED_DOMAIN="1" || ENABLE_TRUSTED_DOMAIN="0" ;;
            PROTECT_CONFIG_IMMUTABLE) [ "$val" = "1" ] && PROTECT_CONFIG_IMMUTABLE="1" || PROTECT_CONFIG_IMMUTABLE="0" ;;
            BOOT_DELAY_SEC)
                case "$val" in ''|*[!0-9]*) ;; *) BOOT_DELAY_SEC="$val" ;; esac
                ;;
            WATCHDOG_INTERVAL_SEC)
                case "$val" in ''|*[!0-9]*) ;; *) WATCHDOG_INTERVAL_SEC="$val" ;; esac
                ;;
            LOG_MAX_BYTES)
                case "$val" in ''|*[!0-9]*) ;; *) LOG_MAX_BYTES="$val" ;; esac
                ;;
            EXCLUDE_BLK_TYPES)
                # 强制保底保留 loop_device，防止误删导致 KSU 模块镜像无法挂载
                case " $val " in
                    *" loop_device "*) EXCLUDE_BLK_TYPES="$val" ;;
                    *) EXCLUDE_BLK_TYPES="loop_device $val" ;;
                esac
                ;;
        esac
    done < "$AW_CONF_FILE"
}

# 获取配置文件当前修改时间指纹（用于守护进程按需增量重载配置，避免高频解析）
aw_get_config_mtime() {
    [ -f "$AW_CONF_FILE" ] || { printf '0\n'; return 0; }
    if command -v stat >/dev/null 2>&1; then
        stat -c '%Y_%s' "$AW_CONF_FILE" 2>/dev/null && return 0
    fi
    if [ -n "${AW_BUSYBOX_BIN:-}" ]; then
        "$AW_BUSYBOX_BIN" stat -c '%Y_%s' "$AW_CONF_FILE" 2>/dev/null && return 0
    fi
    ls -l "$AW_CONF_FILE" 2>/dev/null | cksum 2>/dev/null | awk '{print $1}'
}

# 仅当 config.conf 的 mtime/大小发生变化时才重新解析配置
aw_reload_config_if_changed() {
    cur_mt="$(aw_get_config_mtime)"
    if [ "${AW_LAST_CONF_MTIME:-}" != "$cur_mt" ]; then
        aw_load_config
        AW_LAST_CONF_MTIME="$cur_mt"
    fi
}

# 执行 chattr 不可变属性操作（自动兼容系统 chattr 与 busybox chattr，不支持时静默降级）
aw_chattr_op() {
    op_flag="$1"
    shift
    if command -v chattr >/dev/null 2>&1; then
        chattr "$op_flag" "$@" >/dev/null 2>&1 || true
    elif [ -n "${AW_BUSYBOX_BIN:-}" ]; then
        "$AW_BUSYBOX_BIN" chattr "$op_flag" "$@" >/dev/null 2>&1 || true
    fi
}

# 解除配置文件与白名单的不可变属性（在解锁、降级、卸载及 CLI 合法写配置前调用）
aw_unlock_config_immutable() {
    [ -f "$AW_CONF_FILE" ] && aw_chattr_op -i "$AW_CONF_FILE"
    [ -f "$AW_WHITELIST_FILE" ] && aw_chattr_op -i "$AW_WHITELIST_FILE"
    return 0
}

# 按配置在 enforce 模式下恢复配置文件与白名单的 chattr +i 保护
aw_sync_config_immutable() {
    cur_mode_state="${1:-}"
    if [ -z "$cur_mode_state" ] && [ -f "${AW_RUN_DIR}/state" ]; then
        cur_mode_state="$(cat "${AW_RUN_DIR}/state" 2>/dev/null || true)"
    fi
    if [ "${PROTECT_CONFIG_IMMUTABLE:-0}" = "1" ] && [ "$cur_mode_state" = "enforce" ]; then
        [ -f "$AW_CONF_FILE" ] && aw_chattr_op +i "$AW_CONF_FILE"
        [ -f "$AW_WHITELIST_FILE" ] && aw_chattr_op +i "$AW_WHITELIST_FILE"
    else
        aw_unlock_config_immutable
    fi
    return 0
}

# 原子更新配置项（自动兼容 PROTECT_CONFIG_IMMUTABLE 的临时解锁与重锁）
aw_set_config_key() {
    target_key="$1"
    target_val="$2"
    mkdir -p "$AW_DATA_DIR" 2>/dev/null
    aw_unlock_config_immutable
    if [ ! -f "$AW_CONF_FILE" ] && [ -f "$MODDIR/config.default.conf" ]; then
        cp -f "$MODDIR/config.default.conf" "$AW_CONF_FILE"
    fi

    tmp_conf="${AW_CONF_FILE}.tmp.$$"
    found_key=0
    if [ -f "$AW_CONF_FILE" ]; then
        while IFS= read -r line || [ -n "$line" ]; do
            case "$line" in
                "${target_key}="*)
                    printf '%s="%s"\n' "$target_key" "$target_val" >> "$tmp_conf"
                    found_key=1
                    ;;
                *)
                    printf '%s\n' "$line" >> "$tmp_conf"
                    ;;
            esac
        done < "$AW_CONF_FILE"
    fi
    if [ "$found_key" = "0" ]; then
        printf '%s="%s"\n' "$target_key" "$target_val" >> "$tmp_conf"
    fi
    mv -f "$tmp_conf" "$AW_CONF_FILE"
    chmod 0600 "$AW_CONF_FILE" 2>/dev/null
    aw_load_config
    AW_LAST_CONF_MTIME="$(aw_get_config_mtime)"
    aw_sync_config_immutable
}

# 检查紧急禁用开关: aw_is_emergency_disabled [boot|runtime]
# 安全加固：/sdcard/antiwipe_disable 默认仅在 boot 启动阶段生效，runtime 阶段默认忽略（除非显式开启 ALLOW_RUNTIME_SDCARD_DISABLE=1）
aw_is_emergency_disabled() {
    chk_stage="${1:-runtime}"
    AW_DISABLE_REASON=""

    if [ -f "${AW_DATA_DIR}/disable" ]; then
        AW_DISABLE_REASON="/data/adb/antiwipe/disable"
        return 0
    fi
    if [ "$chk_stage" = "boot" ] || [ "${ALLOW_RUNTIME_SDCARD_DISABLE:-0}" = "1" ]; then
        if [ -f "/sdcard/antiwipe_disable" ]; then
            AW_DISABLE_REASON="/sdcard/antiwipe_disable(${chk_stage})"
            return 0
        fi
        if [ -f "/storage/emulated/0/antiwipe_disable" ]; then
            AW_DISABLE_REASON="/storage/emulated/0/antiwipe_disable(${chk_stage})"
            return 0
        fi
    fi
    if [ -f "${MODDIR}/disable" ] || [ -f "${MODDIR}/remove" ]; then
        AW_DISABLE_REASON="模块已在管理器中停用或标记卸载"
        return 0
    fi
    if [ "${KSU_SAFE_MODE:-}" = "true" ] || [ "$(getprop persist.sys.safemode 2>/dev/null)" = "1" ] || [ "$(getprop ro.sys.safemode 2>/dev/null)" = "1" ]; then
        AW_DISABLE_REASON="系统处于安全模式 (Safe Mode)"
        return 0
    fi
    return 1
}

# 获取当前内核启动唯一标识 boot_id（完整冷重启必变化，软重启/zygote重启保持不变）
aw_get_boot_id() {
    if [ -r "/proc/sys/kernel/random/boot_id" ]; then
        bid="$(tr -d ' \r\n' < /proc/sys/kernel/random/boot_id 2>/dev/null || true)"
        if [ -n "$bid" ]; then
            printf '%s\n' "$bid"
            return 0
        fi
    fi
    if [ -r "/proc/stat" ]; then
        bt="$(awk '/^btime /{print $2; exit}' /proc/stat 2>/dev/null || true)"
        if [ -n "$bt" ]; then
            printf 'btime-%s\n' "$bt"
            return 0
        fi
    fi
    printf 'unknown\n'
}

# 获取当前内核开机运行时长（整数秒）
aw_get_uptime_sec() {
    if [ -r "/proc/uptime" ]; then
        up_raw="$(awk '{split($1,a,"."); print a[1]}' /proc/uptime 2>/dev/null || printf '0')"
        case "$up_raw" in
            ''|*[!0-9]*) printf '0\n' ;;
            *) printf '%s\n' "$up_raw" ;;
        esac
        return 0
    fi
    printf '0\n'
}

# 获取当前 zygote64/zygote 主进程 PID（用于辅助识别软重启）
aw_get_zygote_pid() {
    zp=""
    if command -v pidof >/dev/null 2>&1; then
        zp="$(pidof zygote64 2>/dev/null | awk '{print $1}')"
        [ -n "$zp" ] || zp="$(pidof zygote 2>/dev/null | awk '{print $1}')"
    fi
    case "$zp" in
        ''|*[!0-9]*) printf '0\n' ;;
        *) printf '%s\n' "$zp" ;;
    esac
}

# 检测临时 Root 生命周期：精确区分完整冷重启 (cold_boot)、软重启 (soft_reboot) 与热启动 (hot_restart)
# 参数: $1 = was_already_booted (0=刚经历开机/软重启, 1=系统此前已 boot_completed=1)
# 输出全局变量: AW_BOOT_ID, AW_LAST_BOOT_ID, AW_BOOT_LIFECYCLE, AW_UPTIME_SEC, AW_ZYGOTE_PID
aw_detect_boot_lifecycle() {
    was_booted="${1:-0}"
    mkdir -p "$AW_DATA_DIR" "$AW_RUN_DIR" 2>/dev/null

    AW_BOOT_ID="$(aw_get_boot_id)"
    AW_UPTIME_SEC="$(aw_get_uptime_sec)"
    AW_ZYGOTE_PID="$(aw_get_zygote_pid)"

    boot_id_file="${AW_DATA_DIR}/last_boot_id"
    zygote_file="${AW_RUN_DIR}/last_zygote_pid"
    lifecycle_file="${AW_RUN_DIR}/lifecycle"

    AW_LAST_BOOT_ID=""
    [ -f "$boot_id_file" ] && AW_LAST_BOOT_ID="$(tr -d ' \r\n' < "$boot_id_file" 2>/dev/null || true)"
    prev_zygote="0"
    [ -f "$zygote_file" ] && prev_zygote="$(tr -d ' \r\n' < "$zygote_file" 2>/dev/null || printf '0')"

    if [ -z "$AW_LAST_BOOT_ID" ] || [ "$AW_BOOT_ID" != "$AW_LAST_BOOT_ID" ]; then
        AW_BOOT_LIFECYCLE="cold_boot"
        # 完整冷重启后内核内存策略与旧临时进程均已归零，彻底清理跨启动残留状态文件
        rm -f "${AW_RUN_DIR}/unlock_until" \
              "${AW_RUN_DIR}/daemon.pid" \
              "${AW_RUN_DIR}/avc_sub.pid" \
              "${AW_RUN_DIR}/canary_sub.pid" \
              "${AW_RUN_DIR}/daemon.ver" \
              "${AW_RUN_DIR}/.in_selftest" \
              "${AW_RUN_DIR}/.dedup_"* 2>/dev/null || true
        rmdir "${AW_RUN_DIR}/daemon.lock" "${AW_RUN_DIR}/emerg_reboot.lock" 2>/dev/null || true
    elif [ "$was_booted" = "0" ] || { [ "$AW_ZYGOTE_PID" != "0" ] && [ "$prev_zygote" != "0" ] && [ "$AW_ZYGOTE_PID" != "$prev_zygote" ]; }; then
        AW_BOOT_LIFECYCLE="soft_reboot"
        # 软重启：内核与临时 Root 内存仍在，仅用户空间/zygote 重启，清理可能失效的锁目录但保留有效状态判断
        rmdir "${AW_RUN_DIR}/daemon.lock" 2>/dev/null || true
    else
        AW_BOOT_LIFECYCLE="hot_restart"
    fi

    printf '%s\n' "$AW_BOOT_ID" > "$boot_id_file" 2>/dev/null || true
    printf '%s\n' "$AW_ZYGOTE_PID" > "$zygote_file" 2>/dev/null || true
    printf '%s\n' "$AW_BOOT_LIFECYCLE" > "$lifecycle_file" 2>/dev/null || true
}

# 更新 module.prop 上的动态状态栏描述（方便在 KSU/SukiSU 管理器直观查看）
aw_update_prop_desc() {
    status_tag="$1"
    prop_file="${MODDIR}/module.prop"
    [ -f "$prop_file" ] || return 0
    base_desc="专为锁BL临时Root与KernelSU/SukiSU分支设计的内存级防格机模块：运行时SELinux块设备写保护、防setenforce关闭、Canary软格机监测、三级应急响应与静态脚本巡检。零分区修改，硬重启即完全复原。"
    tmp_prop="${prop_file}.tmp.$$"
    awk -v tag="$status_tag" -v base="$base_desc" '
        /^description=/ { print "description=[" tag "] " base; next }
        { print }
    ' "$prop_file" > "$tmp_prop" 2>/dev/null && mv -f "$tmp_prop" "$prop_file" && chmod 0644 "$prop_file" 2>/dev/null
    rm -f "$tmp_prop" 2>/dev/null
}
