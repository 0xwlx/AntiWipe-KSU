#!/system/bin/sh
# AntiWipe KSU 安装脚本 (customize.sh)
# 约束：严禁触碰任何物理分区、严禁注入早期 sepolicy.rule，确保锁BL临时Root绝对安全。

# shellcheck disable=SC2034
SKIPUNZIP=1

ui_print "=========================================="
ui_print "  AntiWipe KSU 防格机卫士 v1.0"
ui_print "  目标环境: 锁BL临时Root / KernelSU & 分支"
ui_print "=========================================="

# 1. 解压模块文件到 $MODPATH
ui_print "- 正在释放模块文件..."
unzip -o "$ZIPFILE" -x 'META-INF/*' -d "$MODPATH" >&2
if [ $? -ne 0 ]; then
    abort "! 模块解压失败，安装中止"
fi

# 默认保持 skip_mount（核心层纯内存+守护机制，零挂载副作用）
touch "$MODPATH/skip_mount"

# 2. 环境识别与校验（仅适配 KernelSU 及 SukiSU / KSU-Next / MKSU 等分支）
. "$MODPATH/lib/env.sh"
aw_detect_env

ui_print "- 检测到框架: ${AW_KSU_VARIANT} (KSU_VER=${KSU_VER:-unknown}, KSU_CODE=${KSU_VER_CODE:-unknown})"
ui_print "- 当前执行域: ${AW_ROOT_DOMAIN} (完整上下文: ${AW_SELF_CONTEXT})"
ui_print "- 策略工具:   ${AW_KSUD_BIN:-未找到}"

if [ "$AW_IS_KSU" != "1" ]; then
    abort "! 本版本专为 KernelSU 及其分支 (SukiSU / KSU-Next 等) 设计，当前未检测到 KSU 环境，已安全中止安装。"
fi

if [ -z "$AW_KSUD_BIN" ] || [ ! -x "$AW_KSUD_BIN" ]; then
    abort "! 未找到可执行的 /data/adb/ksud，无法操作运行时 SELinux 策略，安装中止。"
fi

# 3. 检查全局 SELinux 状态（对部分 Permissive 临时 Root 给出明确预警）
SELINUX_STATE="$(aw_get_selinux_mode)"
ui_print "- 全局 SELinux: ${SELINUX_STATE}"
if [ "$SELINUX_STATE" != "Enforcing" ]; then
    ui_print "**************************************************"
    ui_print "! [警告] 当前设备全局 SELinux 为 ${SELINUX_STATE}！"
    ui_print "! 在全局 Permissive 下，内核不会阻断违规写入，"
    ui_print "! L1 拦截将自动降级为仅记录与报警，L3 扫描仍生效。"
    ui_print "**************************************************"
fi

# 4. 初始化持久化配置与日志目录（位于模块目录外，升级不丢失）
AW_DATA_DIR="/data/adb/antiwipe"
mkdir -p "$AW_DATA_DIR/logs" "$AW_DATA_DIR/run" "$AW_DATA_DIR/quarantine"

# 覆盖安装/升级时提前回收旧版守护进程及其 logcat/inotifyd 子进程，避免锁BL软重启后旧进程占着 PID 运行旧脚本
if [ -f "$AW_DATA_DIR/run/daemon.pid" ] || [ -f "/data/adb/modules/antiwipe_ksu/lib/daemon.sh" ]; then
    ui_print "- 检测到旧版运行环境，正在回收旧守护进程与子进程..."
    if [ -f "/data/adb/modules/antiwipe_ksu/lib/daemon.sh" ]; then
        sh "/data/adb/modules/antiwipe_ksu/lib/daemon.sh" stop >/dev/null 2>&1 || true
    elif [ -f "$MODPATH/lib/daemon.sh" ]; then
        sh "$MODPATH/lib/daemon.sh" stop >/dev/null 2>&1 || true
    fi
    rm -f "$AW_DATA_DIR/run/daemon.pid" "$AW_DATA_DIR/run/avc_sub.pid" "$AW_DATA_DIR/run/canary_sub.pid" "$AW_DATA_DIR/run/daemon.ver" 2>/dev/null || true
    rmdir "$AW_DATA_DIR/run/daemon.lock" 2>/dev/null || true
fi
# 升级安装时先临时解除不可变属性（若旧版曾开启 PROTECT_CONFIG_IMMUTABLE=1），确保权限设置不报错
aw_unlock_config_immutable 2>/dev/null || true

if [ ! -f "$AW_DATA_DIR/config.conf" ]; then
    cp -f "$MODPATH/config.default.conf" "$AW_DATA_DIR/config.conf"
    ui_print "- 已初始化配置: $AW_DATA_DIR/config.conf"
    ui_print "  (首次安装默认 MODE=audit 观察模式，验证无误后执行 'antiwipe enforce' 开启强拦截)"
else
    ui_print "- 保留已有配置: $AW_DATA_DIR/config.conf"
    # 平滑升级：检查 config.default.conf 中新增的配置项并自动追加到现有配置末尾（不覆盖用户已有键值）
    ADDED_KEYS=""
    while IFS= read -r def_line || [ -n "$def_line" ]; do
        case "$def_line" in
            [A-Z0-9_]*=*)
                d_key="${def_line%%=*}"
                if ! grep -Eq "^[[:space:]]*${d_key}=" "$AW_DATA_DIR/config.conf" 2>/dev/null; then
                    if [ -z "$ADDED_KEYS" ]; then
                        printf '\n# [升级自动补齐新增默认配置项]\n' >> "$AW_DATA_DIR/config.conf"
                    fi
                    printf '%s\n' "$def_line" >> "$AW_DATA_DIR/config.conf"
                    ADDED_KEYS="${ADDED_KEYS}${d_key} "
                fi
                ;;
        esac
    done < "$MODPATH/config.default.conf"
    if [ -n "$ADDED_KEYS" ]; then
        ui_print "- 已自动补齐新版配置项: ${ADDED_KEYS}"
    fi
fi

chmod 0600 "$AW_DATA_DIR/config.conf" 2>/dev/null || true
aw_load_config
aw_sync_config_immutable 2>/dev/null || true

if [ ! -f "$AW_DATA_DIR/whitelist.conf" ]; then
    cp -f "$MODPATH/whitelist.default.conf" "$AW_DATA_DIR/whitelist.conf"
fi

# 5. 设置权限并注册全局命令软链接 (/data/adb/ksu/bin 已在 KSU 默认 PATH 中，无需挂载 /system)
set_perm_recursive "$MODPATH" 0 0 0755 0644
set_perm "$MODPATH/service.sh" 0 0 0755
set_perm "$MODPATH/uninstall.sh" 0 0 0755
set_perm "$MODPATH/action.sh" 0 0 0755
set_perm "$MODPATH/bin/antiwipe" 0 0 0755
set_perm_recursive "$MODPATH/lib" 0 0 0755 0755
chmod 0700 "$AW_DATA_DIR" "$AW_DATA_DIR/logs" "$AW_DATA_DIR/run" "$AW_DATA_DIR/quarantine" 2>/dev/null

if [ -d "/data/adb/ksu/bin" ]; then
    ln -sf "/data/adb/modules/antiwipe_ksu/bin/antiwipe" "/data/adb/ksu/bin/antiwipe"
    ui_print "- 已注册终端命令: antiwipe (可直接 su -c antiwipe status 调用)"
fi

# 6. 安装期交互选择：是否立即对已安装模块与脚本进行首次静态安全巡检（音量键选择，10 秒超时默认跳过防卡安装）
DO_INSTALL_SCAN="0"
if command -v getevent >/dev/null 2>&1; then
    ui_print "------------------------------------------"
    ui_print "- [安装选项] 是否现在对已安装模块进行首次静态安全巡检？"
    ui_print "  【音量上键 (Vol+)】= 立即巡检（推荐）"
    ui_print "  【音量下键 (Vol-)】= 跳过巡检（加快安装）"
    ui_print "  (请在 10 秒内按键选择，超时自动跳过)"

    KEY_CHOICE_FILE="$MODPATH/.install_key_choice.$$"
    rm -f "$KEY_CHOICE_FILE" 2>/dev/null
    (
        getevent -ql 2>/dev/null | while IFS= read -r ev_line; do
            case "$ev_line" in
                *KEY_VOLUMEUP*DOWN*|*0073*00000001*)
                    printf 'up\n' > "$KEY_CHOICE_FILE"
                    break
                    ;;
                *KEY_VOLUMEDOWN*DOWN*|*0072*00000001*)
                    printf 'down\n' > "$KEY_CHOICE_FILE"
                    break
                    ;;
            esac
        done
    ) &
    GE_SUB_PID=$!

    WAITED_S=0
    while [ "$WAITED_S" -lt 10 ]; do
        [ -f "$KEY_CHOICE_FILE" ] && break
        sleep 1
        WAITED_S=$((WAITED_S + 1))
    done

    pkill -P "$GE_SUB_PID" 2>/dev/null || true
    for st_f in /proc/[0-9]*/status; do
        [ -r "$st_f" ] || continue
        if [ "$(awk '/^PPid:/{print $2}' "$st_f" 2>/dev/null)" = "$GE_SUB_PID" ]; then
            c_pid="${st_f#/proc/}"
            kill "${c_pid%/status}" 2>/dev/null || true
        fi
    done
    kill "$GE_SUB_PID" 2>/dev/null || true

    KEY_RES="$(cat "$KEY_CHOICE_FILE" 2>/dev/null || printf 'timeout')"
    rm -f "$KEY_CHOICE_FILE" 2>/dev/null

    if [ "$KEY_RES" = "up" ]; then
        DO_INSTALL_SCAN="1"
        ui_print "- 已选择【音量上】：立即执行首次静态安全巡检..."
    elif [ "$KEY_RES" = "down" ]; then
        ui_print "- 已选择【音量下】：跳过安装期巡检（安装后可随时在 WebUI 或执行 antiwipe scan 扫描）"
    else
        ui_print "- 等待超时(10s)，默认跳过安装期巡检（安装后可随时执行 antiwipe scan 扫描）"
    fi
else
    ui_print "- 当前环境无 getevent 工具，跳过安装期交互巡检（安装后可随时执行 antiwipe scan 扫描）"
fi

if [ "$DO_INSTALL_SCAN" = "1" ]; then
    . "$MODPATH/lib/log.sh"
    . "$MODPATH/lib/scanner.sh"
    aw_scan_all_modules "install" | while IFS= read -r line; do
        ui_print "  $line"
    done
fi

ui_print "------------------------------------------"
ui_print "- 安装/更新完成！请点击【软重启 (Soft Reboot)】生效。"
ui_print "  (锁BL临时Root环境请用软重启，勿硬重启以免丢失Root)"
ui_print "- 紧急救砖开关: 放置 /sdcard/antiwipe_disable 后软重启即可跳过上锁。"
ui_print "=========================================="
