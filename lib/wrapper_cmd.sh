#!/system/bin/sh
# AntiWipe L4 高危命令防软格机/防双清包装器 (lib/wrapper_cmd.sh)
# 支持两种部署模式：
#   1) path 模式（推荐锁 BL 临时 Root）：保持 skip_mount 零挂载，仅在 /data/adb/ksu/bin 创建软链，无需重启立即生效
#   2) full 模式：挂载覆盖 /system/bin 中 toybox/busybox 命令（am/svc/reboot 仍保留在 /data/adb/ksu/bin）
# 行为边界：
#   - enforce / enforce_no_sentinel : 拦截高危指令，记 JSONL 日志、发通知并返回 exit 13
#   - audit                         : 严格纯检测，仅记日志后放行
#   - unlocked                      : 直接放行
#   (注：对抗原生 C/C++ 块设备格机木马仍以 L1 SELinux 内核锁为核心)

CMD_NAME="${0##*/}"
MODDIR="${MODDIR:-/data/adb/modules/antiwipe_ksu}"
AW_STATE_FILE="${AW_STATE_FILE:-/data/adb/antiwipe/run/state}"

# 非 Root / 普通 App / 无状态文件零开销快速透传（仅用 POSIX 内置判断，不 fork 外部命令，零 SELinux 报错）
if [ ! -r "$AW_STATE_FILE" ]; then
    case "$0" in
        /system/bin/*)
            [ -x "/system/bin/toybox" ] && exec /system/bin/toybox "$CMD_NAME" "$@"
            ;;
        *)
            if [ -x "/system/bin/$CMD_NAME" ]; then
                exec "/system/bin/$CMD_NAME" "$@"
            fi
            [ -x "/system/bin/toybox" ] && exec /system/bin/toybox "$CMD_NAME" "$@"
            ;;
    esac
    [ -x "/bin/$CMD_NAME" ] && [ "$0" != "/bin/$CMD_NAME" ] && exec "/bin/$CMD_NAME" "$@"
    [ -x "/usr/bin/$CMD_NAME" ] && [ "$0" != "/usr/bin/$CMD_NAME" ] && exec "/usr/bin/$CMD_NAME" "$@"
    exit 127
fi

# 规范化路径（堵死 .. 相对回退与符号链接绕过，保留根目录 "/" 不变）
# 仅在非 Root 快速透传之后执行，不影响普通 App 性能
aw_norm_path() {
    np="$1"
    resolved=""

    # 1. 优先解析已存在路径（含符号链接与 ..）
    if command -v readlink >/dev/null 2>&1; then
        resolved="$(readlink -f "$np" 2>/dev/null || true)"
    fi
    if [ -z "$resolved" ] && command -v realpath >/dev/null 2>&1; then
        resolved="$(realpath "$np" 2>/dev/null || true)"
    fi

    # 2. 若目标本身不存在，解析其父目录并拼回 basename
    if [ -z "$resolved" ]; then
        p_dir="$(dirname "$np" 2>/dev/null || printf '.')"
        p_base="$(basename "$np" 2>/dev/null || printf '%s' "$np")"
        p_res=""
        if command -v readlink >/dev/null 2>&1; then
            p_res="$(readlink -f "$p_dir" 2>/dev/null || true)"
        fi
        if [ -z "$p_res" ] && command -v realpath >/dev/null 2>&1; then
            p_res="$(realpath "$p_dir" 2>/dev/null || true)"
        fi
        if [ -n "$p_res" ]; then
            if [ "$p_res" = "/" ]; then
                resolved="/${p_base}"
            else
                resolved="${p_res}/${p_base}"
            fi
        else
            resolved="$np"
        fi
    fi

    # 3. 对仍包含 .. / . / 重复斜杠的未存在中间路径做词法归约（确保 /sdcard/Download/.. 或 /data/adb/modules/foo/.. 必归约为父目录）
    case "$resolved" in
        *..*|*/./*|*//*|*.)
            resolved="$(printf '%s' "$resolved" | awk -F/ '
                {
                    is_abs = (substr($0, 1, 1) == "/")
                    n = 0
                    for (i = 1; i <= NF; i++) {
                        if ($i == "" || $i == ".") continue
                        if ($i == "..") {
                            if (n > 0) n--
                        } else {
                            stk[++n] = $i
                        }
                    }
                    out = is_abs ? "/" : ""
                    for (i = 1; i <= n; i++) {
                        out = out (i > 1 ? "/" : "") stk[i]
                    }
                    if (out == "") out = is_abs ? "/" : "."
                    print out
                }
            ')"
            ;;
    esac

    # 4. 循环剥离末尾斜杠（保留根目录 "/" 不变）
    while [ "$resolved" != "/" ]; do
        case "$resolved" in
            */) resolved="${resolved%/}" ;;
            *) break ;;
        esac
    done
    printf '%s' "$resolved"
}

# 查找并执行底层真实命令（当 $0 为 /system/bin/* 时严禁再执行 /system/bin/$CMD_NAME，防死循环）
aw_exec_real_cmd() {
    case "$0" in
        /system/bin/*)
            # full 挂载模式：直接交回原版 /system/bin/toybox，零递归风险
            if [ -x "/system/bin/toybox" ]; then
                exec /system/bin/toybox "$CMD_NAME" "$@"
            fi
            ;;
        *)
            if [ -x "/system/bin/$CMD_NAME" ]; then
                sys_link=""
                if [ -L "/system/bin/$CMD_NAME" ]; then
                    sys_link="$(readlink "/system/bin/$CMD_NAME" 2>/dev/null || true)"
                fi
                case "$sys_link" in
                    *"wrapper_cmd.sh"*|*"antiwipe_wrapper"*) ;;
                    *) exec "/system/bin/$CMD_NAME" "$@" ;;
                esac
            fi
            ;;
    esac

    # 回退至系统 toybox / KSU busybox / 主机 /bin（兼容 full 挂载与主机模拟测试）
    if [ -x "/system/bin/toybox" ] && /system/bin/toybox --list 2>/dev/null | grep -qx "$CMD_NAME"; then
        exec /system/bin/toybox "$CMD_NAME" "$@"
    elif [ -x "/data/adb/ksu/bin/busybox" ] && /data/adb/ksu/bin/busybox --list 2>/dev/null | grep -qx "$CMD_NAME"; then
        exec /data/adb/ksu/bin/busybox "$CMD_NAME" "$@"
    elif [ -x "/bin/$CMD_NAME" ] && [ "$0" != "/bin/$CMD_NAME" ]; then
        exec "/bin/$CMD_NAME" "$@"
    elif [ -x "/usr/bin/$CMD_NAME" ] && [ "$0" != "/usr/bin/$CMD_NAME" ]; then
        exec "/usr/bin/$CMD_NAME" "$@"
    fi
    printf 'AntiWipe Wrapper: 未找到原始命令 %s 的底层实现\n' "$CMD_NAME" >&2
    exit 127
}

is_dangerous_target=0
target_arg=""
block_reason=""

case "$CMD_NAME" in
    rm)
        # 1) 准确识别递归参数（严格区分 -- 长选项与短选项，确保 -rf / -fr / -r / -R / --recursive 全部命中）
        has_rec=0
        parsing_opts=1
        for arg in "$@"; do
            if [ "$parsing_opts" = "1" ]; then
                case "$arg" in
                    --) parsing_opts=0 ;;
                    --recursive) has_rec=1 ;;
                    --*) ;;
                    -*[rR]*) has_rec=1 ;;
                    -*) ;;
                esac
            fi
        done

        # 2) 检查目标参数：任何删除 000_antiwipe_guard.tmp 诱饵的行为直接拦截；递归删除命中核心目录直接拦截
        parsing_opts=1
        for arg in "$@"; do
            if [ "$parsing_opts" = "1" ]; then
                case "$arg" in
                    --) parsing_opts=0; continue ;;
                    -*) continue ;;
                esac
            fi

            case "$arg" in
                *"/000_antiwipe_guard.tmp"|'000_antiwipe_guard.tmp')
                    is_dangerous_target=1
                    target_arg="$arg"
                    block_reason="触发防软格机诱饵文件拦截 (疑似通配符展开 rm -rf /sdcard/* 或 /data/adb/*)"
                    break
                    ;;
            esac

            if [ "$has_rec" = "1" ]; then
                norm_p="$(aw_norm_path "$arg")"
                # 所有字面量模式均使用单引号精确匹配，确保放行 /sdcard/Download/foo 与 /data/adb/modules/foo/tmp 等正常子目录清理
                case "$norm_p" in
                    '/'|'/*'|'/data'|'/data/*'|'/data/adb'|'/data/adb/*'|'/data/adb/modules'|'/data/adb/modules/*'|'/data/adb/ksu'|'/data/adb/ksu/*'|'/data/data'|'/data/data/*'|'/data/app'|'/data/app/*'|'/data/system'|'/data/system/*'|'/data/media'|'/data/media/*'|'/data/media/0'|'/data/media/0/*'|'/data/media/0/DCIM'|'/data/media/0/DCIM/*'|'/data/media/0/Pictures'|'/data/media/0/Pictures/*'|'/data/media/0/Android'|'/data/media/0/Android/*'|'/sdcard'|'/sdcard/*'|'/sdcard/DCIM'|'/sdcard/DCIM/*'|'/sdcard/Pictures'|'/sdcard/Pictures/*'|'/sdcard/Android'|'/sdcard/Android/*'|'/storage/emulated'|'/storage/emulated/*'|'/storage/emulated/0'|'/storage/emulated/0/*'|'/system'|'/system/*'|'/vendor'|'/vendor/*')
                        is_dangerous_target=1
                        target_arg="$arg"
                        block_reason="拦截针对核心目录的高危递归删除"
                        break
                        ;;
                esac
            fi
        done
        ;;
    chmod)
        has_zero_mode=0
        for arg in "$@"; do
            case "$arg" in
                '000'|'0000'|*'a-rwx'*|*'ugo-rwx'*)
                    has_zero_mode=1
                    ;;
            esac
        done
        if [ "$has_zero_mode" = "1" ]; then
            for arg in "$@"; do
                case "$arg" in
                    -*|'000'|'0000'|*'a-rwx'*|*'ugo-rwx'*) continue ;;
                esac
                norm_p="$(aw_norm_path "$arg")"
                case "$norm_p" in
                    '/'|'/data'|'/data/adb'|'/data/data'|'/data/app'|'/data/system'|'/data/media'|'/data/media/0'|'/sdcard'|'/storage/emulated'|'/storage/emulated/0'|'/system'|'/vendor')
                        is_dangerous_target=1
                        target_arg="$arg"
                        block_reason="拦截针对核心目录的 chmod 000 权限破坏"
                        break
                        ;;
                esac
            done
        fi
        ;;
    am)
        all_args="$*"
        case "$all_args" in
            *MASTER_CLEAR*|*FACTORY_RESET*|*WIPE_DATA*|*MasterClearReceiver*)
                is_dangerous_target=1
                target_arg="$all_args"
                block_reason="拦截通过 am 广播/服务触发恢复出厂设置 (MasterClear)"
                ;;
        esac
        ;;
    reboot)
        for arg in "$@"; do
            low_arg="$(printf '%s' "$arg" | tr 'A-Z' 'a-z')"
            case "$low_arg" in
                *recovery*|*bootloader*|*fastboot*|*wipe*|*edl*)
                    is_dangerous_target=1
                    target_arg="$arg"
                    block_reason="拦截高危重启模式参数 (recovery/bootloader/wipe/edl)"
                    break
                    ;;
            esac
        done
        ;;
    svc)
        low_all="$(printf '%s' "$*" | tr 'A-Z' 'a-z')"
        case "$low_all" in
            *reboot*)
                case "$low_all" in
                    *recovery*|*bootloader*|*fastboot*|*wipe*|*edl*)
                        is_dangerous_target=1
                        target_arg="$*"
                        block_reason="拦截通过 svc power reboot 触发高危重启模式"
                        ;;
                esac
                ;;
        esac
        ;;
    dd)
        for arg in "$@"; do
            case "$arg" in
                of=/dev/block/*|of=/dev/sd*|of=/dev/mmcblk*)
                    is_dangerous_target=1
                    target_arg="${arg#of=}"
                    block_reason="L4 命令包装器拦截高危块设备写操作"
                    break
                    ;;
            esac
        done
        ;;
    blkdiscard|wipefs|sgdisk|sfdisk|mkfs*)
        for arg in "$@"; do
            case "$arg" in
                /dev/block/*|/dev/sd*|/dev/mmcblk*)
                    is_dangerous_target=1
                    target_arg="$arg"
                    block_reason="L4 命令包装器拦截高危块设备擦除/分区操作"
                    break
                    ;;
            esac
        done
        ;;
esac

if [ "$is_dangerous_target" = "1" ]; then
    cur_state="$(cat "$AW_STATE_FILE" 2>/dev/null || printf 'audit')"
    if [ "$cur_state" = "enforce" ] || [ "$cur_state" = "enforce_no_sentinel" ]; then
        if [ -f "$MODDIR/lib/env.sh" ] && [ -f "$MODDIR/lib/log.sh" ]; then
            . "$MODDIR/lib/env.sh"
            . "$MODDIR/lib/log.sh"
            aw_load_config 2>/dev/null || true
            aw_log_event "WRAPPER_CMD_BLOCK" "$cur_state" "rejected_by_wrapper" "$$" "$(id -u 2>/dev/null)" "$target_arg" "$CMD_NAME $*" "${block_reason:-L4 命令包装器拦截高危操作}"
            aw_notify "antiwipe_wrap" "AntiWipe L4 已拦截高危命令 (${CMD_NAME})" "目标: ${target_arg} | 原因: ${block_reason}"
        fi
        printf '========================================================\n' >&2
        printf '[AntiWipe 防格机拦截] 已拒绝高危操作!\n' >&2
        printf '  拦截命令: %s %s\n' "$CMD_NAME" "$*" >&2
        printf '  目标对象: %s\n' "$target_arg" >&2
        printf '  拦截原因: %s\n' "${block_reason:-高危软格机/分区破坏操作}" >&2
        printf '  如确系本人维护操作，请先执行: su -c antiwipe unlock 300\n' >&2
        printf '========================================================\n' >&2
        exit 13
    elif [ "$cur_state" = "audit" ]; then
        # Audit 模式严格纯检测不阻断：仅记录日志后放行
        if [ -f "$MODDIR/lib/env.sh" ] && [ -f "$MODDIR/lib/log.sh" ]; then
            . "$MODDIR/lib/env.sh"
            . "$MODDIR/lib/log.sh"
            aw_log_event "WRAPPER_CMD_AUDIT" "audit" "audit_observed_only" "$$" "$(id -u 2>/dev/null)" "$target_arg" "$CMD_NAME $*" "${block_reason:-L4 包装器观察模式记录高危命令（未阻断）}"
        fi
    fi
fi

aw_exec_real_cmd "$@"
