#!/system/bin/sh
# AntiWipe Canary 金丝雀软格机诱饵检测引擎 (lib/canary.sh)
# 设计目标：
#   1. 弥补 KSU/SukiSU 下 SELinux 无法彻底封锁 /sdcard 与 /data 普通文件删除(.sh软格机)的盲区
#   2. 严格杜绝误杀：绝不凭 rm/unlink/sh 等进程名直接判定恶意，必须通过【命令行目标 + Canary关联 + 来源路径 + OOM特征】多因子评分确认
#   3. 零挂载、无持久化系统改动；/sdcard 诱饵目录内置 .nomedia 避免干扰系统相册与媒体库

AW_CANARY_ADB_BASE="${AW_CANARY_ADB_BASE:-/data/adb}"
# Android 14+ 上 /sdcard 为 FUSE 挂载层，无法可靠投递内核 inotify 事件；
# 优先选择底层真实 ext4/f2fs 路径 /data/media/0（与 /sdcard 指向同一存储目录），不存在时再回退 /sdcard
aw_canary_resolve_sdcard_base() {
    if [ -n "${AW_CANARY_SDCARD_BASE_OVERRIDE:-}" ]; then
        AW_CANARY_SDCARD_BASE="$AW_CANARY_SDCARD_BASE_OVERRIDE"
    elif [ -d "/data/media/0/Android" ] && [ -w "/data/media/0" ]; then
        AW_CANARY_SDCARD_BASE="/data/media/0"
    elif [ -z "${AW_CANARY_SDCARD_BASE:-}" ]; then
        AW_CANARY_SDCARD_BASE="/sdcard"
    fi
}
aw_canary_resolve_sdcard_base
AW_CANARY_LIST_FILE="${AW_RUN_DIR:-/data/adb/antiwipe/run}/canary.list"
AW_CANARY_HITS_FILE="${AW_RUN_DIR:-/data/adb/antiwipe/run}/canary_hits.log"

# 获取当前启动期唯一诱饵校验令牌
aw_canary_token() {
    bid="${AW_BOOT_ID:-$(aw_get_boot_id 2>/dev/null || printf 'boot')}"
    printf 'antiwipe-canary-v2:%s\n' "$bid"
}

# 写入单个只读诱饵文件: aw_canary_write_one <path> [is_visible_guard:0|1]
aw_canary_write_one() {
    c_path="$1"
    is_vis="${2:-0}"
    c_dir="$(dirname "$c_path")"
    mkdir -p "$c_dir" 2>/dev/null || return 1
    if [ -f "$c_path" ]; then
        chmod 0600 "$c_path" 2>/dev/null || true
    fi
    if [ "$is_vis" = "1" ]; then
        {
            printf '# AntiWipe KSU 软格机防误删诱饵文件，请勿手动删除 (AntiWipe Soft-Wipe Canary Guard)\n'
            aw_canary_token
        } > "$c_path" 2>/dev/null || return 1
    else
        aw_canary_token > "$c_path" 2>/dev/null || return 1
    fi
    chmod 0400 "$c_path" 2>/dev/null || true
    return 0
}

# 探测 BusyBox 或系统是否支持零耗电 inotifyd 事件监听
aw_canary_detect_inotifyd() {
    if [ -n "${AW_BUSYBOX_BIN:-}" ] && [ -x "${AW_BUSYBOX_BIN}" ]; then
        if "$AW_BUSYBOX_BIN" --list 2>/dev/null | grep -qx "inotifyd"; then
            printf 'busybox_inotifyd\n'
            return 0
        fi
    fi
    if command -v inotifyd >/dev/null 2>&1; then
        printf 'sys_inotifyd\n'
        return 0
    fi
    printf 'poll\n'
}

# 部署金丝雀诱饵集合（绝不触碰 /data/adb/modules 目录，以免干扰 KSU 模块枚举与挂载）
aw_canary_init() {
    [ "${CANARY_ENABLED:-1}" = "1" ] || return 0
    aw_canary_resolve_sdcard_base
    mkdir -p "${AW_RUN_DIR:-/data/adb/antiwipe/run}" 2>/dev/null

    tmp_list="${AW_CANARY_LIST_FILE}.tmp.$$"
    : > "$tmp_list"

    # 区域 1：/data/adb 保护区
    #   优先部署非隐藏、字典序排在 modules/ksu 之前的 000_antiwipe_guard.tmp，确保 rm -rf /data/adb/* 首位命中！
    c_adb_vis="${AW_CANARY_ADB_BASE}/000_antiwipe_guard.tmp"
    c_adb1="${AW_CANARY_ADB_BASE}/antiwipe/canary/.aw_guard_adb1"
    c_adb2="${AW_CANARY_ADB_BASE}/.aw_canary_guard"
    if aw_canary_write_one "$c_adb_vis" 1; then
        printf '%s\n' "$c_adb_vis" >> "$tmp_list"
    fi
    if aw_canary_write_one "$c_adb1" 0; then
        printf '%s\n' "$c_adb1" >> "$tmp_list"
    fi
    if aw_canary_write_one "$c_adb2" 0; then
        printf '%s\n' "$c_adb2" >> "$tmp_list"
    fi

    # 区域 2：/sdcard 用户存储保护区（仅在内置存储已完成 FBE 解密挂载后部署）
    #   优先部署非隐藏、字典序排在 Android/DCIM/Download 之前的 000_antiwipe_guard.tmp，确保 rm -rf /sdcard/* 首位命中！
    if [ -d "${AW_CANARY_SDCARD_BASE}/Android" ] && [ -w "${AW_CANARY_SDCARD_BASE}" ]; then
        c_sd_vis="${AW_CANARY_SDCARD_BASE}/000_antiwipe_guard.tmp"
        sd_d1="${AW_CANARY_SDCARD_BASE}/.aw_canary_00"
        sd_d2="${AW_CANARY_SDCARD_BASE}/.aw_canary_zz"
        c_sd1="${sd_d1}/.aw_guard_sd1"
        c_sd2="${sd_d2}/.aw_guard_sd2"
        if aw_canary_write_one "$c_sd_vis" 1; then
            printf '%s\n' "$c_sd_vis" >> "$tmp_list"
        fi
        if aw_canary_write_one "$c_sd1" 0; then
            : > "${sd_d1}/.nomedia" 2>/dev/null || true
            printf '%s\n' "$c_sd1" >> "$tmp_list"
        fi
        if aw_canary_write_one "$c_sd2" 0; then
            : > "${sd_d2}/.nomedia" 2>/dev/null || true
            printf '%s\n' "$c_sd2" >> "$tmp_list"
        fi
    fi

    mv -f "$tmp_list" "$AW_CANARY_LIST_FILE" 2>/dev/null || rm -f "$tmp_list" 2>/dev/null
    return 0
}

# 清理所有已部署的诱饵文件（同时兼容 /data/media/0 与 /sdcard 路径；优先调用 /system/bin/toybox rm 避免 full 模式下被自拦）
aw_canary_cleanup() {
    if [ -x "/system/bin/toybox" ]; then
        /system/bin/toybox rm -f \
            "${AW_CANARY_ADB_BASE}/000_antiwipe_guard.tmp" \
            "${AW_CANARY_ADB_BASE}/.aw_canary_guard" \
            "/data/media/0/000_antiwipe_guard.tmp" \
            "/sdcard/000_antiwipe_guard.tmp" \
            "${AW_CANARY_SDCARD_BASE}/000_antiwipe_guard.tmp" 2>/dev/null || true
        /system/bin/toybox rm -rf \
            "${AW_CANARY_ADB_BASE}/antiwipe/canary" \
            "/data/media/0/.aw_canary_00" "/data/media/0/.aw_canary_zz" \
            "/sdcard/.aw_canary_00" "/sdcard/.aw_canary_zz" \
            "${AW_CANARY_SDCARD_BASE}/.aw_canary_00" "${AW_CANARY_SDCARD_BASE}/.aw_canary_zz" 2>/dev/null || true
        /system/bin/toybox rm -f "$AW_CANARY_LIST_FILE" "$AW_CANARY_HITS_FILE" 2>/dev/null || true
    else
        rm -f \
            "${AW_CANARY_ADB_BASE}/000_antiwipe_guard.tmp" \
            "${AW_CANARY_ADB_BASE}/.aw_canary_guard" \
            "/data/media/0/000_antiwipe_guard.tmp" \
            "/sdcard/000_antiwipe_guard.tmp" \
            "${AW_CANARY_SDCARD_BASE}/000_antiwipe_guard.tmp" 2>/dev/null || true
        rm -rf \
            "${AW_CANARY_ADB_BASE}/antiwipe/canary" \
            "/data/media/0/.aw_canary_00" "/data/media/0/.aw_canary_zz" \
            "/sdcard/.aw_canary_00" "/sdcard/.aw_canary_zz" \
            "${AW_CANARY_SDCARD_BASE}/.aw_canary_00" "${AW_CANARY_SDCARD_BASE}/.aw_canary_zz" 2>/dev/null || true
        rm -f "$AW_CANARY_LIST_FILE" "$AW_CANARY_HITS_FILE" 2>/dev/null || true
    fi
}

# 判断单个进程的命令行是否属于明显良性的局部清理操作（命中则直接豁免，严禁误杀）
aw_canary_is_benign_cmdline() {
    b_cmd="$1"
    # 若直接命中核心根目录/通配擦除或块设备破坏，则绝不视为良性
    if printf '%s' "$b_cmd" | grep -Eq '(^|[[:space:];&|])(/sdcard(/\*?)?|/storage/emulated/0(/\*?)?|/data/media(/0)?(/\*?)?|/data/adb(/\*?)?|/data/data(/\*?)?|/data/app(/\*?)?|/data(/\*?)?|/dev/block/)([[:space:];&|]|$)'; then
        return 1
    fi
    case "$b_cmd" in
        *".aw_canary_"*|*"antiwipe/canary"*|*"000_antiwipe_guard.tmp"*)
            return 1
            ;;
    esac
    # 针对具体子目录缓存/临时文件的正常清理
    case "$b_cmd" in
        *"/cache/"*|*"/code_cache/"*|*"/Android/data/"*|*"/Download/"*|*"/modules/"*"/tmp"*)
            return 0
            ;;
    esac
    return 1
}

# 多因子评估单个 PID 是否为高置信度恶意软格机进程
# 返回 0 表示达到恶意阈值，并将结果写入全局变量 AW_CAND_SCORE / AW_CAND_REASON
# 硬性铁律：绝不因进程名为 rm / unlink / busybox / toybox / sh 而直接判定恶意！
aw_canary_score_pid() {
    p_id="$1"
    proc_root="${2:-/proc}"
    AW_CAND_SCORE=0
    AW_CAND_REASON=""

    case "$p_id" in ''|*[!0-9]*) return 1 ;; esac
    [ "$p_id" -le 300 ] && return 1
    [ "$p_id" = "$$" ] && return 1
    [ -r "${proc_root}/${p_id}/status" ] || return 1

    p_name="$(awk '/^Name:/{print $2}' "${proc_root}/${p_id}/status" 2>/dev/null)"
    p_ppid="$(awk '/^PPid:/{print $2}' "${proc_root}/${p_id}/status" 2>/dev/null)"
    p_uid="$(awk '/^Uid:/{print $2}' "${proc_root}/${p_id}/status" 2>/dev/null)"
    p_cmd="$(tr '\000' ' ' < "${proc_root}/${p_id}/cmdline" 2>/dev/null | sed 's/[[:space:]]*$//')"
    [ -n "$p_cmd" ] || return 1

    # 跳过 AntiWipe 自身与核心系统进程
    case "$p_cmd" in
        *"antiwipe"*|*"daemon.sh"*|*"canary.sh"*) return 1 ;;
    esac
    case "$p_name" in
        init|ksud|magiskd|apd|zygote|zygote64|system_server|vold|logd|adbd|servicemanager|hwservicemanager|vndservicemanager|surfaceflinger|netd|ueventd|mediaserver|mediaprovider|installd|storaged)
            return 1
            ;;
        com.android.*)
            return 1
            ;;
    esac

    # 先行排除良性子目录清理操作
    if aw_canary_is_benign_cmdline "$p_cmd"; then
        return 1
    fi

    score=0
    reasons=""

    # 因子 A (+3)：破坏性指令 + 明确指向受保护根目录/块设备（严禁单凭 rm/unlink 进程名加分！）
    has_wipe_verb=0
    if printf '%s' "$p_cmd" | grep -Eq '(^|[[:space:]/])(rm|unlink|find|shred|blkdiscard|wipefs|dd|chmod|truncate)([[:space:]]|$)'; then
        if printf '%s' "$p_cmd" | grep -Eq '(-[rRfF]*[rR]|-delete|-exec[[:space:]]+rm|of=/dev/block/|000|blkdiscard|wipefs|shred)'; then
            has_wipe_verb=1
        fi
    fi

    if [ "$has_wipe_verb" = "1" ]; then
        if printf '%s' "$p_cmd" | grep -Eq '(^|[[:space:]=])(/sdcard(/\*?)?|/storage/emulated/0(/\*?)?|/data/media(/0)?(/\*?)?|/data/adb(/\*?)?|/data/data(/\*?)?|/data/app(/\*?)?|/data(/\*?)?|/dev/block/)([[:space:];&|]|$)'; then
            score=$((score + 3))
            reasons="${reasons}wipe_target_cmd(+3);"
        fi
    fi

    # 因子 B (+3)：命令行或当前工作目录直接关联金丝雀诱饵路径
    p_cwd=""
    if [ -L "${proc_root}/${p_id}/cwd" ]; then
        p_cwd="$(readlink "${proc_root}/${p_id}/cwd" 2>/dev/null || true)"
    elif [ -f "${proc_root}/${p_id}/cwd_mock" ]; then
        p_cwd="$(cat "${proc_root}/${p_id}/cwd_mock" 2>/dev/null || true)"
    fi
    case "${p_cmd} ${p_cwd}" in
        *".aw_canary_"*|*"antiwipe/canary"*|*"000_antiwipe_guard.tmp"*)
            score=$((score + 3))
            reasons="${reasons}canary_path_corr(+3);"
            ;;
    esac

    # 因子 C (+2)：父进程或自身为来自非信任临时/下载目录的 .sh 脚本，或已自删可执行文件
    parent_cmd=""
    if [ -n "$p_ppid" ] && [ -r "${proc_root}/${p_ppid}/cmdline" ]; then
        parent_cmd="$(tr '\000' ' ' < "${proc_root}/${p_ppid}/cmdline" 2>/dev/null || true)"
    fi
    p_exe=""
    if [ -L "${proc_root}/${p_id}/exe" ]; then
        p_exe="$(readlink "${proc_root}/${p_id}/exe" 2>/dev/null || true)"
    elif [ -f "${proc_root}/${p_id}/exe_mock" ]; then
        p_exe="$(cat "${proc_root}/${p_id}/exe_mock" 2>/dev/null || true)"
    fi

    if printf '%s %s' "$p_cmd" "$parent_cmd" | grep -Eq '(/data/local/tmp/|/sdcard/|/storage/emulated/0/|/dev/)[^[:space:]]*\.sh([[:space:]]|$)'; then
        if [ "$has_wipe_verb" = "1" ] || [ "$score" -gt 0 ]; then
            score=$((score + 2))
            reasons="${reasons}untrusted_sh_origin(+2);"
        fi
    fi
    case "$p_exe" in
        *"(deleted)"*)
            if [ "$has_wipe_verb" = "1" ] || [ "$score" -gt 0 ]; then
                score=$((score + 2))
                reasons="${reasons}deleted_exe(+2);"
            fi
            ;;
    esac

    # 因子 D (+2)：非系统进程将自身 oom_score_adj 设为 -1000（典型格机木马防强退特征）
    if [ -r "${proc_root}/${p_id}/oom_score_adj" ]; then
        oom_v="$(tr -d ' \r\n' < "${proc_root}/${p_id}/oom_score_adj" 2>/dev/null || printf '0')"
        if [ "$oom_v" = "-1000" ] && [ "$score" -gt 0 ]; then
            score=$((score + 2))
            reasons="${reasons}oom_immune(+2);"
        fi
    fi

    # 因子 E (+1)：Root 权限 (uid=0) 在高危根目录执行递归删除
    if [ "$p_uid" = "0" ] && [ "$has_wipe_verb" = "1" ]; then
        case "$p_cwd" in
            /|/data|/data/adb|/sdcard|/storage/emulated/0|/data/media/0)
                score=$((score + 1))
                reasons="${reasons}root_highrisk_cwd(+1);"
                ;;
        esac
    fi

    AW_CAND_SCORE="$score"
    AW_CAND_REASON="$reasons"
    [ "$score" -ge 3 ]
}

# 遍历进程表，仅筛选出通过多因子评分 (score >= 3) 的恶意格机候选进程
# 输出全局变量: AW_HUNT_PIDS (逗号分隔), AW_HUNT_SUMMARY
aw_canary_hunt_wiper_pids() {
    proc_root="${1:-/proc}"
    AW_HUNT_PIDS=""
    AW_HUNT_SUMMARY=""

    for st_f in "${proc_root}"/[0-9]*/status; do
        [ -r "$st_f" ] || continue
        pid_dir="${st_f%/status}"
        cand_pid="${pid_dir##*/}"
        if aw_canary_score_pid "$cand_pid" "$proc_root"; then
            if [ -z "$AW_HUNT_PIDS" ]; then
                AW_HUNT_PIDS="$cand_pid"
            else
                AW_HUNT_PIDS="${AW_HUNT_PIDS},${cand_pid}"
            fi
            AW_HUNT_SUMMARY="${AW_HUNT_SUMMARY}pid=${cand_pid}(score=${AW_CAND_SCORE},${AW_CAND_REASON}) "
        fi
    done
    [ -n "$AW_HUNT_PIDS" ]
}

# 执行一次 Canary 金丝雀完整性检查，并按置信度移交三级应急响应引擎
aw_canary_check_once() {
    proc_root="${1:-/proc}"
    [ "${CANARY_ENABLED:-1}" = "1" ] || return 0
    if [ ! -s "$AW_CANARY_LIST_FILE" ]; then
        aw_canary_init
        return 0
    fi

    exp_tok="$(aw_canary_token)"
    missing_cnt=0
    missing_paths=""

    while IFS= read -r c_f || [ -n "$c_f" ]; do
        [ -n "$c_f" ] || continue
        # 若 sdcard 当前被卸载（/sdcard/Android 不存在），不将 sdcard 诱饵误判为被删
        case "$c_f" in
            "${AW_CANARY_SDCARD_BASE}"/*)
                [ -d "${AW_CANARY_SDCARD_BASE}/Android" ] || continue
                ;;
        esac

        tampered=0
        if [ ! -f "$c_f" ]; then
            tampered=1
        elif ! grep -Fq "$exp_tok" "$c_f" 2>/dev/null; then
            tampered=1
        fi

        if [ "$tampered" = "1" ]; then
            missing_cnt=$((missing_cnt + 1))
            if [ -z "$missing_paths" ]; then
                missing_paths="$c_f"
            else
                missing_paths="${missing_paths}, ${c_f}"
            fi
        fi
    done < "$AW_CANARY_LIST_FILE"

    [ "$missing_cnt" -eq 0 ] && return 0

    # 记录 60 秒滑动时间窗内的累计诱饵被破坏次数（防止慢速分批擦除绕过多诱饵置信度判定）
    now_ep="$(date +%s 2>/dev/null || printf '0')"
    win_start=$((now_ep - 60))
    tmp_hits="${AW_CANARY_HITS_FILE}.tmp.$$"
    : > "$tmp_hits"
    if [ -f "$AW_CANARY_HITS_FILE" ]; then
        while IFS= read -r h_ts || [ -n "$h_ts" ]; do
            case "$h_ts" in ''|*[!0-9]*) continue ;; esac
            if [ "$h_ts" -ge "$win_start" ]; then
                printf '%s\n' "$h_ts" >> "$tmp_hits"
            fi
        done < "$AW_CANARY_HITS_FILE"
    fi
    i_m=0
    while [ "$i_m" -lt "$missing_cnt" ]; do
        printf '%s\n' "$now_ep" >> "$tmp_hits"
        i_m=$((i_m + 1))
    done
    mv -f "$tmp_hits" "$AW_CANARY_HITS_FILE" 2>/dev/null || true
    window_hits="$(wc -l < "$AW_CANARY_HITS_FILE" 2>/dev/null | tr -d ' \r\n')"
    case "$window_hits" in ''|*[!0-9]*) window_hits="$missing_cnt" ;; esac

    # 多因子检索真正的高置信度恶意格机进程（绝不凭 rm/unlink 名字盲杀）
    AW_HUNT_PIDS=""
    AW_HUNT_SUMMARY=""
    aw_canary_hunt_wiper_pids "$proc_root" || true

    # 立即重建诱饵以便持续监测后续擦除行为
    aw_canary_init >/dev/null 2>&1 || true

    # 分级置信度判定：
    #   - 单处诱饵缺失且未发现恶意格机进程 -> low (仅记录+通知，绝不误杀、绝不重启)
    #   - 单处诱饵缺失 + 发现多因子确认的恶意进程 -> high (Enforce 下触发二级终止任务)
    #   - 60秒内 >=2 处诱饵被破坏 -> critical (Enforce 下触发二级终止；若开启三级应急重启则满足高置信度门槛)
    conf_lvl="low"
    if [ "$window_hits" -ge 2 ]; then
        conf_lvl="critical"
    elif [ -n "$AW_HUNT_PIDS" ]; then
        conf_lvl="high"
    fi

    detail_str="missing_now=${missing_cnt} window_60s_hits=${window_hits} suspects=[${AW_HUNT_SUMMARY:-none}]"
    if command -v aw_response_handle_threat >/dev/null 2>&1; then
        aw_response_handle_threat "CANARY_SOFTWIPE_ALERT" "$conf_lvl" "$missing_paths" "$AW_HUNT_PIDS" "${AW_HUNT_SUMMARY:-canary_monitor}" "$detail_str"
    else
        aw_log_event "CANARY_SOFTWIPE_ALERT" "${MODE:-audit}" "logged_only" "$$" "0" "$missing_paths" "${AW_HUNT_SUMMARY:-canary_monitor}" "$detail_str"
    fi
    return 1
}
