#!/system/bin/sh
# AntiWipe L2 守护进程 (lib/daemon.sh)
# 职责：
#   1. 实时监听内核/logcat AVC 拒绝事件，毫秒级回溯违规进程父子链（定位发起 su 的源头应用/脚本）
#   2. 记录 JSONL 取证日志、推送 Android 通知，并在开启 KILL_ON_VIOLATION=1 时终止格机进程
#   3. 周期性执行哨兵自检（防策略被篡改回滚）、维护模式到期自动重锁、紧急禁用文件响应
#   4. 监控 /data/adb/modules_update 与 /data/adb/modules 新模块刷入，自动触发 L3 静态扫描

MODDIR="$(cd "${0%/*}/.." && pwd)"
. "$MODDIR/lib/env.sh"
. "$MODDIR/lib/log.sh"
. "$MODDIR/lib/policy.sh"
. "$MODDIR/lib/scanner.sh"
. "$MODDIR/lib/canary.sh"
. "$MODDIR/lib/response.sh"

AW_DAEMON_PID_FILE="${AW_RUN_DIR}/daemon.pid"
AW_AVC_PID_FILE="${AW_RUN_DIR}/avc_sub.pid"
AW_CANARY_PID_FILE="${AW_RUN_DIR}/canary_sub.pid"
AW_LOCK_DIR="${AW_RUN_DIR}/daemon.lock"

# 判断 PID 是否存活且属于本守护脚本
aw_is_daemon_pid_alive() {
    chk_p="$1"
    case "$chk_p" in ''|*[!0-9]*) return 1 ;; esac
    [ -d "/proc/$chk_p" ] || return 1
    p_cmd="$(tr '\000' ' ' < "/proc/$chk_p/cmdline" 2>/dev/null || true)"
    case "$p_cmd" in
        *"daemon.sh"*|*"antiwipe"*) return 0 ;;
    esac
    return 1
}

# 回溯违规 PID 的完整父进程链（最多向上追溯 6 层，抢在自删投放器退出前完成取证）
aw_trace_pid_chain() {
    cur_p="$1"
    fallback_comm="$2"
    chain_str=""
    depth=0

    while [ -n "$cur_p" ] && [ "$cur_p" != "0" ] && [ "$depth" -lt 6 ]; do
        if [ ! -r "/proc/$cur_p/status" ]; then
            if [ "$depth" -eq 0 ] && [ -n "$fallback_comm" ]; then
                chain_str="${fallback_comm}(pid=${cur_p},已退出)"
            fi
            break
        fi
        p_name="$(awk '/^Name:/{print $2}' "/proc/$cur_p/status" 2>/dev/null)"
        p_ppid="$(awk '/^PPid:/{print $2}' "/proc/$cur_p/status" 2>/dev/null)"
        p_uid="$(awk '/^Uid:/{print $2}' "/proc/$cur_p/status" 2>/dev/null)"
        p_cmd="$(tr '\000' ' ' < "/proc/$cur_p/cmdline" 2>/dev/null | cut -c 1-80)"
        [ -n "$p_cmd" ] || p_cmd="$p_name"

        node_desc="${p_cmd}(pid=${cur_p},uid=${p_uid:-?})"
        if [ -z "$chain_str" ]; then
            chain_str="$node_desc"
        else
            chain_str="${chain_str} <- ${node_desc}"
        fi

        [ "$cur_p" = "1" ] && break
        cur_p="$p_ppid"
        depth=$((depth + 1))
    done

    [ -n "$chain_str" ] || chain_str="${fallback_comm:-unknown}(pid=${1:-?})"
    printf '%s' "$chain_str"
}

# 判断某个进程是否允许被主动 kill（严禁误杀系统核心守护进程或交互终端宿主）
aw_can_safely_kill_pid() {
    k_pid="$1"
    k_comm="$2"
    case "$k_pid" in ''|*[!0-9]*) return 1 ;; esac
    [ "$k_pid" -le 300 ] && return 1
    [ "$k_pid" = "$$" ] && return 1

    if [ -r "/proc/$k_pid/status" ]; then
        real_name="$(awk '/^Name:/{print $2}' "/proc/$k_pid/status" 2>/dev/null)"
        [ -n "$real_name" ] && k_comm="$real_name"
    fi

    case "$k_comm" in
        init|ksud|magiskd|apd|zygote|zygote64|system_server|vold|logd|adbd|servicemanager|hwservicemanager|vndservicemanager|surfaceflinger|netd|ueventd)
            return 1
            ;;
    esac
    return 0
}

# 判断给定 PID 是否等于目标祖先 PID 或为其子孙进程（最多上溯 4 层，供 selftest 精准豁免校验）
aw_is_pid_or_descendant() {
    chk_child="$1"
    target_anc="$2"
    case "$chk_child" in ''|*[!0-9]*) return 1 ;; esac
    case "$target_anc" in ''|*[!0-9]*) return 1 ;; esac
    cur_c="$chk_child"
    hop=0
    while [ -n "$cur_c" ] && [ "$cur_c" != "0" ] && [ "$cur_c" != "1" ] && [ "$hop" -lt 4 ]; do
        if [ "$cur_c" = "$target_anc" ]; then
            return 0
        fi
        [ -r "/proc/$cur_c/status" ] || break
        cur_c="$(awk '/^PPid:/{print $2}' "/proc/$cur_c/status" 2>/dev/null)"
        hop=$((hop + 1))
    done
    return 1
}

# 校验是否为有效自检/诊断窗口内的预期事件（最长 15s 过期，严禁全量盲目放行防恶意致盲 L2）
aw_is_valid_selftest_event() {
    ev_pid="$1"
    ev_name="$2"
    ev_path="$3"
    ev_tctx="$4"
    st_file="${AW_RUN_DIR}/.in_selftest"
    [ -f "$st_file" ] || return 1

    st_owner_pid=""
    st_expiry=""
    st_child_pid=""
    IFS=' ' read -r st_owner_pid st_expiry st_child_pid _ < "$st_file" 2>/dev/null || true
    case "$st_owner_pid" in ''|*[!0-9]*) rm -f "$st_file" 2>/dev/null; return 1 ;; esac
    case "$st_expiry" in ''|*[!0-9]*) rm -f "$st_file" 2>/dev/null; return 1 ;; esac

    now_chk="$(date +%s 2>/dev/null || printf '0')"
    if [ "$now_chk" -gt "$st_expiry" ]; then
        rm -f "$st_file" 2>/dev/null
        return 1
    fi

    # 仅豁免自检/诊断特定目标：
    #   1) mknod 临时自检块节点
    #   2) 15s 窗口内的 su_trusted 切域自检
    #   3) diag 预先登记的精确短生命周期子进程 PID (如 exec setenforce 0 退出后 /proc/<pid> 已回收)
    #   4) selftest / diag 主进程自身及其存活子孙进程
    case "${ev_name} ${ev_path}" in
        *".aw_selftest_blk_"*) return 0 ;;
    esac
    case "$ev_tctx" in
        *":su_trusted:"*) return 0 ;;
    esac
    if [ -n "$st_child_pid" ] && [ "$ev_pid" = "$st_child_pid" ]; then
        return 0
    fi
    if aw_is_pid_or_descendant "$ev_pid" "$st_owner_pid"; then
        return 0
    fi
    return 1
}

# 解析并处理单行 AVC 拒绝日志
aw_handle_avc_line() {
    avc_line="$1"

    # 忽略哨兵自检触发的预期内日志
    case "$avc_line" in
        *"antiwipe_sentinel"*) return 0 ;;
    esac

    # 仅关注受控 Root 域 (如 scontext=u:r:su:s0)
    case "$avc_line" in
        *"scontext=u:r:${AW_ROOT_DOMAIN}:"*) ;;
        *) return 0 ;;
    esac

    # 提取关键字段
    tclass="$(printf '%s' "$avc_line" | sed -n 's/.*tclass=\([a-zA-Z0-9_]*\).*/\1/p')"
    tcontext="$(printf '%s' "$avc_line" | sed -n 's/.*tcontext=\([^ ]*\).*/\1/p')"

    # 仅针对高危保护目标告警，过滤无关噪音
    ev_category=""
    case "$tclass" in
        blk_file)
            ev_category="BLOCK_WRITE_INTERCEPT"
            ;;
        security)
            ev_category="SETENFORCE_INTERCEPT"
            ;;
        property_service)
            case "$tcontext" in
                *ctl_bcb_prop*|*ctl_uncrypt_prop*) ev_category="RECOVERY_BCB_INTERCEPT" ;;
                *powerctl_prop*) ev_category="REBOOT_INTERCEPT" ;;
                *) return 0 ;;
            esac
            ;;
        capability)
            case "$avc_line" in
                *"sys_boot"*) ev_category="REBOOT_INTERCEPT" ;;
                *) return 0 ;;
            esac
            ;;
        dir|file)
            case "$tcontext" in
                *cache_recovery_file*|*recovery_data_file*) ev_category="RECOVERY_CMD_INTERCEPT" ;;
                *system_data_root_file*) ev_category="DATA_ROOT_INTERCEPT" ;;
                *packages_list_file*|*keystore_data_file*|*vold_data_file*|*apex_system_server_data_file*) ev_category="STRICT_DATA_INTERCEPT" ;;
                *) return 0 ;;
            esac
            ;;
        chr_file)
            case "$tcontext" in
                *input_device*) ev_category="FAKE_INPUT_INTERCEPT" ;;
                *) return 0 ;;
            esac
            ;;
        process)
            case "$tcontext" in
                *su_trusted*) ev_category="DOMAIN_ESCAPE_INTERCEPT" ;;
                *) return 0 ;;
            esac
            ;;
        *)
            return 0
            ;;
    esac

    # 提取违规进程 PID：先从 AVC 正文提取 pid=<num>；若 logcat -b events 已将其剥离至行首，则回退解析 brief 头部 "I/tag ( 1234):"
    v_pid="$(printf '%s' "$avc_line" | sed -n 's/.*[[:space:]]pid=\([0-9][0-9]*\).*/\1/p')"
    if [ -z "$v_pid" ]; then
        v_pid="$(printf '%s' "$avc_line" | sed -n 's/^[^)]*([[:space:]]*\([0-9][0-9]*\)):.*/\1/p')"
    fi
    case "$v_pid" in
        ''|*[!0-9]*) v_pid="" ;;
    esac

    v_comm="$(printf '%s' "$avc_line" | sed -n 's/.* comm="\([^"]*\)".*/\1/p')"
    v_name="$(printf '%s' "$avc_line" | sed -n 's/.* name="\([^"]*\)".*/\1/p')"
    v_path="$(printf '%s' "$avc_line" | sed -n 's/.* path="\([^"]*\)".*/\1/p')"
    v_dev="$(printf '%s' "$avc_line" | sed -n 's/.* dev="\([^"]*\)".*/\1/p')"
    v_perm="$(printf '%s' "$avc_line" | sed -n 's/.*denied { \([^}]*\) }.*/\1/p')"
    v_permissive="$(printf '%s' "$avc_line" | sed -n 's/.* permissive=\([01]\).*/\1/p')"

    # 精准豁免 15 秒有效期内的 antiwipe selftest 自检动作（绝不盲目屏蔽其他违规事件）
    if aw_is_valid_selftest_event "$v_pid" "$v_name" "$v_path" "$tcontext"; then
        return 0
    fi

    # 仅在 config.conf 的 mtime 变化时才重新解析配置，避免在高频热路径中反复调用 sed 解析
    aw_reload_config_if_changed

    if [ "$v_permissive" = "0" ]; then
        act_result="blocked_by_kernel"
        mode_tag="enforce"
    else
        act_result="audit_observed_only"
        mode_tag="audit"
    fi

    # 若处于 Enforce 模式且开启违规强杀，复用 aw_response_terminate_pids（含安全保护名单与非信任 .sh 父脚本一并终止）
    if [ "$v_permissive" = "0" ] && aw_response_is_enforce_active && [ "${KILL_ON_VIOLATION:-0}" = "1" ] && [ -n "$v_pid" ]; then
        if aw_response_terminate_pids "$v_pid"; then
            [ -n "${AW_KILLED_PIDS:-}" ] && act_result="blocked_and_killed(${AW_KILLED_PIDS% })"
        else
            [ -n "${AW_SURVIVED_PIDS:-}" ] && act_result="blocked_kill_survived(${AW_SURVIVED_PIDS% })"
        fi
    fi

    # 高危内核拦截爆发计数：30 秒内 >=3 次关键拦截在 Enforce 下可达到三级应急重启的高置信度门槛
    burst_cnt=0
    if [ "$v_permissive" = "0" ] && aw_response_is_enforce_active; then
        case "$ev_category" in
            BLOCK_WRITE_INTERCEPT|SETENFORCE_INTERCEPT|RECOVERY_CMD_INTERCEPT|DATA_ROOT_INTERCEPT)
                burst_cnt="$(aw_response_record_kernel_burst)"
                ;;
        esac
    fi

    # 按告警类别 ev_category 独立文件进行 5 秒全局时间窗限流（防止多线程/多进程不同 PID 互相覆盖导致通知轰炸）
    now_ep="$(date +%s 2>/dev/null || printf '0')"
    dedup_f="${AW_RUN_DIR}/.dedup_${ev_category}"
    in_dedup=0
    if [ -f "$dedup_f" ]; then
        last_ts="$(cat "$dedup_f" 2>/dev/null || printf '0')"
        case "$last_ts" in ''|*[!0-9]*) last_ts=0 ;; esac
        if [ $((now_ep - last_ts)) -lt 5 ]; then
            in_dedup=1
        fi
    fi

    # 爆发攻击 (burst_cnt >= 3) 直接移交三级应急响应统一记日志/发通知/评估重启，不再重复写双份日志
    if [ "$burst_cnt" -ge 3 ]; then
        printf '%s\n' "$now_ep" > "$dedup_f"
        proc_chain="$(aw_trace_pid_chain "$v_pid" "$v_comm")"
        target_desc="${v_path:-${v_name:-${v_dev:-$tcontext}}}"
        aw_response_handle_threat "$ev_category" "critical" "$target_desc" "$v_pid" "$proc_chain" "perm={${v_perm}} tclass=${tclass} tcontext=${tcontext} burst30s=${burst_cnt}"
        return 0
    fi

    [ "$in_dedup" = "1" ] && return 0
    printf '%s\n' "$now_ep" > "$dedup_f"

    # 取证：回溯进程链与 UID
    v_uid="0"
    if [ -n "$v_pid" ] && [ -r "/proc/$v_pid/status" ]; then
        v_uid="$(awk '/^Uid:/{print $2}' "/proc/$v_pid/status" 2>/dev/null || printf '0')"
    fi
    proc_chain="$(aw_trace_pid_chain "$v_pid" "$v_comm")"
    target_desc="${v_path:-${v_name:-${v_dev:-$tcontext}}}"

    detail_msg="perm={${v_perm}} tclass=${tclass} tcontext=${tcontext} burst30s=${burst_cnt}"
    aw_log_event "$ev_category" "$mode_tag" "$act_result" "${v_pid:-?}" "${v_uid:-0}" "$target_desc" "$proc_chain" "$detail_msg"

    if [ "$v_permissive" = "0" ]; then
        aw_notify "antiwipe_hit" "AntiWipe 已拦截高危操作 (${ev_category})" "目标: ${target_desc} | 动作: ${v_perm} | 进程链: ${proc_chain}"
    else
        aw_notify "antiwipe_obs" "AntiWipe 观察模式捕获高危操作" "目标: ${target_desc} (${v_perm}) 未阻断 | 进程链: ${proc_chain}"
    fi
}

# 探测当前系统 logcat 最优低功耗 AVC 订阅参数（彻底弃用高耗电的 -b all）
aw_detect_avc_log_source() {
    if command -v logcat >/dev/null 2>&1; then
        # 优先下沉正则过滤至 logcat C++ 原生侧，仅订阅 kernel 与 events 缓冲区，零无关日志唤醒 shell
        if logcat -d -t 1 -b kernel -b events -e "avc:.*denied" >/dev/null 2>&1; then
            printf 'logcat_regex_ke\n'
            return 0
        fi
        if logcat -d -t 1 -b kernel -e "avc:.*denied" >/dev/null 2>&1; then
            printf 'logcat_regex_k\n'
            return 0
        fi
        if logcat -d -t 1 -b kernel >/dev/null 2>&1; then
            printf 'logcat_kernel\n'
            return 0
        fi
    fi
    if command -v dmesg >/dev/null 2>&1; then
        printf 'dmesg_follow\n'
        return 0
    fi
    printf 'none\n'
}

# 终止指定父进程名下的全部直接子进程（兼容无 pkill 环境，彻底杜绝管道中的 logcat / dmesg 成为孤儿进程）
aw_kill_children_of() {
    p_target="$1"
    sig_name="${2:-TERM}"
    case "$p_target" in ''|*[!0-9]*) return 0 ;; esac

    pkill "-${sig_name}" -P "$p_target" 2>/dev/null || true
    for st_f in /proc/[0-9]*/status; do
        [ -r "$st_f" ] || continue
        c_ppid="$(awk '/^PPid:/{print $2}' "$st_f" 2>/dev/null)"
        if [ "$c_ppid" = "$p_target" ]; then
            c_pid="${st_f#/proc/}"
            c_pid="${c_pid%/status}"
            kill "-${sig_name}" "$c_pid" 2>/dev/null || true
        fi
    done
}

# 子循环 1：低功耗持续监听 AVC 拒绝事件流
aw_avc_watcher_loop() {
    sub_self_pid=""
    if [ -r "/proc/self/stat" ]; then
        IFS=' ' read -r sub_self_pid _ < /proc/self/stat 2>/dev/null || sub_self_pid=""
    fi
    trap '
        [ -n "$sub_self_pid" ] && aw_kill_children_of "$sub_self_pid" TERM
        exit 0
    ' INT TERM EXIT

    avc_src="$(aw_detect_avc_log_source)"
    aw_log "INFO" "daemon" "AVC 监听器采用低功耗数据源: ${avc_src}"

    while true; do
        case "$avc_src" in
            logcat_regex_ke)
                logcat -b kernel -b events -v brief -T 1 -e "avc:.*denied" 2>/dev/null | while IFS= read -r line; do
                    aw_handle_avc_line "$line"
                done
                ;;
            logcat_regex_k)
                logcat -b kernel -v brief -T 1 -e "avc:.*denied" 2>/dev/null | while IFS= read -r line; do
                    aw_handle_avc_line "$line"
                done
                ;;
            logcat_kernel)
                logcat -b kernel -v brief -T 1 2>/dev/null | while IFS= read -r line; do
                    case "$line" in
                        *"avc:"*"denied"*) aw_handle_avc_line "$line" ;;
                    esac
                done
                ;;
            dmesg_follow)
                dmesg -w 2>/dev/null | while IFS= read -r line; do
                    case "$line" in
                        *"avc:"*"denied"*) aw_handle_avc_line "$line" ;;
                    esac
                done
                ;;
            *)
                sleep 30
                ;;
        esac
        sleep 5
    done
}

# 子循环 2：Canary 金丝雀监控子进程（优先 BusyBox inotifyd 毫秒级零耗电事件驱动，不支持时自动降级轮询）
aw_canary_watcher_loop() {
    can_self_pid=""
    if [ -r "/proc/self/stat" ]; then
        IFS=' ' read -r can_self_pid _ < /proc/self/stat 2>/dev/null || can_self_pid=""
    fi
    trap '
        [ -n "$can_self_pid" ] && aw_kill_children_of "$can_self_pid" TERM
        exit 0
    ' INT TERM EXIT

    aw_detect_env
    aw_reload_config_if_changed
    if [ "${CANARY_ENABLED:-1}" = "1" ]; then
        aw_canary_init >/dev/null 2>&1 || true
    fi

    in_mode="$(aw_canary_detect_inotifyd)"
    aw_log "INFO" "daemon" "Canary 监听器采用模式: ${in_mode}"

    while true; do
        aw_reload_config_if_changed
        if [ "${CANARY_ENABLED:-1}" != "1" ]; then
            sleep 10
            continue
        fi

        if [ ! -s "$AW_CANARY_LIST_FILE" ]; then
            aw_canary_init >/dev/null 2>&1 || true
        fi

        if [ "$in_mode" = "busybox_inotifyd" ] || [ "$in_mode" = "sys_inotifyd" ]; then
            # 常驻监听诱饵所在父目录的 :dm（子项删除/移出）事件，规避 Android 14 FUSE 延迟释放单文件 IN_DELETE_SELF 的问题
            aw_canary_resolve_sdcard_base
            sd_base="${AW_CANARY_SDCARD_BASE:-/data/media/0}"
            adb_base="${AW_CANARY_ADB_BASE:-/data/adb}"
            set --
            seen_dirs="|"
            for w_dir in \
                "$adb_base" \
                "${adb_base}/antiwipe/canary" \
                "$sd_base" \
                "${sd_base}/.aw_canary_00" \
                "${sd_base}/.aw_canary_zz"; do
                [ -d "$w_dir" ] || continue
                case "$seen_dirs" in
                    *"|${w_dir}|"*) continue ;;
                esac
                seen_dirs="${seen_dirs}${w_dir}|"
                set -- "$@" "${w_dir}:dm"
            done

            if [ "$#" -gt 0 ]; then
                # 动态生成直调回调脚本，彻底消除 inotifyd 管道 4KB stdout 块缓冲延迟，且由 inotifyd 原生串行执行无并发竞态
                cb_script="${AW_RUN_DIR}/canary_cb.sh"
                cat > "$cb_script" <<EOF
#!/system/bin/sh
case "\${2:-} \${3:-}" in
    *"000_antiwipe_guard.tmp"*|*".aw_canary_guard"*|*".aw_guard_"*|*".aw_canary_00"*|*".aw_canary_zz"*) ;;
    *) exit 0 ;;
esac
MODDIR="${MODDIR}"
. "\$MODDIR/lib/env.sh"
. "\$MODDIR/lib/log.sh"
. "\$MODDIR/lib/policy.sh"
. "\$MODDIR/lib/response.sh"
. "\$MODDIR/lib/canary.sh"
aw_detect_env
aw_load_config
aw_canary_check_once >/dev/null 2>&1 || true
exit 0
EOF
                chmod 0700 "$cb_script" 2>/dev/null || true

                if [ "$in_mode" = "busybox_inotifyd" ]; then
                    "$AW_BUSYBOX_BIN" inotifyd "$cb_script" "$@" >/dev/null 2>&1 || true
                else
                    inotifyd "$cb_script" "$@" >/dev/null 2>&1 || true
                fi
                [ -n "$can_self_pid" ] && aw_kill_children_of "$can_self_pid" TERM
                sleep 2
                continue
            fi
        fi

        # 降级轮询模式（仅在 BusyBox/系统不支持 inotifyd 或诱饵列表暂时为空时使用）
        aw_canary_check_once >/dev/null 2>&1 || true
        c_intv="${CANARY_CHECK_INTERVAL_SEC:-5}"
        case "$c_intv" in ''|*[!0-9]*) c_intv=5 ;; esac
        [ "$c_intv" -lt 2 ] && c_intv=2
        sleep "$c_intv"
    done
}

# 计算外部模块与 KSU .d 脚本目录快照指纹（显式排除 antiwipe_ksu 自身，防止更新自身 module.prop 描述触发重复 L3 扫描）
aw_calc_modules_fingerprint() {
    {
        ls -la /data/adb/modules /data/adb/modules_update /data/adb/service.d /data/adb/post-fs-data.d /data/adb/boot-completed.d /data/adb/post-mount.d 2>/dev/null | grep -Fv "antiwipe_ksu"
        find /data/adb/modules /data/adb/modules_update /data/adb/service.d /data/adb/post-fs-data.d /data/adb/boot-completed.d /data/adb/post-mount.d -maxdepth 2 \
            ! -path "*/antiwipe_ksu" ! -path "*/antiwipe_ksu/*" \
            \( \
                -name "*.sh" -o \
                -name "module.prop" -o \
                -name "post-fs-data*" -o \
                -name "service*" -o \
                -name "uninstall*" -o \
                -name "action*" -o \
                -name "boot-completed*" \
            \) -exec ls -la {} + 2>/dev/null
    } | cksum 2>/dev/null | awk '{print $1}'
}

# 主守护循环：策略防篡改自检 + 维护解锁倒计时恢复 + 模块/脚本目录变更巡检 + Canary 子进程看护
aw_daemon_main_loop() {
    # 提升守护进程内存存活优先级（防低内存被杀，但不抢占 -1000 init 级）
    if [ -w "/proc/self/oom_score_adj" ]; then
        printf '%s' "-500" > "/proc/self/oom_score_adj" 2>/dev/null || true
    fi

    aw_detect_env
    aw_reload_config_if_changed

    # 启动 AVC 实时监听子进程
    aw_avc_watcher_loop &
    avc_sub_pid=$!
    printf '%s\n' "$avc_sub_pid" > "$AW_AVC_PID_FILE"

    # 启动 Canary 金丝雀软格机轻量化监控子进程
    aw_canary_watcher_loop &
    canary_sub_pid=$!
    printf '%s\n' "$canary_sub_pid" > "$AW_CANARY_PID_FILE"

    trap '
        if [ -n "${avc_sub_pid:-}" ]; then
            aw_kill_children_of "$avc_sub_pid" TERM
            kill "$avc_sub_pid" 2>/dev/null || true
        fi
        if [ -n "${canary_sub_pid:-}" ]; then
            aw_kill_children_of "$canary_sub_pid" TERM
            kill "$canary_sub_pid" 2>/dev/null || true
        fi
        rm -f "$AW_DAEMON_PID_FILE" "$AW_AVC_PID_FILE" "$AW_CANARY_PID_FILE" "${AW_RUN_DIR}/daemon.ver" 2>/dev/null
        exit 0
    ' INT TERM EXIT

    last_mod_fp="$(aw_calc_modules_fingerprint)"
    cur_mod_ver="$(awk -F= '/^versionCode=/{print $2}' "$MODDIR/module.prop" 2>/dev/null || printf '1000')"
    printf '%s\n' "$cur_mod_ver" > "${AW_RUN_DIR}/daemon.ver" 2>/dev/null || true
    aw_log "INFO" "daemon" "L2 守护进程已启动 (ver=${cur_mod_ver}, master_pid=$$, avc_pid=${avc_sub_pid}, canary_pid=${canary_sub_pid})"

    while true; do
        aw_reload_config_if_changed
        cur_state="$(cat "$AW_STATE_FILE" 2>/dev/null || printf 'unknown')"

        # 1. 实时响应运行时紧急禁用开关（默认不响应 /sdcard/antiwipe_disable，防低权限应用静默解锁）
        if aw_is_emergency_disabled "runtime"; then
            if [ "$cur_state" != "unlocked" ]; then
                aw_policy_unlock "emergency:${AW_DISABLE_REASON}" >/dev/null 2>&1
                rm -f "${AW_RUN_DIR}/unlock_until" 2>/dev/null
                aw_notify "antiwipe_emerg" "AntiWipe 紧急禁用已生效" "检测到 ${AW_DISABLE_REASON}，已自动解除运行时保护锁"
            fi
            sleep 10
            continue
        fi

        # 2. 检查维护模式临时解锁是否到期
        if [ -f "${AW_RUN_DIR}/unlock_until" ]; then
            until_ep="$(cat "${AW_RUN_DIR}/unlock_until" 2>/dev/null || printf '0')"
            now_ep="$(date +%s 2>/dev/null || printf '0')"
            case "$until_ep" in ''|*[!0-9]*) until_ep=0 ;; esac
            if [ "$now_ep" -ge "$until_ep" ]; then
                rm -f "${AW_RUN_DIR}/unlock_until" 2>/dev/null
                aw_log "INFO" "daemon" "维护模式临时解锁已到期，正在自动恢复 ${MODE} 模式保护锁"
                aw_policy_apply "$MODE" >/dev/null 2>&1
                aw_notify "antiwipe_relock" "AntiWipe 维护模式已结束" "已自动恢复 [${MODE}] 防格机保护状态"
            else
                rem_s=$((until_ep - now_ep))
                aw_update_prop_desc "维护解锁中: 剩余 ${rem_s}s"
                sleep 5
                continue
            fi
        else
            # 3. 仅当此前已成功验证进入 enforce 状态 (cur_state=enforce) 且全局为 Enforcing 时，才执行防篡改巡检
            #    避免当策略本身处于 enforce_unverified 待诊断状态时每 30 秒误报 POLICY_TAMPER_DETECTED
            if [ "$MODE" = "enforce" ] && [ "$cur_state" = "enforce" ] && [ "$(aw_get_selinux_mode)" = "Enforcing" ]; then
                aw_sentinel_check
                sc_res=$?
                if [ "$sc_res" = "1" ]; then
                    aw_log_event "POLICY_TAMPER_DETECTED" "enforce" "auto_relocked" "$$" "0" "$AW_SENTINEL_DEV" "watchdog" "检测到哨兵块设备重新可写，疑似外部进程篡改 SELinux 策略，已立即重锁"
                    aw_policy_apply "enforce" >/dev/null 2>&1
                    aw_notify "antiwipe_tamper" "AntiWipe 防篡改警报" "检测到防格机 SELinux 策略被外部尝试解除，守护进程已自动重新上锁！"
                fi
            fi
        fi

        # 4. 检查 AVC 与 Canary 监听子进程是否意外退出，若退出则自动拉起
        if [ -n "${avc_sub_pid:-}" ] && [ ! -d "/proc/$avc_sub_pid" ]; then
            aw_avc_watcher_loop &
            avc_sub_pid=$!
            printf '%s\n' "$avc_sub_pid" > "$AW_AVC_PID_FILE"
            aw_log "WARN" "daemon" "AVC 监听子进程已自动重启 (new_pid=${avc_sub_pid})"
        fi
        if [ -n "${canary_sub_pid:-}" ] && [ ! -d "/proc/$canary_sub_pid" ]; then
            aw_canary_watcher_loop &
            canary_sub_pid=$!
            printf '%s\n' "$canary_sub_pid" > "$AW_CANARY_PID_FILE"
            aw_log "WARN" "daemon" "Canary 监控子进程已自动重启 (new_pid=${canary_sub_pid})"
        fi

        # 4.5 开机延迟解锁 (FBE) 后自动补种用户存储诱饵（优先 /data/media/0 原生 ext4/f2fs）并温和重载 Canary inotifyd 监听
        if [ "${CANARY_ENABLED:-1}" = "1" ]; then
            aw_canary_resolve_sdcard_base
            if [ -d "${AW_CANARY_SDCARD_BASE}/Android" ] && [ -w "${AW_CANARY_SDCARD_BASE}" ]; then
                if ! grep -Fq "${AW_CANARY_SDCARD_BASE}/000_antiwipe_guard.tmp" "$AW_CANARY_LIST_FILE" 2>/dev/null; then
                    aw_canary_init >/dev/null 2>&1 || true
                    if [ -n "${canary_sub_pid:-}" ]; then
                        aw_kill_children_of "$canary_sub_pid" TERM
                        kill "$canary_sub_pid" 2>/dev/null || true
                    fi
                    aw_canary_watcher_loop &
                    canary_sub_pid=$!
                    printf '%s\n' "$canary_sub_pid" > "$AW_CANARY_PID_FILE"
                    aw_log "INFO" "daemon" "检测到用户存储 FBE 解锁完成，已自动补种 ${AW_CANARY_SDCARD_BASE} 诱饵并重载 Canary 监听"
                fi
            fi
            # 双保险兜底：主巡检循环每次附带执行一次轻量诱饵完整性核验，防止极端 FUSE/内核场景漏掉 inotify 事件
            aw_canary_check_once >/dev/null 2>&1 || true
        fi

        # 5. 检查 /data/adb/modules 与 modules_update 是否有新模块刷入
        cur_mod_fp="$(aw_calc_modules_fingerprint)"
        if [ "$cur_mod_fp" != "$last_mod_fp" ]; then
            last_mod_fp="$cur_mod_fp"
            aw_log "INFO" "daemon" "检测到模块目录变更，触发 L3 增量巡检"
            aw_scan_all_modules "inotify_poll" >/dev/null 2>&1
        fi

        intv="${WATCHDOG_INTERVAL_SEC:-30}"
        case "$intv" in ''|*[!0-9]*) intv=30 ;; esac
        [ "$intv" -lt 5 ] && intv=5
        sleep "$intv"
    done
}

# 停止现存守护进程实例（先递归清理 logcat/dmesg 等管道子进程，再终止守护子 shell 与主循环）
aw_daemon_stop() {
    if [ -f "$AW_CANARY_PID_FILE" ]; then
        old_can="$(cat "$AW_CANARY_PID_FILE" 2>/dev/null || true)"
        case "$old_can" in
            ''|*[!0-9]*) ;;
            *)
                aw_kill_children_of "$old_can" TERM
                kill "$old_can" 2>/dev/null || true
                aw_kill_children_of "$old_can" KILL
                kill -9 "$old_can" 2>/dev/null || true
                ;;
        esac
        rm -f "$AW_CANARY_PID_FILE" 2>/dev/null
    fi
    if [ -f "$AW_AVC_PID_FILE" ]; then
        old_avc="$(cat "$AW_AVC_PID_FILE" 2>/dev/null || true)"
        case "$old_avc" in
            ''|*[!0-9]*) ;;
            *)
                aw_kill_children_of "$old_avc" TERM
                kill "$old_avc" 2>/dev/null || true
                aw_kill_children_of "$old_avc" KILL
                kill -9 "$old_avc" 2>/dev/null || true
                ;;
        esac
        rm -f "$AW_AVC_PID_FILE" 2>/dev/null
    fi
    if [ -f "$AW_DAEMON_PID_FILE" ]; then
        old_pid="$(cat "$AW_DAEMON_PID_FILE" 2>/dev/null || true)"
        if aw_is_daemon_pid_alive "$old_pid"; then
            aw_kill_children_of "$old_pid" TERM
            kill "$old_pid" 2>/dev/null || true
            sleep 1
            aw_kill_children_of "$old_pid" KILL
            kill -9 "$old_pid" 2>/dev/null || true
        fi
        rm -f "$AW_DAEMON_PID_FILE" "${AW_RUN_DIR}/daemon.ver" 2>/dev/null
    fi
}

mkdir -p "$AW_RUN_DIR" 2>/dev/null

case "${1:-start}" in
    start)
        # 原子目录锁防止并发拉起双实例
        if ! mkdir "$AW_LOCK_DIR" 2>/dev/null; then
            exit 0
        fi
        if [ -f "$AW_DAEMON_PID_FILE" ]; then
            exist_p="$(cat "$AW_DAEMON_PID_FILE" 2>/dev/null || true)"
            if aw_is_daemon_pid_alive "$exist_p"; then
                rmdir "$AW_LOCK_DIR" 2>/dev/null
                exit 0
            fi
        fi
        aw_daemon_stop
        sh "$0" _run </dev/null >/dev/null 2>&1 &
        bg_pid=$!
        printf '%s\n' "$bg_pid" > "$AW_DAEMON_PID_FILE"
        rmdir "$AW_LOCK_DIR" 2>/dev/null || true
        ;;
    _run)
        trap '' HUP
        printf '%s\n' "$$" > "$AW_DAEMON_PID_FILE"
        aw_daemon_main_loop
        ;;
    stop)
        aw_daemon_stop
        rmdir "$AW_LOCK_DIR" 2>/dev/null || true
        ;;
    restart)
        aw_daemon_stop
        rmdir "$AW_LOCK_DIR" 2>/dev/null || true
        exec sh "$0" start
        ;;
    status)
        if [ -f "$AW_DAEMON_PID_FILE" ]; then
            dp="$(cat "$AW_DAEMON_PID_FILE" 2>/dev/null || true)"
            if aw_is_daemon_pid_alive "$dp"; then
                printf 'running (pid=%s)\n' "$dp"
                exit 0
            fi
        fi
        printf 'stopped\n'
        exit 1
        ;;
esac
