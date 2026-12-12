#!/system/bin/sh
# AntiWipe 三级应急响应引擎 (lib/response.sh)
# 级别定义：
#   Level 1 (记录与告警)     : 任何模式生效；写入 JSONL/文本日志并推送 Android 通知
#   Level 2 (终止恶意任务)   : 仅 MODE=enforce 且实时状态为 enforce 时生效；终止经多因子确认的恶意进程与非信任 .sh 父脚本
#   Level 3 (紧急完整重启)   : 最后一道防线，默认关闭 (EMERGENCY_REBOOT_ENABLED=0)；
#                              仅 Enforce 模式 + 高置信度危险条件 + 冷却/单次启动锁/最小开机时长/小时熔断全通过时触发；
#                              锁 BL 临时 Root 下完整冷重启可瞬间终止攻击并剥离临时 Root 权限，恢复干净原厂状态。
# 权限冲突解决 (BLOCK_SU_REBOOT=1):
#   绝不调用 aw_policy_unlock 或 permissive $dom，绝不放行 blk_file / setenforce！
#   优先走 system_server (svc power reboot)，降级时仅做最小化 reboot-only 临时放行，失败则立即回锁。

AW_EMERG_REBOOT_TS_FILE="${AW_DATA_DIR:-/data/adb/antiwipe}/last_emergency_reboot_ts"
AW_EMERG_REBOOT_BID_FILE="${AW_DATA_DIR:-/data/adb/antiwipe}/last_emergency_reboot_boot_id"
AW_EMERG_REBOOT_HIST_FILE="${AW_DATA_DIR:-/data/adb/antiwipe}/emerg_reboot_history"
AW_EMERG_REBOOT_LOCK_DIR="${AW_RUN_DIR:-/data/adb/antiwipe/run}/emerg_reboot.lock"
AW_KERNEL_BURST_FILE="${AW_RUN_DIR:-/data/adb/antiwipe/run}/kernel_attack_burst.log"

# 判断当前是否处于严格可阻断的 Enforce 生效态（Audit / 解锁 / 紧急禁用下均返回 1，确保 Audit 绝对纯检测）
aw_response_is_enforce_active() {
    [ "${MODE:-audit}" = "enforce" ] || return 1
    if [ -f "${AW_RUN_DIR:-/data/adb/antiwipe/run}/unlock_until" ]; then
        return 1
    fi
    if aw_is_emergency_disabled "runtime" 2>/dev/null; then
        return 1
    fi
    cur_st="$(cat "${AW_STATE_FILE:-${AW_RUN_DIR:-/data/adb/antiwipe/run}/state}" 2>/dev/null || printf 'unknown')"
    case "$cur_st" in
        enforce|enforce_no_sentinel) return 0 ;;
        *) return 1 ;;
    esac
}

# 安全判断 PID 是否允许被二级响应终止（复用核心保护名单，严禁误杀系统/终端宿主/守护自身）
aw_response_can_kill_pid() {
    rk_pid="$1"
    rk_proc="${2:-/proc}"
    case "$rk_pid" in ''|*[!0-9]*) return 1 ;; esac
    [ "$rk_pid" -le 300 ] && return 1
    [ "$rk_pid" = "$$" ] && return 1

    if [ -r "${rk_proc}/${rk_pid}/status" ]; then
        rk_name="$(awk '/^Name:/{print $2}' "${rk_proc}/${rk_pid}/status" 2>/dev/null)"
        case "$rk_name" in
            init|ksud|magiskd|apd|zygote|zygote64|system_server|vold|logd|adbd|servicemanager|hwservicemanager|vndservicemanager|surfaceflinger|netd|ueventd|mediaserver|mediaprovider|installd|storaged)
                return 1
                ;;
            com.android.*)
                return 1
                ;;
        esac
    fi
    if [ -r "${rk_proc}/${rk_pid}/cmdline" ]; then
        rk_cmd="$(tr '\000' ' ' < "${rk_proc}/${rk_pid}/cmdline" 2>/dev/null || true)"
        case "$rk_cmd" in
            *"antiwipe"*|*"daemon.sh"*|*"canary.sh"*|*"com.termux"*)
                return 1
                ;;
        esac
    fi
    return 0
}

# 二级应急响应：终止经确认的恶意任务 PID 列表（及来自非信任路径的恶意 .sh 父脚本）
# 返回 0 表示全部目标已终止，返回 1 表示存在存活/杀不死的顽固目标
aw_response_terminate_pids() {
    pids_csv="$1"
    proc_root="${2:-/proc}"
    AW_KILLED_PIDS=""
    AW_SURVIVED_PIDS=""

    [ -n "$pids_csv" ] || return 0

    old_ifs="$IFS"
    IFS=','
    for tp in $pids_csv; do
        IFS="$old_ifs"
        case "$tp" in ''|*[!0-9]*) continue ;; esac
        if ! aw_response_can_kill_pid "$tp" "$proc_root"; then
            continue
        fi

        # 检查其直接父进程是否为来自 /data/local/tmp 或 /sdcard 的恶意 .sh 投放脚本，若是则一并纳入终止
        tp_ppid=""
        if [ -r "${proc_root}/${tp}/status" ]; then
            tp_ppid="$(awk '/^PPid:/{print $2}' "${proc_root}/${tp}/status" 2>/dev/null || true)"
        fi
        kill_parent=""
        if [ -n "$tp_ppid" ] && [ -r "${proc_root}/${tp_ppid}/cmdline" ]; then
            pp_cmd="$(tr '\000' ' ' < "${proc_root}/${tp_ppid}/cmdline" 2>/dev/null || true)"
            if printf '%s' "$pp_cmd" | grep -Eq '(/data/local/tmp/|/sdcard/|/storage/emulated/0/|/dev/)[^[:space:]]*\.sh([[:space:]]|$)'; then
                if aw_response_can_kill_pid "$tp_ppid" "$proc_root"; then
                    kill_parent="$tp_ppid"
                fi
            fi
        fi

        if [ "${AW_KILL_DRY_RUN:-0}" = "1" ]; then
            AW_KILLED_PIDS="${AW_KILLED_PIDS}${tp} "
            [ -n "$kill_parent" ] && AW_KILLED_PIDS="${AW_KILLED_PIDS}${kill_parent} "
            continue
        fi

        # 先终止父投放脚本防止其拉起新子进程，再终止当前恶意子进程
        if [ -n "$kill_parent" ]; then
            kill -TERM "$kill_parent" 2>/dev/null || true
            kill -KILL "$kill_parent" 2>/dev/null || true
        fi
        kill -TERM "$tp" 2>/dev/null || true
        kill -KILL "$tp" 2>/dev/null || true

        if [ -d "${proc_root}/${tp}" ]; then
            sleep 1
            kill -KILL "$tp" 2>/dev/null || true
        fi

        if [ -d "${proc_root}/${tp}" ]; then
            AW_SURVIVED_PIDS="${AW_SURVIVED_PIDS}${tp} "
        else
            AW_KILLED_PIDS="${AW_KILLED_PIDS}${tp} "
        fi
    done
    IFS="$old_ifs"

    [ -z "$AW_SURVIVED_PIDS" ]
}

# 校验三级紧急完整重启的全部安全门槛（默认关闭 / Enforce专属 / 高置信度 / 最小开机时长 / 冷却 / 单次启动锁 / 小时熔断）
# 返回 0 表示允许触发，返回 1 并设置 AW_REBOOT_DENY_REASON 表示拒绝触发
aw_response_can_emergency_reboot() {
    conf_lvl="$1"
    AW_REBOOT_DENY_REASON=""

    if [ "${EMERGENCY_REBOOT_ENABLED:-0}" != "1" ]; then
        AW_REBOOT_DENY_REASON="disabled_by_default"
        return 1
    fi
    if ! aw_response_is_enforce_active; then
        AW_REBOOT_DENY_REASON="not_in_enforce_state"
        return 1
    fi
    if [ "$conf_lvl" != "critical" ]; then
        AW_REBOOT_DENY_REASON="confidence_below_critical(${conf_lvl})"
        return 1
    fi

    # 门槛 1：最小内核运行时间保护（防止开机早期循环重启）
    min_up="${EMERGENCY_REBOOT_MIN_UPTIME_SEC:-90}"
    cur_up="${AW_MOCK_UPTIME_SEC:-$(aw_get_uptime_sec)}"
    case "$min_up" in ''|*[!0-9]*) min_up=90 ;; esac
    case "$cur_up" in ''|*[!0-9]*) cur_up=0 ;; esac
    if [ "$cur_up" -lt "$min_up" ]; then
        AW_REBOOT_DENY_REASON="uptime_guard(${cur_up}s<${min_up}s)"
        return 1
    fi

    # 门槛 2：单次启动防重复触发（同一 boot_id 内绝不重复触发）
    cur_bid="${AW_MOCK_BOOT_ID:-$(aw_get_boot_id)}"
    if [ -f "$AW_EMERG_REBOOT_BID_FILE" ]; then
        last_bid="$(tr -d ' \r\n' < "$AW_EMERG_REBOOT_BID_FILE" 2>/dev/null || true)"
        if [ -n "$last_bid" ] && [ "$last_bid" = "$cur_bid" ]; then
            AW_REBOOT_DENY_REASON="already_triggered_this_boot"
            return 1
        fi
    fi

    # 门槛 3：冷却期检查（默认 600 秒）
    now_ep="${AW_MOCK_EPOCH:-$(date +%s 2>/dev/null || printf '0')}"
    cd_sec="${EMERGENCY_REBOOT_COOLDOWN_SEC:-600}"
    case "$cd_sec" in ''|*[!0-9]*) cd_sec=600 ;; esac
    if [ -f "$AW_EMERG_REBOOT_TS_FILE" ]; then
        last_ts="$(tr -d ' \r\n' < "$AW_EMERG_REBOOT_TS_FILE" 2>/dev/null || printf '0')"
        case "$last_ts" in ''|*[!0-9]*) last_ts=0 ;; esac
        diff_s=$((now_ep - last_ts))
        if [ "$diff_s" -lt "$cd_sec" ]; then
            AW_REBOOT_DENY_REASON="cooldown_active(${diff_s}s<${cd_sec}s)"
            return 1
        fi
    fi

    # 门槛 4：小时级熔断器（默认 1 小时内最多允许 2 次，杜绝极端情况下的重启死循环）
    max_hr="${EMERGENCY_REBOOT_MAX_PER_HOUR:-2}"
    case "$max_hr" in ''|*[!0-9]*) max_hr=2 ;; esac
    hr_cnt=0
    hr_start=$((now_ep - 3600))
    if [ -f "$AW_EMERG_REBOOT_HIST_FILE" ]; then
        while IFS= read -r r_ts || [ -n "$r_ts" ]; do
            case "$r_ts" in ''|*[!0-9]*) continue ;; esac
            if [ "$r_ts" -ge "$hr_start" ]; then
                hr_cnt=$((hr_cnt + 1))
            fi
        done < "$AW_EMERG_REBOOT_HIST_FILE"
    fi
    if [ "$hr_cnt" -ge "$max_hr" ]; then
        AW_REBOOT_DENY_REASON="hourly_circuit_breaker(${hr_cnt}>=${max_hr})"
        return 1
    fi

    return 0
}

# 执行无权限冲突的紧急完整冷重启（核心解决 BLOCK_SU_REBOOT=1 冲突，绝不破坏 blk_file / setenforce 锁！）
aw_exec_emergency_full_reboot() {
    reason="$1"
    detail="$2"
    dom="${AW_ROOT_DOMAIN:-su}"

    mkdir -p "${AW_DATA_DIR:-/data/adb/antiwipe}" "${AW_RUN_DIR:-/data/adb/antiwipe/run}" 2>/dev/null
    # 原子锁防并发重复进入
    if ! mkdir "$AW_EMERG_REBOOT_LOCK_DIR" 2>/dev/null; then
        aw_log "WARN" "response" "紧急完整重启原子锁已占用，忽略重复触发 (${reason})"
        return 1
    fi

    now_ep="${AW_MOCK_EPOCH:-$(date +%s 2>/dev/null || printf '0')}"
    cur_bid="${AW_MOCK_BOOT_ID:-$(aw_get_boot_id)}"

    # 持久化冷却时间戳、本次 boot_id 与小时历史（保证重启后立即可识别冷却与熔断状态）
    printf '%s\n' "$now_ep" > "$AW_EMERG_REBOOT_TS_FILE" 2>/dev/null || true
    printf '%s\n' "$cur_bid" > "$AW_EMERG_REBOOT_BID_FILE" 2>/dev/null || true
    printf '%s\n' "$now_ep" >> "$AW_EMERG_REBOOT_HIST_FILE" 2>/dev/null || true

    aw_log_event "EMERGENCY_REBOOT_TRIGGERED" "enforce" "tier3_full_reboot" "$$" "0" "system_power" "response_engine" "reason=${reason} block_su_reboot=${BLOCK_SU_REBOOT:-0} detail=${detail}"
    aw_notify "antiwipe_reboot" "AntiWipe 触发三级紧急完整重启" "检测到高置信度格机攻击(${reason})，正在执行完整重启以剥离临时Root并保全数据！"

    if [ "${AW_REBOOT_DRY_RUN:-0}" = "1" ]; then
        AW_LAST_REBOOT_CHANNEL=""
        if [ "${BLOCK_SU_REBOOT:-0}" = "1" ]; then
            # 模拟演示冲突解决路径：优先 system_server，其次最小化临时放行并验证回锁（绝不触碰 blk_file / setenforce）
            AW_LAST_REBOOT_CHANNEL="svc_power_reboot_then_scoped_allow_reboot_only"
            aw_policy_temp_allow_reboot_only "$dom"
            aw_policy_apply_reboot_block "deny" "$dom"
        else
            AW_LAST_REBOOT_CHANNEL="svc_power_reboot_direct"
        fi
        rmdir "$AW_EMERG_REBOOT_LOCK_DIR" 2>/dev/null || true
        return 0
    fi

    sync 2>/dev/null || true
    sleep 1

    # 通道 1（零 SELinux 放宽，首选）：通过 system_server 的 PowerManagerService 执行完整冷重启
    # 由于 AntiWipe 从不限制 system_server，即使 BLOCK_SU_REBOOT=1 也能直接成功，完全不放宽 Root 域任何权限！
    if command -v svc >/dev/null 2>&1; then
        svc power reboot >/dev/null 2>&1 &
        sleep 8
    elif command -v cmd >/dev/null 2>&1; then
        cmd power reboot >/dev/null 2>&1 &
        sleep 8
    fi

    # 通道 2（降级兜底）：若 system_server 卡死未在 3 秒内重启，仅对 Root 域做【最小化 reboot-only 临时放行】
    # 关键保障：绝不调用 permissive $dom，绝不放行 blk_file 或 security setenforce，原有核心锁 100% 保持！
    did_temp_allow=0
    if [ "${BLOCK_SU_REBOOT:-0}" = "1" ] && command -v aw_policy_temp_allow_reboot_only >/dev/null 2>&1; then
        aw_policy_temp_allow_reboot_only "$dom"
        did_temp_allow=1
    fi

    if command -v setprop >/dev/null 2>&1; then
        setprop sys.powerctl reboot 2>/dev/null || true
        sleep 2
    fi
    if [ -x "/system/bin/reboot" ]; then
        /system/bin/reboot 2>/dev/null || true
        sleep 2
    elif command -v reboot >/dev/null 2>&1; then
        reboot 2>/dev/null || true
        sleep 2
    fi

    # 通道 3（最后内核兜底）：若用户态全部卡死，使用内核 SysRq 强制完整冷重启（严禁触发 recovery）
    if [ -w "/proc/sysrq-trigger" ]; then
        printf '1' > /proc/sys/kernel/sysrq 2>/dev/null || true
        sync 2>/dev/null || true
        printf 'b' > /proc/sysrq-trigger 2>/dev/null || true
        sleep 2
    fi

    # 故障安全回锁：若以上全部通道意外未能重启，立即恢复 BLOCK_SU_REBOOT 封锁并释放锁，绝不留下权限松动
    if [ "$did_temp_allow" = "1" ] && command -v aw_policy_apply_reboot_block >/dev/null 2>&1; then
        aw_policy_apply_reboot_block "deny" "$dom"
    fi
    aw_log "ERROR" "response" "紧急完整重启全部通道均未生效，已立即恢复 BLOCK_SU_REBOOT 保护锁"
    rmdir "$AW_EMERG_REBOOT_LOCK_DIR" 2>/dev/null || true
    return 1
}

# 记录高频内核级攻击窗口（30 秒内 >=3 次高危拦截即达到 critical 置信度）
aw_response_record_kernel_burst() {
    now_ep="${AW_MOCK_EPOCH:-$(date +%s 2>/dev/null || printf '0')}"
    win_start=$((now_ep - 30))
    mkdir -p "${AW_RUN_DIR:-/data/adb/antiwipe/run}" 2>/dev/null
    tmp_b="${AW_KERNEL_BURST_FILE}.tmp.$$"
    : > "$tmp_b"
    if [ -f "$AW_KERNEL_BURST_FILE" ]; then
        while IFS= read -r b_ts || [ -n "$b_ts" ]; do
            case "$b_ts" in ''|*[!0-9]*) continue ;; esac
            if [ "$b_ts" -ge "$win_start" ]; then
                printf '%s\n' "$b_ts" >> "$tmp_b"
            fi
        done < "$AW_KERNEL_BURST_FILE"
    fi
    printf '%s\n' "$now_ep" >> "$tmp_b"
    mv -f "$tmp_b" "$AW_KERNEL_BURST_FILE" 2>/dev/null || true
    b_cnt="$(wc -l < "$AW_KERNEL_BURST_FILE" 2>/dev/null | tr -d ' \r\n')"
    case "$b_cnt" in ''|*[!0-9]*) b_cnt=1 ;; esac
    printf '%s\n' "$b_cnt"
}

# 统一三级应急响应调度入口:
#   aw_response_handle_threat <event_type> <confidence:low|medium|high|critical> <target> <pids_csv> <proc_chain> <detail> [proc_root]
aw_response_handle_threat() {
    ev_type="$1"
    conf_lvl="$2"
    ev_target="$3"
    pids_csv="$4"
    ev_chain="$5"
    ev_detail="$6"
    proc_root="${7:-/proc}"

    AW_LAST_RESPONSE_TIER="L1_LOG"
    AW_LAST_RESPONSE_ACTION="observed_only"

    # 严格遵守 Audit 模式纯检测铁律：非 Enforce 生效态一律只执行 Level 1 (记录+通知)
    if ! aw_response_is_enforce_active; then
        AW_LAST_RESPONSE_TIER="L1_LOG"
        AW_LAST_RESPONSE_ACTION="audit_observed_only"
        aw_log_event "$ev_type" "${MODE:-audit}" "$AW_LAST_RESPONSE_ACTION" "${pids_csv:-?}" "0" "$ev_target" "$ev_chain" "tier=L1 conf=${conf_lvl} ${ev_detail}"
        aw_notify "antiwipe_obs" "AntiWipe 观察模式告警 (${ev_type})" "置信度:${conf_lvl} | 目标:${ev_target} | 仅记录未阻断"
        return 0
    fi

    # Enforce 模式：先评估 Level 2 (终止经多因子确认的恶意任务)
    action_taken="enforce_logged_only"
    if [ "${KILL_ON_VIOLATION:-0}" = "1" ] && [ -n "$pids_csv" ]; then
        if [ "$conf_lvl" = "high" ] || [ "$conf_lvl" = "critical" ]; then
            if aw_response_terminate_pids "$pids_csv" "$proc_root"; then
                if [ -n "$AW_KILLED_PIDS" ]; then
                    AW_LAST_RESPONSE_TIER="L2_KILL"
                    action_taken="tier2_killed(${AW_KILLED_PIDS% })"
                fi
            else
                # 恶意进程强杀后依然存活/顽固复活 -> 置信度升级为 critical，具备触发三级紧急完整重启资格
                AW_LAST_RESPONSE_TIER="L2_KILL_PARTIAL"
                action_taken="tier2_kill_survived(${AW_SURVIVED_PIDS% })"
                conf_lvl="critical"
            fi
        fi
    fi

    AW_LAST_RESPONSE_ACTION="$action_taken"
    aw_log_event "$ev_type" "enforce" "$action_taken" "${pids_csv:-?}" "0" "$ev_target" "$ev_chain" "tier=${AW_LAST_RESPONSE_TIER} conf=${conf_lvl} ${ev_detail}"
    aw_notify "antiwipe_hit" "AntiWipe 应急拦截 (${ev_type})" "响应:${AW_LAST_RESPONSE_TIER}(${action_taken}) | 目标:${ev_target}"

    # 评估 Level 3 (紧急完整重启，最后一道防线，默认关闭)
    if [ "$conf_lvl" = "critical" ]; then
        if aw_response_can_emergency_reboot "$conf_lvl"; then
            AW_LAST_RESPONSE_TIER="L3_REBOOT"
            AW_LAST_RESPONSE_ACTION="tier3_emergency_reboot"
            aw_exec_emergency_full_reboot "$ev_type" "$ev_detail"
        else
            aw_log "INFO" "response" "高置信度告警 (${ev_type}) 未触发三级重启 (原因: ${AW_REBOOT_DENY_REASON})"
        fi
    fi
    return 0
}
