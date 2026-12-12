#!/system/bin/sh
# AntiWipe 结构化日志、轮转与系统通知库 (lib/log.sh)

AW_TEXT_LOG="${AW_LOG_DIR:-/data/adb/antiwipe/logs}/antiwipe.log"
AW_JSON_LOG="${AW_LOG_DIR:-/data/adb/antiwipe/logs}/intercept.jsonl"

# 获取文件字节大小
aw_file_size() {
    target_f="$1"
    [ -f "$target_f" ] || { printf '0\n'; return 0; }
    sz="$(wc -c < "$target_f" 2>/dev/null | tr -d ' \r\n')"
    case "$sz" in
        ''|*[!0-9]*) printf '0\n' ;;
        *) printf '%s\n' "$sz" ;;
    esac
}

# 按大小轮转日志 (保留 .1, .2, .3 三个历史备份)
aw_rotate_log_if_needed() {
    log_f="$1"
    max_b="${LOG_MAX_BYTES:-1048576}"
    [ -f "$log_f" ] || return 0
    cur_b="$(aw_file_size "$log_f")"
    if [ "$cur_b" -ge "$max_b" ]; then
        [ -f "${log_f}.2" ] && mv -f "${log_f}.2" "${log_f}.3" 2>/dev/null
        [ -f "${log_f}.1" ] && mv -f "${log_f}.1" "${log_f}.2" 2>/dev/null
        mv -f "$log_f" "${log_f}.1" 2>/dev/null
        : > "$log_f"
        chmod 0600 "$log_f" 2>/dev/null
    fi
}

# 写入常规运行日志: aw_log <LEVEL> <COMPONENT> <MESSAGE>
aw_log() {
    lvl="$1"
    comp="$2"
    msg="$3"
    mkdir -p "${AW_LOG_DIR:-/data/adb/antiwipe/logs}" 2>/dev/null
    aw_rotate_log_if_needed "$AW_TEXT_LOG"
    ts="$(date '+%Y-%m-%d %H:%M:%S' 2>/dev/null || printf 'unknown-time')"
    printf '[%s] [%s] [%s] %s\n' "$ts" "$lvl" "$comp" "$msg" >> "$AW_TEXT_LOG" 2>/dev/null
}

# JSON 字符串安全转义
aw_json_escape() {
    printf '%s' "$1" | tr '\r\n\t' '   ' | sed 's/\\/\\\\/g; s/"/\\"/g'
}

# 写入拦截/告警 JSONL 事件:
# aw_log_event <EVENT_TYPE> <MODE> <ACTION_TAKEN> <PID> <UID> <TARGET> <PROC_CHAIN> <DETAIL>
aw_log_event() {
    ev_type="$(aw_json_escape "$1")"
    ev_mode="$(aw_json_escape "$2")"
    ev_action="$(aw_json_escape "$3")"
    ev_pid="$(aw_json_escape "$4")"
    ev_uid="$(aw_json_escape "$5")"
    ev_target="$(aw_json_escape "$6")"
    ev_chain="$(aw_json_escape "$7")"
    ev_detail="$(aw_json_escape "$8")"

    mkdir -p "${AW_LOG_DIR:-/data/adb/antiwipe/logs}" 2>/dev/null
    aw_rotate_log_if_needed "$AW_JSON_LOG"
    ts="$(date '+%Y-%m-%dT%H:%M:%S%z' 2>/dev/null || date '+%Y-%m-%d %H:%M:%S' 2>/dev/null)"

    printf '{"time":"%s","event":"%s","mode":"%s","action":"%s","pid":"%s","uid":"%s","target":"%s","chain":"%s","detail":"%s"}\n' \
        "$ts" "$ev_type" "$ev_mode" "$ev_action" "$ev_pid" "$ev_uid" "$ev_target" "$ev_chain" "$ev_detail" \
        >> "$AW_JSON_LOG" 2>/dev/null

    aw_log "ALERT" "$ev_type" "action=${ev_action} mode=${ev_mode} pid=${ev_pid} uid=${ev_uid} target=${ev_target} chain=[${ev_chain}] detail=${ev_detail}"
}

# 发送 Android 系统状态栏通知 (兼容 Android 10-16 UID 2000 shell 权限校验)
aw_notify() {
    n_tag="$1"
    n_title="$2"
    n_body="$3"

    [ "${NOTIFY_ON_ALERT:-1}" = "1" ] || return 0
    [ "$(getprop sys.boot_completed 2>/dev/null)" = "1" ] || return 0

    # Android 13+ 上 UID 0 直接发 cmd notification 常因归属包名校验失败，优先以 UID 2000 (shell) 发送
    if [ -n "${AW_BUSYBOX_BIN:-}" ]; then
        "$AW_BUSYBOX_BIN" setuidgid 2000:2000 /system/bin/cmd notification post -S bigtext -t "$n_title" "$n_tag" "$n_body" >/dev/null 2>&1 && return 0
    fi
    if command -v su >/dev/null 2>&1; then
        su -lp 2000 -c "/system/bin/cmd notification post -S bigtext -t \"$n_title\" \"$n_tag\" \"$n_body\"" >/dev/null 2>&1 && return 0
    fi
    /system/bin/cmd notification post -S bigtext -t "$n_title" "$n_tag" "$n_body" >/dev/null 2>&1 || true
}
