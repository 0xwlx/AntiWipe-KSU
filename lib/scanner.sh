#!/system/bin/sh
# AntiWipe L3 恶意模块与格机脚本静态巡检引擎 (lib/scanner.sh)
# 安全保证：全程纯静态分析（哈希比对 + 文本/二进制可读字符串提取 + gzexe 流式解包取串），绝不执行被测文件！

AW_SIG_FILE="${MODDIR:-/data/adb/modules/antiwipe_ksu}/rules/signatures.txt"

# 计算文件 SHA256（小写）
aw_calc_sha256() {
    f_path="$1"
    [ -f "$f_path" ] || { printf '\n'; return 1; }
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$f_path" 2>/dev/null | awk '{print tolower($1)}'
        return 0
    elif [ -n "${AW_BUSYBOX_BIN:-}" ]; then
        "$AW_BUSYBOX_BIN" sha256sum "$f_path" 2>/dev/null | awk '{print tolower($1)}'
        return 0
    fi
    printf '\n'
    return 1
}

# 检查模块 ID 是否在白名单中
aw_is_whitelisted_mod() {
    chk_mod="$1"
    [ "$chk_mod" = "antiwipe_ksu" ] && return 0
    wl_f="${AW_WHITELIST_FILE:-/data/adb/antiwipe/whitelist.conf}"
    [ -f "$wl_f" ] || return 1
    grep -Eq "^[[:space:]]*modid:${chk_mod}[[:space:]]*$" "$wl_f" 2>/dev/null
}

# 检查文件 SHA256 是否在白名单中
aw_is_whitelisted_sha256() {
    chk_hash="$1"
    [ -n "$chk_hash" ] || return 1
    wl_f="${AW_WHITELIST_FILE:-/data/adb/antiwipe/whitelist.conf}"
    [ -f "$wl_f" ] || return 1
    grep -Eiq "^[[:space:]]*sha256:${chk_hash}[[:space:]]*$" "$wl_f" 2>/dev/null
}

# 从任意文件（脚本或 ELF 二进制）安全提取可读文本与 UTF-8 字符串到输出流
# 兼容修复：
#   1) 纯文本脚本（前 8KB 无 NUL 字节）直接跳过 tr 整段输出，彻底免疫 Android toybox tr 兼容问题；
#   2) 二进制文件提取时使用不含 '-' 范围符的显式八进制集合，优先走 BusyBox tr
aw_extract_strings_safe() {
    in_file="$1"
    is_bin=0
    if command -v od >/dev/null 2>&1; then
        if head -c 8192 "$in_file" 2>/dev/null | od -An -v -tx1 2>/dev/null | grep -qw "00"; then
            is_bin=1
        fi
    fi

    if [ "$is_bin" = "0" ]; then
        head -c 20971520 "$in_file" 2>/dev/null | tr -d '\015' 2>/dev/null || head -c 20971520 "$in_file" 2>/dev/null
        return 0
    fi

    ctrl_oct='\001\002\003\004\005\006\007\010\013\014\016\017\020\021\022\023\024\025\026\027\030\031\032\033\034\035\036\037\177'
    if [ -n "${AW_BUSYBOX_BIN:-}" ] && [ -x "${AW_BUSYBOX_BIN}" ]; then
        head -c 20971520 "$in_file" 2>/dev/null \
            | LC_ALL=C "$AW_BUSYBOX_BIN" tr '\000' '\n' 2>/dev/null \
            | LC_ALL=C "$AW_BUSYBOX_BIN" tr "$ctrl_oct" '\n' 2>/dev/null \
            | awk 'length($0) >= 4'
    else
        head -c 20971520 "$in_file" 2>/dev/null \
            | LC_ALL=C tr '\000' '\n' 2>/dev/null \
            | LC_ALL=C tr "$ctrl_oct" '\n' 2>/dev/null \
            | awk 'length($0) >= 4'
    fi
}

# 检测文件是否为无节头 (e_shnum == 0) 的加壳 ELF（如魔改 UPX 样本 B）
aw_detect_sectionless_elf() {
    elf_f="$1"
    [ -f "$elf_f" ] || return 1
    # ELF64 header: magic=7f 45 4c 46 (offset 0..3), class=02 (offset 4), e_shnum 为 offset 60..61 (2 bytes)
    if command -v od >/dev/null 2>&1; then
        hdr_hex="$(dd if="$elf_f" bs=1 count=64 2>/dev/null | od -An -v -tx1 | tr -d ' \015\012')"
        case "$hdr_hex" in
            7f454c4602*)
                # offset 60 bytes = 第 121..124 个 hex 字符
                shnum_hex="$(printf '%s' "$hdr_hex" | cut -c 121-124)"
                if [ "$shnum_hex" = "0000" ]; then
                    return 0
                fi
                ;;
        esac
    fi
    return 1
}

# 扫描单个文件: aw_scan_file <filepath>
# 输出结果通过全局变量返回:
#   AW_SCAN_VERDICT: CLEAN | SUSPICIOUS | MALICIOUS | WHITELISTED
#   AW_SCAN_SUMMARY: 命中的规则摘要
#   AW_SCAN_HASH:    外层文件 SHA256
aw_scan_file() {
    target_file="$1"
    AW_SCAN_VERDICT="CLEAN"
    AW_SCAN_SUMMARY=""
    AW_SCAN_HASH=""

    [ -f "$target_file" ] || return 0
    [ -f "$AW_SIG_FILE" ] || return 0

    AW_SCAN_HASH="$(aw_calc_sha256 "$target_file")"
    if aw_is_whitelisted_sha256 "$AW_SCAN_HASH"; then
        AW_SCAN_VERDICT="WHITELISTED"
        AW_SCAN_SUMMARY="命中用户 SHA256 白名单"
        return 0
    fi

    scan_tmp_dir="${AW_RUN_DIR:-/data/adb/antiwipe/run}/.scan_$$"
    mkdir -p "$scan_tmp_dir" 2>/dev/null
    chmod 0700 "$scan_tmp_dir" 2>/dev/null
    str_buf="${scan_tmp_dir}/strings.txt"
    code_buf="${scan_tmp_dir}/code.txt"
    payload_f="${scan_tmp_dir}/payload.bin"
    payload_hash=""
    has_gz_payload=0

    crit_cnt=0
    high_cnt=0
    med_cnt=0
    hits_desc=""

    # 1. 提取外层文件可读字符串（关键兜底：若因 toybox tr 等工具兼容性导致 str_buf 为空而原文件非空，直接回退拷贝前 2MB 原文）
    aw_extract_strings_safe "$target_file" > "$str_buf" 2>/dev/null
    if [ ! -s "$str_buf" ] && [ -s "$target_file" ]; then
        head -c 2097152 "$target_file" > "$str_buf" 2>/dev/null || true
    fi

    # 2. 识别 gzexe 自解压包装脚本（如样本 A 挽风清理5.4.sh 与样本 B 格机_5.4.7.sh），静态解包载荷（权限 0600 绝不执行）
    gz_skip=""
    hdr_sample="$(head -n 120 "$target_file" 2>/dev/null | LC_ALL=C tr -cd '\011\012\040-\176')"
    if printf '%s\n' "$hdr_sample" | LC_ALL=C grep -Eq "^__ARCHIVE_BELOW__$"; then
        gz_skip="$(LC_ALL=C awk '/^__ARCHIVE_BELOW__$/ {print NR + 1; exit 0}' "$target_file" 2>/dev/null)"
    elif printf '%s\n' "$hdr_sample" | LC_ALL=C grep -Eq "gzip -cd"; then
        gz_skip="$(printf '%s\n' "$hdr_sample" | LC_ALL=C sed -n 's/^skip=\([0-9][0-9]*\).*/\1/p' | head -n 1)"
    fi

    case "$gz_skip" in
        ''|*[!0-9]*) ;;
        *)
            if tail -n +"$gz_skip" "$target_file" 2>/dev/null | gzip -cd 2>/dev/null | head -c 25165824 > "$payload_f"; then
                chmod 0600 "$payload_f" 2>/dev/null
                if [ -s "$payload_f" ]; then
                    has_gz_payload=1
                    payload_hash="$(aw_calc_sha256 "$payload_f")"
                    aw_extract_strings_safe "$payload_f" >> "$str_buf" 2>/dev/null
                    # 检测 gzexe 内嵌无节头加壳 ELF（典型如样本 B：gzexe + 魔改 UPX 抹除节头）
                    if aw_detect_sectionless_elf "$payload_f"; then
                        high_cnt=$((high_cnt + 1))
                        hits_desc="${hits_desc}[HIGH:HEUR_GZEXE_PACKED_ELF(gzexe内嵌无节头加壳ELF载荷)] "
                    fi
                fi
            fi
            ;;
    esac

    # 2.5 降低纯文本 .sh 脚本误报：剔除纯注释行 (# 开头) 形成 code_buf 供行为正则匹配；
    #     若为二进制/ELF/含 gzexe 载荷则保持全量 str_buf，防止注释伪装隐藏载荷
    match_buf="$str_buf"
    if [ "$has_gz_payload" = "0" ]; then
        first_line="$(head -n 1 "$target_file" 2>/dev/null | LC_ALL=C tr -cd '\040-\176')"
        is_plain_sh=0
        case "$target_file" in
            *.sh) is_plain_sh=1 ;;
        esac
        case "$first_line" in
            '#!'*sh*) is_plain_sh=1 ;;
        esac
        if [ "$is_plain_sh" = "1" ]; then
            # 过滤纯注释行（保留 shebang 之外的非注释代码行），显著降低脚本说明注释引起的误报
            grep -Ev '^[[:space:]]*#' "$str_buf" > "$code_buf" 2>/dev/null || cp -f "$str_buf" "$code_buf" 2>/dev/null
            match_buf="$code_buf"
        fi
    fi

    # 3. 匹配特征库规则（显式引用 "|" 兼容 Android mksh，完整保留正则表达式内部的 | 分支符）
    while IFS= read -r raw_rule || [ -n "$raw_rule" ]; do
        case "$raw_rule" in
            ''|'#'*) continue ;;
            *'|'*'|'*'|'*'|'*) ;;
            *) continue ;;
        esac
        r_type="${raw_rule%%"|"*}"; rem_rule="${raw_rule#*"|"}"
        r_sev="${rem_rule%%"|"*}";  rem_rule="${rem_rule#*"|"}"
        r_id="${rem_rule%%"|"*}";   rem_rule="${rem_rule#*"|"}"
        r_desc="${rem_rule##*"|"}"
        r_pat="${rem_rule%"|"*}"
        matched=0
        if [ "$r_type" = "SHA256" ]; then
            pat_low="$(printf '%s' "$r_pat" | awk '{print tolower($1)}')"
            if [ -n "$AW_SCAN_HASH" ] && [ "$AW_SCAN_HASH" = "$pat_low" ]; then
                matched=1
            elif [ -n "$payload_hash" ] && [ "$payload_hash" = "$pat_low" ]; then
                matched=1
            fi
        elif [ "$r_type" = "REGEX" ]; then
            if grep -Eq "$r_pat" "$match_buf" 2>/dev/null; then
                matched=1
            fi
        fi

        if [ "$matched" = "1" ]; then
            case "$r_sev" in
                CRITICAL) crit_cnt=$((crit_cnt + 1)) ;;
                HIGH)     high_cnt=$((high_cnt + 1)) ;;
                MEDIUM)   med_cnt=$((med_cnt + 1)) ;;
            esac
            hits_desc="${hits_desc}[${r_sev}:${r_id}(${r_desc})] "
        fi
    done < "$AW_SIG_FILE"

    rm -rf "$scan_tmp_dir" 2>/dev/null

    # 4. 综合风险评级（兼顾检出率与低误报）
    if [ "$crit_cnt" -ge 1 ] || [ "$high_cnt" -ge 2 ] || { [ "$high_cnt" -ge 1 ] && [ "$med_cnt" -ge 2 ]; }; then
        AW_SCAN_VERDICT="MALICIOUS"
    elif [ "$high_cnt" -ge 1 ] || [ "$med_cnt" -ge 2 ]; then
        AW_SCAN_VERDICT="SUSPICIOUS"
    else
        AW_SCAN_VERDICT="CLEAN"
    fi

    AW_SCAN_SUMMARY="$(printf '%s' "$hits_desc" | sed 's/[[:space:]]*$//')"
    return 0
}

# 扫描单个模块目录: aw_scan_module_dir <mod_dir> [trigger]
# 返回: 0=安全/白名单, 1=可疑(SUSPICIOUS), 2=高危格机(MALICIOUS)
aw_scan_module_dir() {
    m_dir="$1"
    trig="${2:-manual}"
    [ -d "$m_dir" ] || return 0

    m_id="$(basename "$m_dir")"
    if aw_is_whitelisted_mod "$m_id"; then
        return 0
    fi

    mod_worst="CLEAN"
    mod_findings=""

    # 收集模块生命周期脚本及附带可执行脚本/二进制（写入临时清单逐行读取，避免含空格路径词拆分及管道子shell变量丢失）
    mkdir -p "${AW_RUN_DIR:-/data/adb/antiwipe/run}" 2>/dev/null
    cand_list="${AW_RUN_DIR:-/data/adb/antiwipe/run}/.modscan_list_$$"
    find "$m_dir" -maxdepth 3 -type f \( \
        -name "*.sh" -o \
        -name "post-fs-data*" -o \
        -name "service*" -o \
        -name "uninstall*" -o \
        -name "customize*" -o \
        -name "action*" -o \
        -name "boot-completed*" -o \
        -name "post-mount*" -o \
        -name "metamount*" -o \
        -perm -0100 \
    \) > "$cand_list" 2>/dev/null || true

    while IFS= read -r cf || [ -n "$cf" ]; do
        [ -n "$cf" ] || continue
        case "$cf" in
            *.png|*.jpg|*.ttf|*.otf|*.apk|*.dex|*.zip|*.prop|*.md|*.html|*.css|*.js|*.json)
                continue
                ;;
        esac
        aw_scan_file "$cf"
        rel_cf="${cf#"$m_dir"/}"
        if [ "$AW_SCAN_VERDICT" = "MALICIOUS" ]; then
            mod_worst="MALICIOUS"
            mod_findings="${mod_findings}${rel_cf}: ${AW_SCAN_SUMMARY}; "
        elif [ "$AW_SCAN_VERDICT" = "SUSPICIOUS" ]; then
            if [ "$mod_worst" != "MALICIOUS" ]; then
                mod_worst="SUSPICIOUS"
            fi
            mod_findings="${mod_findings}${rel_cf}: ${AW_SCAN_SUMMARY}; "
        fi
    done < "$cand_list"
    rm -f "$cand_list" 2>/dev/null

    if [ "$mod_worst" = "MALICIOUS" ]; then
        act_taken="logged_only"
        # 严格修复 Audit 模式自动禁用 Bug：仅在 MODE=enforce 且未处于临时解锁窗口时才允许自动写入 disable；
        # Audit 模式必须严格纯检测、零阻断、绝不修改任何目标模块状态！
        if [ "${MODE:-audit}" = "enforce" ] && [ "${AUTO_DISABLE_MALICIOUS_MODULE:-1}" = "1" ] && [ "$trig" != "manual_dry" ] && [ ! -f "${AW_RUN_DIR:-/data/adb/antiwipe/run}/unlock_until" ]; then
            touch "${m_dir}/disable" 2>/dev/null || true
            # 若是在 modules_update 中发现，同步禁用 modules 下同名模块，防止下次软重启执行
            if [ -d "/data/adb/modules/${m_id}" ]; then
                touch "/data/adb/modules/${m_id}/disable" 2>/dev/null || true
            fi
            act_taken="auto_disabled"
        elif [ "${MODE:-audit}" != "enforce" ]; then
            act_taken="audit_observed_only"
        fi
        aw_log_event "MALICIOUS_MODULE" "${MODE:-audit}" "$act_taken" "$$" "0" "module:${m_id}" "scanner:${trig}" "$mod_findings"
        if [ "$act_taken" = "auto_disabled" ]; then
            aw_notify "antiwipe_mod_${m_id}" "AntiWipe 拦截高危格机模块: ${m_id}" "处理: ${act_taken} | 命中特征: ${mod_findings}"
            printf '[高危拦截] 模块 %s -> %s (%s)\n' "$m_id" "$act_taken" "$mod_findings"
        else
            aw_notify "antiwipe_mod_${m_id}" "AntiWipe 观察模式发现高危模块: ${m_id}" "处理: ${act_taken}(未阻断) | 命中特征: ${mod_findings}"
            printf '[高危告警] 模块 %s -> %s (%s)\n' "$m_id" "$act_taken" "$mod_findings"
        fi
        return 2
    elif [ "$mod_worst" = "SUSPICIOUS" ]; then
        aw_log "WARN" "scanner" "发现可疑模块 ${m_id} (触发源=${trig}): ${mod_findings}"
        printf '[可疑提醒] 模块 %s -> 建议人工复核 (%s)\n' "$m_id" "$mod_findings"
        return 1
    fi

    return 0
}

# 扩大扫描范围：巡检 KSU .d 启动目录、/data/local/tmp 与可选 /sdcard/Download 中的 .sh 脚本
# 安全承诺：
#   - Audit 模式下对所有目录严格只记录告警、绝不改权限或禁用；
#   - Enforce 模式下仅对 KSU .d 启动目录恶意脚本安全去执行位 (chmod 0644，可逆)，绝不删除或改动 /data/local/tmp 与 /sdcard 用户文件！
aw_scan_extra_script_dirs() {
    trig="${1:-manual}"
    ex_total=0
    ex_mal=0
    ex_susp=0

    mkdir -p "${AW_RUN_DIR:-/data/adb/antiwipe/run}" 2>/dev/null
    ex_list="${AW_RUN_DIR:-/data/adb/antiwipe/run}/.exscan_list_$$"

    # 1. KSU 启动脚本目录 (.d)
    for kd in /data/adb/service.d /data/adb/post-fs-data.d /data/adb/boot-completed.d /data/adb/post-mount.d; do
        [ -d "$kd" ] || continue
        find "$kd" -maxdepth 2 -type f \( -name "*.sh" -o -perm -0100 \) > "$ex_list" 2>/dev/null || true
        while IFS= read -r sf || [ -n "$sf" ]; do
            [ -n "$sf" ] || continue
            ex_total=$((ex_total + 1))
            aw_scan_file "$sf"
            if [ "$AW_SCAN_VERDICT" = "MALICIOUS" ]; then
                ex_mal=$((ex_mal + 1))
                act_s="audit_observed_only"
                if [ "${MODE:-audit}" = "enforce" ] && [ "${AUTO_DISABLE_MALICIOUS_MODULE:-1}" = "1" ] && [ "$trig" != "manual_dry" ] && [ ! -f "${AW_RUN_DIR:-/data/adb/antiwipe/run}/unlock_until" ]; then
                    chmod 0644 "$sf" 2>/dev/null || true
                    act_s="chmod_0644_disabled"
                elif [ "${MODE:-audit}" = "enforce" ]; then
                    act_s="logged_only"
                fi
                aw_log_event "MALICIOUS_SCRIPT" "${MODE:-audit}" "$act_s" "$$" "0" "$sf" "scanner_extra:${trig}" "$AW_SCAN_SUMMARY"
                aw_notify "antiwipe_script" "AntiWipe 发现高危启动脚本" "文件: ${sf} | 处理: ${act_s}"
                printf '[高危脚本] %s -> %s (%s)\n' "$sf" "$act_s" "$AW_SCAN_SUMMARY"
            elif [ "$AW_SCAN_VERDICT" = "SUSPICIOUS" ]; then
                ex_susp=$((ex_susp + 1))
                aw_log "WARN" "scanner" "发现可疑启动脚本 ${sf} (触发源=${trig}): ${AW_SCAN_SUMMARY}"
                printf '[可疑脚本] %s -> 建议复核 (%s)\n' "$sf" "$AW_SCAN_SUMMARY"
            fi
        done < "$ex_list"
    done

    # 2. /data/local/tmp 常见恶意投放器落脚点（最多扫描前 60 个 .sh/可执行文件，只告警绝不删改）
    if [ -d "/data/local/tmp" ]; then
        find /data/local/tmp -maxdepth 2 -type f \( -name "*.sh" -o -perm -0100 \) 2>/dev/null | head -n 60 > "$ex_list" || true
        while IFS= read -r tf || [ -n "$tf" ]; do
            [ -n "$tf" ] || continue
            case "$tf" in
                *".aw_selftest_"*|*".aw_eicar_"*) continue ;;
            esac
            ex_total=$((ex_total + 1))
            aw_scan_file "$tf"
            if [ "$AW_SCAN_VERDICT" = "MALICIOUS" ]; then
                ex_mal=$((ex_mal + 1))
                aw_log_event "MALICIOUS_TMP_SCRIPT" "${MODE:-audit}" "alert_only" "$$" "0" "$tf" "scanner_tmp:${trig}" "$AW_SCAN_SUMMARY"
                aw_notify "antiwipe_tmp" "AntiWipe 发现临时目录高危脚本" "文件: ${tf} (请勿以Root运行!) | ${AW_SCAN_SUMMARY}"
                printf '[高危临时脚本] %s -> alert_only (%s)\n' "$tf" "$AW_SCAN_SUMMARY"
            elif [ "$AW_SCAN_VERDICT" = "SUSPICIOUS" ]; then
                ex_susp=$((ex_susp + 1))
                aw_log "WARN" "scanner" "发现临时目录可疑脚本 ${tf}: ${AW_SCAN_SUMMARY}"
                printf '[可疑临时脚本] %s -> 建议复核 (%s)\n' "$tf" "$AW_SCAN_SUMMARY"
            fi
        done < "$ex_list"
    fi

    # 3. 可选扫描 /sdcard/Download 与 /sdcard 根目录下的 .sh 脚本（仅在开启 SCAN_SDCARD_DOWNLOADS=1 或用户手动执行 antiwipe scan --scripts 时运行）
    if [ "${SCAN_SDCARD_DOWNLOADS:-0}" = "1" ] || [ "$trig" = "cli_scripts" ]; then
        for sd_dir in /sdcard/Download /sdcard; do
            [ -d "$sd_dir" ] || continue
            find "$sd_dir" -maxdepth 2 -type f -name "*.sh" 2>/dev/null | head -n 60 > "$ex_list" || true
            while IFS= read -r df || [ -n "$df" ]; do
                [ -n "$df" ] || continue
                ex_total=$((ex_total + 1))
                aw_scan_file "$df"
                if [ "$AW_SCAN_VERDICT" = "MALICIOUS" ]; then
                    ex_mal=$((ex_mal + 1))
                    aw_log_event "MALICIOUS_SDCARD_SCRIPT" "${MODE:-audit}" "alert_only" "$$" "0" "$df" "scanner_sdcard:${trig}" "$AW_SCAN_SUMMARY"
                    aw_notify "antiwipe_sd" "AntiWipe 发现存储高危脚本" "文件: ${df} (切勿授权Root运行!) | ${AW_SCAN_SUMMARY}"
                    printf '[高危下载脚本] %s -> alert_only (%s)\n' "$df" "$AW_SCAN_SUMMARY"
                elif [ "$AW_SCAN_VERDICT" = "SUSPICIOUS" ]; then
                    ex_susp=$((ex_susp + 1))
                    aw_log "WARN" "scanner" "发现存储可疑脚本 ${df}: ${AW_SCAN_SUMMARY}"
                    printf '[可疑下载脚本] %s -> 建议复核 (%s)\n' "$df" "$AW_SCAN_SUMMARY"
                fi
            done < "$ex_list"
        done
    fi

    rm -f "$ex_list" 2>/dev/null
    printf '扩展脚本巡检完成: 共扫描 %d 个脚本/文件 | 高危 %d 个 | 可疑 %d 个\n' "$ex_total" "$ex_mal" "$ex_susp"
    [ "$ex_mal" -eq 0 ]
}

# 扫描全部已安装与待更新模块（及可选扩展脚本目录）: aw_scan_all_modules [trigger]
aw_scan_all_modules() {
    trig="${1:-manual}"
    total_m=0
    mal_m=0
    susp_m=0

    for base_d in /data/adb/modules /data/adb/modules_update; do
        [ -d "$base_d" ] || continue
        for sub_d in "$base_d"/*; do
            [ -d "$sub_d" ] || continue
            sub_id="$(basename "$sub_d")"
            [ "$sub_id" = "antiwipe_ksu" ] && continue
            total_m=$((total_m + 1))
            aw_scan_module_dir "$sub_d" "$trig"
            rc=$?
            if [ "$rc" = "2" ]; then
                mal_m=$((mal_m + 1))
            elif [ "$rc" = "1" ]; then
                susp_m=$((susp_m + 1))
            fi
        done
    done

    printf '模块巡检完成: 共扫描 %d 个外部模块 | 高危 %d 个 | 可疑 %d 个\n' "$total_m" "$mal_m" "$susp_m"

    extra_ok=0
    if [ "${SCAN_EXTRA_SCRIPTS:-1}" = "1" ] || [ "$trig" = "cli_scripts" ]; then
        aw_scan_extra_script_dirs "$trig" || extra_ok=1
    fi

    [ "$mal_m" -eq 0 ] && [ "$extra_ok" -eq 0 ]
}
