#!/system/bin/sh
# AntiWipe L1 运行时内存 SELinux 策略引擎 (lib/policy.sh)
# 核心原则：
#   1. 纯内存修改 (ksud sepolicy patch/apply)，绝不落盘 sepolicy.rule，硬重启 100% 恢复原厂状态
#   2. 仅约束当前 Root 域 (默认 su)，绝不触碰 init / vold / system_server / update_engine
#   3. 动态枚举真机 /dev/block 实际标签，强制放行 loop_device 保障 KSU 模块镜像正常挂载
#   4. 使用无后端驱动的实验主设备号 (240..247) 建立哨兵块节点，实现零风险闭环自检

AW_APPLIED_TYPES_FILE="${AW_RUN_DIR:-/data/adb/antiwipe/run}/applied_blk_types.list"
AW_STATE_FILE="${AW_RUN_DIR:-/data/adb/antiwipe/run}/state"

# 执行单条运行时 SELinux 策略语句
aw_exec_sepolicy_rule() {
    rule_stmt="$1"
    [ -n "${AW_KSUD_BIN:-}" ] || return 1

    if [ "${AW_SEPOLICY_METHOD:-ksud_patch}" = "ksud_patch" ]; then
        "$AW_KSUD_BIN" sepolicy patch "$rule_stmt" >/dev/null 2>&1 && return 0
    fi

    # 回退使用临时规则文件 + ksud sepolicy apply
    mkdir -p "${AW_RUN_DIR:-/data/adb/antiwipe/run}" 2>/dev/null
    tmp_rule_f="${AW_RUN_DIR:-/data/adb/antiwipe/run}/.tmp_rule.$$"
    printf '%s\n' "$rule_stmt" > "$tmp_rule_f"
    "$AW_KSUD_BIN" sepolicy apply "$tmp_rule_f" >/dev/null 2>&1
    rc=$?
    rm -f "$tmp_rule_f" 2>/dev/null
    return $rc
}

# 初始化 KSU App Profile 专用可信域 (u:r:su_trusted:s0)
# 用户可在 KSU/SukiSU 管理器中将极少数需要刷写分区的可信 App (如 Scene/FKM) 单独指定为 su_trusted 域
aw_init_trusted_domain() {
    aw_exec_sepolicy_rule "create su_trusted" || true
    aw_exec_sepolicy_rule "permissive su_trusted" || true
    aw_exec_sepolicy_rule "typeattribute su_trusted domain" || true
    aw_exec_sepolicy_rule "typeattribute su_trusted mlstrustedsubject" || true
    aw_exec_sepolicy_rule "typeattribute su_trusted netdomain" || true
    aw_exec_sepolicy_rule "allow su_trusted * * *" || true
}

# 从 ls -Zd 输出中提取 SELinux 类型 (u:object_r:<TYPE>:s0 -> <TYPE>)
aw_extract_types_from_lsZ() {
    awk '{
        for (i = 1; i <= NF; i++) {
            if ($i ~ /^u:object_r:[a-zA-Z0-9_]+:/) {
                split($i, a, ":")
                if (a[3] != "") print a[3]
            }
        }
    }'
}

# 判断某个块设备类型是否在排除白名单中
aw_is_excluded_blk_type() {
    chk_t="$1"
    excl_list="loop_device loop_control_device ${EXCLUDE_BLK_TYPES:-ram_device zram_device}"
    for ex_t in $excl_list; do
        if [ "$chk_t" = "$ex_t" ]; then
            return 0
        fi
    done
    return 1
}

# 批量执行多行 SELinux 策略规则文件（单次 ksud sepolicy apply 进程调用，大幅缩短策略切换窗口）
aw_exec_sepolicy_batch() {
    batch_file="$1"
    [ -n "${AW_KSUD_BIN:-}" ] || return 1
    [ -s "$batch_file" ] || return 0
    "$AW_KSUD_BIN" sepolicy apply "$batch_file" >/dev/null 2>&1
}

# 动态采集当前设备 /dev/block 下真实存在的块设备 SELinux 类型（100% 存在于当前内核 policydb 中）
aw_enum_live_block_types() {
    [ -d "/dev/block" ] || return 0
    {
        ls -Zd /dev/block/* 2>/dev/null
        ls -ZLd /dev/block/by-name/* 2>/dev/null
        ls -ZLd /dev/block/bootdevice/by-name/* 2>/dev/null
        ls -Zd /dev/block/mapper/* 2>/dev/null
        ls -Zd /dev/block/vold/* 2>/dev/null
        find /dev/block/platform -maxdepth 4 -exec ls -ZLd {} + 2>/dev/null
    } | aw_extract_types_from_lsZ | sort -u | while IFS= read -r t; do
        case "$t" in ''|*[!a-zA-Z0-9_]*) continue ;; esac
        if ! aw_is_excluded_blk_type "$t"; then
            printf '%s\n' "$t"
        fi
    done
}

# 枚举静态补充候选分区类型（排除已在 live_types 中出现的类型）
aw_enum_fallback_block_types() {
    already_types="$1"
    fallback_types="block_device boot_block_device userdata_block_device super_block_device metadata_block_device misc_block_device recovery_block_device frp_block_device efs_block_device modem_efs_partition_device modem_block_device persist_block_device ssd_block_device xbl_block_device aboot_block_device gpt_block_device mmc_block_device sd_device dm_device cache_block_device system_block_device vendor_block_device"

    for t in $fallback_types; do
        if aw_is_excluded_blk_type "$t"; then
            continue
        fi
        is_dup=0
        for exist_t in $already_types; do
            if [ "$t" = "$exist_t" ]; then
                is_dup=1
                break
            fi
        done
        if [ "$is_dup" = "0" ]; then
            printf '%s\n' "$t"
        fi
    done
}

# 选取一个当前内核未注册任何驱动的实验性块主设备号 (240..247)，创建完全无害的哨兵节点
# 原理：即使在未上锁时向其打开写入，内核也会立即返回 ENXIO (No such device or address)，物理上不可能写入任何存储；
#       而当 SELinux L1 拦截生效时，VFS may_open() 会在驱动检查前先返回 EACCES (Permission denied)！
aw_ensure_sentinel_node() {
    if [ -b "$AW_SENTINEL_DEV" ]; then
        chcon u:object_r:block_device:s0 "$AW_SENTINEL_DEV" 2>/dev/null || true
        chmod 0660 "$AW_SENTINEL_DEV" 2>/dev/null || true
        return 0
    fi

    rm -f "$AW_SENTINEL_DEV" 2>/dev/null
    chosen_major=""
    blk_section="$(awk '/^Block devices:/{flag=1;next} /^Character devices:/{flag=0} flag{print $1}' /proc/devices 2>/dev/null)"

    for cand in 240 241 242 243 244 245 246 247; do
        in_use=0
        for used in $blk_section; do
            if [ "$cand" = "$used" ]; then
                in_use=1
                break
            fi
        done
        if [ "$in_use" = "0" ]; then
            chosen_major="$cand"
            break
        fi
    done

    [ -n "$chosen_major" ] || chosen_major="240"

    if mknod "$AW_SENTINEL_DEV" b "$chosen_major" 254 2>/dev/null; then
        chmod 0660 "$AW_SENTINEL_DEV" 2>/dev/null || true
        chcon u:object_r:block_device:s0 "$AW_SENTINEL_DEV" 2>/dev/null || true
        return 0
    fi
    return 1
}

# 执行哨兵闭环自检：
#   返回 0 -> 拦截已严格生效 (EACCES / Permission denied)
#   返回 1 -> 未拦截 (ENXIO / 处于观察模式、维护解锁、全局Permissive或策略未覆盖属性)
#   返回 2 -> 哨兵节点不存在
aw_sentinel_check() {
    AW_LAST_SENTINEL_ERR=""
    if [ ! -b "$AW_SENTINEL_DEV" ]; then
        AW_LAST_SENTINEL_ERR="sentinel_missing"
        return 2
    fi
    err_out="$( ( : >> "$AW_SENTINEL_DEV" ) 2>&1 )"
    AW_LAST_SENTINEL_ERR="$err_out"
    case "$err_out" in
        *"Permission denied"*|*"Operation not permitted"*|*"EACCES"*)
            return 0
            ;;
        *)
            return 1
            ;;
    esac
}

# 核心规则批量注入或回滚: aw_apply_rule_set <deny|allow>
# 关键内核机制修复 (v0.1.3):
#   KernelSU/SukiSU 在 kernel/selinux/rules.c 的 apply_kernelsu_rules() 中执行 ksu_allow(db, "su", ALL, ALL, ALL)，
#   而 sepolicy.c 的 add_rule_raw() 在 allow + ALL 时仅向 type->attribute == 1 的【属性】(如 dev_type / domain / file_type) 写入放行位！
#   由于内核 context_struct_compute_av() 对具体类型与全部所属属性做按位或 (|=)，仅 deny 具体块类型 (如 block_device) 会被 (su, dev_type, blk_file) 继承放行绕过！
#   因此必须先对通配 * 及 dev_type 等属性整体剥离 blk_file 写权限与 security setenforce 权限，再单独对 loop_device / zram_device 等排除类型显式回补 allow！
aw_apply_rule_set() {
    verb="$1"
    dom="${AW_ROOT_DOMAIN:-su}"
    applied_cnt=0
    run_d="${AW_RUN_DIR:-/data/adb/antiwipe/run}"
    mkdir -p "$run_d" 2>/dev/null

    # 获取必然存在于当前内核 policydb 的块设备类型列表
    if [ "$verb" = "allow" ] && [ -f "$AW_APPLIED_TYPES_FILE" ]; then
        guaranteed_blk_types="$(cat "$AW_APPLIED_TYPES_FILE" 2>/dev/null)"
        extra_blk_types=""
    else
        guaranteed_blk_types="$(aw_enum_live_block_types)"
        extra_blk_types="$(aw_enum_fallback_block_types "$guaranteed_blk_types")"
    fi

    if [ "$verb" = "deny" ]; then
        : > "$AW_APPLIED_TYPES_FILE"
    fi

    # 1A. 关键：优先使用通配 (* / ALL) 一次性剥离或恢复全部类型与父属性（如 dev_type / domain）；
    #     若通配语句已成功执行，直接跳过逐属性回退循环，省去十余次冗余 ksud 进程开销！
    if aw_exec_sepolicy_rule "$verb $dom * blk_file { write append create relabelfrom relabelto }"; then
        applied_cnt=$((applied_cnt + 1))
    elif aw_exec_sepolicy_rule "$verb $dom ALL blk_file { write append create relabelfrom relabelto }"; then
        applied_cnt=$((applied_cnt + 1))
    else
        for blk_attr in dev_type bdev_type block_device_type mlstrustedobject fs_type file_type data_file_type sysfs_type proc_type unlabeled; do
            aw_exec_sepolicy_rule "$verb $dom $blk_attr blk_file { write append create relabelfrom relabelto }" && applied_cnt=$((applied_cnt + 1))
        done
    fi

    if aw_exec_sepolicy_rule "$verb $dom * security { setenforce }"; then
        applied_cnt=$((applied_cnt + 1))
    elif aw_exec_sepolicy_rule "$verb $dom ALL security { setenforce }"; then
        applied_cnt=$((applied_cnt + 1))
    else
        for sec_attr in kernel domain coredomain mlstrustedsubject mlstrustedobject unlabeled; do
            aw_exec_sepolicy_rule "$verb $dom $sec_attr security { setenforce }" && applied_cnt=$((applied_cnt + 1))
        done
    fi

    if [ "$verb" = "allow" ] || [ "${LOCK_LOAD_POLICY:-0}" = "1" ]; then
        if ! aw_exec_sepolicy_rule "$verb $dom * security { load_policy }"; then
            if ! aw_exec_sepolicy_rule "$verb $dom ALL security { load_policy }"; then
                for sec_attr in kernel domain coredomain mlstrustedsubject mlstrustedobject unlabeled; do
                    aw_exec_sepolicy_rule "$verb $dom $sec_attr security { load_policy }" || true
                done
            fi
        fi
    fi

    # 1B. 将真实存在的具体块设备类型规则合并为单份临时文件，优先单次 ksud sepolicy apply 批量注入（覆盖 AOSP su.te 等具体类型规则）
    batch_f="${run_d}/.batch_rules.$$"
    : > "$batch_f"
    guaranteed_cnt=0
    for bt in $guaranteed_blk_types; do
        printf '%s %s %s blk_file { write append }\n' "$verb" "$dom" "$bt" >> "$batch_f"
        printf '%s %s %s blk_file { create relabelfrom relabelto }\n' "$verb" "$dom" "$bt" >> "$batch_f"
        guaranteed_cnt=$((guaranteed_cnt + 1))
    done

    batch_ok=0
    if [ "$guaranteed_cnt" -gt 0 ] && aw_exec_sepolicy_batch "$batch_f"; then
        batch_ok=1
        applied_cnt=$((applied_cnt + guaranteed_cnt))
        if [ "$verb" = "deny" ]; then
            for bt in $guaranteed_blk_types; do
                printf '%s\n' "$bt" >> "$AW_APPLIED_TYPES_FILE"
            done
        fi
    fi
    rm -f "$batch_f" 2>/dev/null

    # 若批量 apply 未生效，降级逐条 patch
    if [ "$batch_ok" = "0" ]; then
        for bt in $guaranteed_blk_types; do
            if aw_exec_sepolicy_rule "$verb $dom $bt blk_file { write append }"; then
                applied_cnt=$((applied_cnt + 1))
                if [ "$verb" = "deny" ]; then
                    printf '%s\n' "$bt" >> "$AW_APPLIED_TYPES_FILE"
                fi
            fi
            aw_exec_sepolicy_rule "$verb $dom $bt blk_file { create relabelfrom relabelto }" || true
        done
    fi

    # 补充候选静态块类型（可能因 ROM 差异不存在，逐条容错注入）
    for bt in $extra_blk_types; do
        if aw_exec_sepolicy_rule "$verb $dom $bt blk_file { write append }"; then
            applied_cnt=$((applied_cnt + 1))
            if [ "$verb" = "deny" ]; then
                printf '%s\n' "$bt" >> "$AW_APPLIED_TYPES_FILE"
            fi
            aw_exec_sepolicy_rule "$verb $dom $bt blk_file { create relabelfrom relabelto }" || true
        fi
    done

    # 2. 防 mknod 自建块设备节点绕过 (覆盖常见可写挂载点目录标签)
    for dir_t in device tmpfs shell_data_file system_data_file adb_data_file mnt_user_file sdcardfs fuse vfat; do
        aw_exec_sepolicy_rule "$verb $dom $dir_t blk_file { create write append relabelfrom relabelto }" || true
    done

    # 3. 关键豁免回补：在 deny 剥离 * 与 dev_type 后，显式给 loop_device / zram_device 等块设备排除项单独加回 blk_file 权限！
    #    跳过 loop_control_device (它是 chr_file 而非 blk_file)，并对列表去重以减少冗余 ksud 调用
    excl_restore="loop_device ${EXCLUDE_BLK_TYPES:-ram_device zram_device}"
    seen_ex=" "
    for ex_t in $excl_restore; do
        case "$ex_t" in
            ''|*[!a-zA-Z0-9_]*|loop_control_device) continue ;;
        esac
        case "$seen_ex" in *" ${ex_t} "*) continue ;; esac
        seen_ex="${seen_ex}${ex_t} "
        aw_exec_sepolicy_rule "allow $dom $ex_t blk_file { open read write append ioctl getattr lock }" || true
    done

    # 4. 防恶意写入 Recovery 恢复出厂指令与 BCB 属性触发
    aw_exec_sepolicy_rule "$verb $dom cache_recovery_file dir { write add_name remove_name }" || true
    aw_exec_sepolicy_rule "$verb $dom cache_recovery_file file { create write append }" || true
    aw_exec_sepolicy_rule "$verb $dom recovery_data_file dir { write add_name remove_name }" || true
    aw_exec_sepolicy_rule "$verb $dom recovery_data_file file { create write append }" || true
    aw_exec_sepolicy_rule "$verb $dom ctl_bcb_prop property_service { set }" || true
    aw_exec_sepolicy_rule "$verb $dom ctl_uncrypt_prop property_service { set }" || true

    # 5. 防 /data 根目录权限破坏 (如 chmod 000 /data 或重命名根目录)
    aw_exec_sepolicy_rule "$verb $dom system_data_root_file dir { setattr rmdir rename }" || true

    # 6. 防 sendevent 伪造物理音量键通过维护模式解锁确认
    aw_exec_sepolicy_rule "$verb $dom input_device chr_file { write append }" || true

    # 7. 可选严格档：保护关键系统包列表与密钥库类型
    if [ "$verb" = "allow" ] || [ "${STRICT_DATA_PROTECT:-0}" = "1" ]; then
        for strict_t in packages_list_file keystore_data_file vold_data_file apex_system_server_data_file; do
            aw_exec_sepolicy_rule "$verb $dom $strict_t file { unlink rename write }" || true
        done
    fi

    # 8. 可选封锁 Root 域直接触发重启（BLOCK_SU_REBOOT=1）：
    #    仅封锁 powerctl_prop (sys.powerctl) 与 capability { sys_boot } (reboot(2) 系统调用)，
    #    绝不封锁 ctl_default_prop，确保正常软重启 (ctl.restart=zygote) 与系统自身重启不受干扰。
    if [ "$verb" = "allow" ] || [ "${BLOCK_SU_REBOOT:-0}" = "1" ]; then
        aw_policy_apply_reboot_block "$verb" "$dom"
    fi

    # 9. 封堵受控 Root 域通过 dyntransition / transition 动态切域到 su_trusted 逃逸
    if [ "$verb" = "deny" ]; then
        aw_exec_sepolicy_rule "deny $dom su_trusted process { dyntransition transition }" || true
    fi

    AW_LAST_APPLIED_COUNT="$applied_cnt"
    [ "$applied_cnt" -gt 0 ]
}

# 独立管理 BLOCK_SU_REBOOT 规则: aw_policy_apply_reboot_block <deny|allow> [dom]
# 说明：
#   1) 独立拆出以便三级紧急完整重启在 BLOCK_SU_REBOOT=1 时仅做最小化临时放行，绝不触碰 blk_file / setenforce / enforce 状态；
#   2) deny 与 allow 对 capability { sys_boot }（* 与 $rb_dom）严格保持完全对称，避免解锁残留；
#   3) 诚实说明：powerctl_prop 受 KernelSU 父属性 property_type 按位或放行机制限制，不同 ROM 阻断效力存在差异，
#      重启拦截主要依赖 capability { sys_boot } 与 L4 reboot/svc 命令包装器协同生效。
aw_policy_apply_reboot_block() {
    rb_verb="$1"
    rb_dom="${2:-${AW_ROOT_DOMAIN:-su}}"
    aw_exec_sepolicy_rule "$rb_verb $rb_dom powerctl_prop property_service { set }" || true
    aw_exec_sepolicy_rule "$rb_verb $rb_dom * capability { sys_boot }" || true
    aw_exec_sepolicy_rule "$rb_verb $rb_dom $rb_dom capability { sys_boot }" || true
}

# 紧急完整重启专用：在保持 enforce、blk_file 写锁、setenforce 锁 100% 完整的前提下，
# 仅临时放行最小化重启权限（powerctl_prop + capability sys_boot），彻底消除与 BLOCK_SU_REBOOT 的权限冲突
aw_policy_temp_allow_reboot_only() {
    rb_dom="${1:-${AW_ROOT_DOMAIN:-su}}"
    aw_exec_sepolicy_rule "allow $rb_dom powerctl_prop property_service { set }" || true
    aw_exec_sepolicy_rule "allow $rb_dom * capability { sys_boot }" || true
    aw_exec_sepolicy_rule "allow $rb_dom $rb_dom capability { sys_boot }" || true
}

# 应用指定模式的策略: aw_policy_apply <audit|enforce>
aw_policy_apply() {
    req_mode="${1:-audit}"
    dom="${AW_ROOT_DOMAIN:-su}"
    mkdir -p "${AW_RUN_DIR:-/data/adb/antiwipe/run}" 2>/dev/null

    # 优化策略切换窗口：若哨兵块节点已就绪且目标为 enforce，直接原地补齐/覆写 deny 规则，无需先退回 permissive + allow！
    if [ ! -b "$AW_SENTINEL_DEV" ] || [ "$req_mode" != "enforce" ]; then
        aw_exec_sepolicy_rule "permissive $dom" || true
        aw_apply_rule_set "allow" >/dev/null 2>&1 || true
        aw_ensure_sentinel_node || aw_log "WARN" "policy" "创建哨兵节点 $AW_SENTINEL_DEV 失败，自检功能将受限"
    fi

    if [ "${ENABLE_TRUSTED_DOMAIN:-0}" = "1" ]; then
        aw_init_trusted_domain
    fi

    # 确保 root 域拥有 mlstrustedsubject 属性（避免切换到 enforce 后因应用目录 MCS 分类标签受阻）
    aw_exec_sepolicy_rule "typeattribute $dom mlstrustedsubject" || true

    # 注入 deny 规则集
    if ! aw_apply_rule_set "deny"; then
        aw_log "ERROR" "policy" "注入 SELinux deny 规则失败 (成功数=0)"
        printf 'error\n' > "$AW_STATE_FILE"
        aw_update_prop_desc "错误: 策略注入失败"
        return 1
    fi

    global_se="$(aw_get_selinux_mode)"

    if [ "$req_mode" = "enforce" ]; then
        # 关键步骤：KernelSU/SukiSU 默认在 rules.c 中将 su 域设为 permissive；
        # 必须执行 enforce <dom> 将其移出 permissive_map，deny 规则才会真正阻断并返回 EACCES！
        if ! aw_exec_sepolicy_rule "enforce $dom"; then
            aw_exec_sepolicy_rule "enforcing $dom" || aw_log "WARN" "policy" "执行 'enforce $dom' 返回非零，请运行 antiwipe diag 检查 ksud 输出"
        fi

        if [ "$global_se" != "Enforcing" ]; then
            printf 'degraded_permissive\n' > "$AW_STATE_FILE"
            aw_update_prop_desc "降级告警: 全局Permissive仅记录"
            aw_log "WARN" "policy" "已加载 enforce 规则(${AW_LAST_APPLIED_COUNT}项)，但设备全局 SELinux 为 ${global_se}，无法内核阻断！"
            return 0
        fi

        if aw_sentinel_check; then
            printf 'enforce\n' > "$AW_STATE_FILE"
            aw_sync_config_immutable "enforce"
            aw_update_prop_desc "拦截模式: 内核锁已生效 (${AW_LAST_APPLIED_COUNT}项)"
            aw_log "INFO" "policy" "拦截模式(enforce)已生效并通过哨兵闭环验证 (保护项=${AW_LAST_APPLIED_COUNT})"
            return 0
        else
            sc_rc=$?
            if [ "$sc_rc" = "2" ]; then
                printf 'enforce_no_sentinel\n' > "$AW_STATE_FILE"
                aw_sync_config_immutable "enforce"
                aw_update_prop_desc "拦截模式: 已加载 (${AW_LAST_APPLIED_COUNT}项)"
                aw_log "WARN" "policy" "拦截模式已加载，但无哨兵节点跳过闭环校验"
                return 0
            fi
            printf 'enforce_unverified\n' > "$AW_STATE_FILE"
            aw_update_prop_desc "警告: 拦截校验未通过(请运行 antiwipe diag)"
            aw_log "WARN" "policy" "已下发 enforce $dom 与属性/具体类型 deny 规则，但哨兵仍未返回 EACCES (返回=${AW_LAST_SENTINEL_ERR:-empty})；请运行 antiwipe diag 排查"
            return 1
        fi
    else
        # audit 观察模式：保留 su 域在 permissive_map 中，同时挂载 deny 规则；
        # 平时正常操作命中 allow 零日志，一旦触碰块设备/setenforce 等被 deny 的权限则产生 avc: denied (permissive=1) 供守护进程捕获告警！
        aw_exec_sepolicy_rule "permissive $dom" || true
        printf 'audit\n' > "$AW_STATE_FILE"
        aw_unlock_config_immutable
        aw_update_prop_desc "观察模式: 仅记录与告警 (零阻断)"
        aw_log "INFO" "policy" "观察模式(audit)已激活：监控 ${AW_LAST_APPLIED_COUNT} 类块设备及高危操作，不阻断正常执行"
        return 0
    fi
}

# 解除运行时限制（用于维护模式解锁、紧急开关触发或模块卸载）
aw_policy_unlock() {
    reason="${1:-manual}"
    dom="${AW_ROOT_DOMAIN:-su}"
    mkdir -p "${AW_RUN_DIR:-/data/adb/antiwipe/run}" 2>/dev/null

    aw_unlock_config_immutable
    aw_exec_sepolicy_rule "permissive $dom" || true
    aw_apply_rule_set "allow" >/dev/null 2>&1 || true

    printf 'unlocked\n' > "$AW_STATE_FILE"
    aw_update_prop_desc "已解锁 (${reason})"
    aw_log "WARN" "policy" "已解除 L1 运行时 SELinux 保护锁 (原因: ${reason})"
    return 0
}
