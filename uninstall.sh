#!/system/bin/sh
# AntiWipe KSU 卸载清理脚本 (uninstall.sh)
# 卸载时自动停止守护进程、回滚内存 SELinux 限制、清理哨兵节点与命令软链接

MODDIR="${0%/*}"
AW_DATA_DIR="/data/adb/antiwipe"
aw_un_rm() {
    if [ -x "/system/bin/toybox" ]; then
        /system/bin/toybox rm "$@"
    else
        rm "$@"
    fi
}

# 优先清理 L4 包装器在 /data/adb/ksu/bin 下的软链，避免后续清理诱饵或状态文件被自身 wrapper 拦截
if [ -d "/data/adb/ksu/bin" ]; then
    for lnk in /data/adb/ksu/bin/*; do
        [ -L "$lnk" ] || continue
        tgt="$(readlink "$lnk" 2>/dev/null || true)"
        case "$tgt" in
            *"antiwipe_ksu/lib/wrapper_cmd.sh"*)
                aw_un_rm -f "$lnk" 2>/dev/null || true
                ;;
        esac
    done
fi

if [ -f "$MODDIR/lib/env.sh" ] && [ -f "$MODDIR/lib/policy.sh" ]; then
    . "$MODDIR/lib/env.sh"
    . "$MODDIR/lib/log.sh"
    . "$MODDIR/lib/policy.sh"
    [ -f "$MODDIR/lib/canary.sh" ] && . "$MODDIR/lib/canary.sh"
    aw_detect_env
    aw_unlock_config_immutable 2>/dev/null || true
    sh "$MODDIR/lib/daemon.sh" stop >/dev/null 2>&1
    aw_policy_unlock "module_uninstall" >/dev/null 2>&1
    command -v aw_canary_cleanup >/dev/null 2>&1 && aw_canary_cleanup
else
    chattr -i "$AW_DATA_DIR/config.conf" "$AW_DATA_DIR/whitelist.conf" 2>/dev/null || true
    aw_un_rm -f "/data/adb/000_antiwipe_guard.tmp" "/data/adb/.aw_canary_guard" "/data/media/0/000_antiwipe_guard.tmp" "/sdcard/000_antiwipe_guard.tmp" 2>/dev/null || true
    aw_un_rm -rf "/data/adb/antiwipe/canary" "/data/media/0/.aw_canary_00" "/data/media/0/.aw_canary_zz" "/sdcard/.aw_canary_00" "/sdcard/.aw_canary_zz" 2>/dev/null || true
fi

# 清理哨兵节点与 CLI 软链
aw_un_rm -f "/dev/antiwipe_sentinel" 2>/dev/null
if [ -L "/data/adb/ksu/bin/antiwipe" ]; then
    aw_un_rm -f "/data/adb/ksu/bin/antiwipe" 2>/dev/null
fi

# 清理运行时状态文件，但默认保留 /data/adb/antiwipe/logs 与 config.conf 便于审计追溯
# 如需彻底删除配置目录，用户可手动删除 /data/adb/antiwipe（若存在 purge 标记则一并删除）
aw_un_rm -rf "$AW_DATA_DIR/run" 2>/dev/null
if [ -f "$AW_DATA_DIR/purge_on_uninstall" ]; then
    aw_un_rm -rf "$AW_DATA_DIR" 2>/dev/null
fi

exit 0
