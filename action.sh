#!/system/bin/sh
# AntiWipe KSU 管理器快捷“操作 (Action)”按钮脚本 (action.sh)
# 功能：
#   1. 若守护进程意外掉线，自动调用 service.sh 一键热拉起
#   2. 若运行中的 daemon.ver 与当前 module.prop versionCode 不一致，自动在不解锁的前提下热重启守护并重载策略
#   3. 展示当前防护状态面板、执行一次外部模块快速巡检，并打印最近告警记录

MODDIR="${0%/*}"
AW_STATE_FILE="/data/adb/antiwipe/run/state"
AW_UNLOCK_FILE="/data/adb/antiwipe/run/unlock_until"
AW_DAEMON_VER_FILE="/data/adb/antiwipe/run/daemon.ver"
CUR_VER_CODE="$(awk -F= '/^versionCode=/{print $2}' "$MODDIR/module.prop" 2>/dev/null || printf '1000')"
RUN_VER_CODE="$(cat "$AW_DAEMON_VER_FILE" 2>/dev/null || printf '0')"

printf '>>> AntiWipe KSU 快捷控制台 v1.0 <<<\n\n'

if [ ! -f "$AW_STATE_FILE" ] || ! sh "$MODDIR/lib/daemon.sh" status >/dev/null 2>&1; then
    printf '[*] 检测到守护进程未运行，正在执行一键热拉起...\n'
    sh "$MODDIR/service.sh"
    sleep 1
elif [ "$RUN_VER_CODE" != "$CUR_VER_CODE" ]; then
    printf '[*] 检测到守护版本变更 (运行中=%s -> 当前=%s)，正在不解锁热重载守护进程与策略...\n' "$RUN_VER_CODE" "$CUR_VER_CODE"
    sh "$MODDIR/lib/daemon.sh" restart >/dev/null 2>&1
    if [ ! -f "$AW_UNLOCK_FILE" ]; then
        sh "$MODDIR/bin/antiwipe" lock >/dev/null 2>&1 || true
    fi
    sleep 1
fi

sh "$MODDIR/bin/antiwipe" status
printf '\n[*] 正在执行已安装模块快速巡检...\n'
sh "$MODDIR/bin/antiwipe" scan

printf '\n[*] 最近 8 条拦截/告警记录:\n'
if [ -s "/data/adb/antiwipe/logs/intercept.jsonl" ]; then
    tail -n 8 "/data/adb/antiwipe/logs/intercept.jsonl"
else
    printf '  (暂无高危拦截告警记录，系统一切正常)\n'
fi

printf '\n提示: 可打开模块 WebUI 面板或在终端运行 `su -c antiwipe help` 切换模式/运行自检。\n'
