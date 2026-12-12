#!/usr/bin/env sh
# 一键打包可刷入 KernelSU / SukiSU 模块 ZIP 脚本
set -eu

SRC_DIR="$(cd "$(dirname "$0")" && pwd)"
OUT_ZIP="${1:-$(cd "$SRC_DIR/.." && pwd)/antiwipe-ksu-v1.0.zip}"

chmod 0755 \
    "$SRC_DIR/customize.sh" \
    "$SRC_DIR/service.sh" \
    "$SRC_DIR/uninstall.sh" \
    "$SRC_DIR/action.sh" \
    "$SRC_DIR/bin/antiwipe" \
    "$SRC_DIR/lib/"*.sh \
    "$SRC_DIR/META-INF/com/google/android/update-binary"

rm -f "$OUT_ZIP"
(
    cd "$SRC_DIR"
    zip -r -9 "$OUT_ZIP" \
        META-INF \
        module.prop \
        skip_mount \
        config.default.conf \
        whitelist.default.conf \
        customize.sh \
        service.sh \
        uninstall.sh \
        action.sh \
        bin \
        lib \
        rules \
        webroot \
        README.md
)
printf '[✓] 已生成可刷入模块包: %s\n' "$OUT_ZIP"
