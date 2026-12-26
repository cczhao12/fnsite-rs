#!/usr/bin/env bash
# 组装 Rust 版 fnSite 的 fnOS 打包目录，并在有 fnpack 时调用官方 fnpack 生成 .fpk。
#
# 用法：bash scripts/package-fpk.sh <fnsite二进制路径> [版本号，默认0.1.0]
#
# 说明：
# - 目录结构严格对齐原 scripts/build.sh：fpk 内容拷贝进以应用名命名的 fnsite/ 根目录，
#   二进制放 app/bin/fnsite（0755），LICENSE/NOTICE 放 app/ 下（放根目录会被当作用户协议弹窗），
#   manifest 的 platform 保持 x86（本工程只支持 x86_64）。
# - 未找到 fnpack 时不伪造 .fpk，输出 fnsite_<版本>_x86.unsigned-stage.tar.gz 供核对打包树；
#   正式安装包请在装有官方 fnpack 的 Linux/CI 上重跑本脚本（支持 FNPACK_KEY / FNPACK_CERT 签名，否则 --nosign）。
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BIN="${1:?用法: bash scripts/package-fpk.sh <二进制路径> [版本号]}"
VERSION="${2:-0.1.0}"
[ -f "${BIN}" ] || { echo "找不到二进制：${BIN}" >&2; exit 1; }

BUILD="${ROOT}/build"
STAGE_PARENT="${BUILD}/stage-amd64"
STAGE="${STAGE_PARENT}/fnsite"
OUT_DIR="${ROOT}/dist"
mkdir -p "${OUT_DIR}"

rm -rf "${STAGE_PARENT}"
mkdir -p "${STAGE_PARENT}"
cp -r "${ROOT}/fpk" "${STAGE}"
mkdir -p "${STAGE}/app/bin" "${STAGE}/wizard"
cp "${BIN}" "${STAGE}/app/bin/fnsite"
chmod 755 "${STAGE}/app/bin/fnsite"
for f in "${STAGE}"/cmd/*; do [ -f "$f" ] && chmod 755 "$f"; done
cp "${ROOT}/LICENSE" "${STAGE}/app/LICENSE"
cp "${ROOT}/NOTICE" "${STAGE}/app/NOTICE"

sed -i -E "s/^(version[[:space:]]*=).*/\1 ${VERSION}/; s/^(platform[[:space:]]*=).*/\1 x86/" "${STAGE}/manifest"

FNPACK="${FNPACK:-fnpack}"
if command -v "${FNPACK}" >/dev/null 2>&1; then
    sign=(--nosign)
    if [ -n "${FNPACK_KEY:-}" ] && [ -n "${FNPACK_CERT:-}" ]; then
        sign=(--key "${FNPACK_KEY}" --cert "${FNPACK_CERT}")
    fi
    (cd "${STAGE_PARENT}" && "${FNPACK}" build -d fnsite "${sign[@]}")
    fpk_file="$(find "${STAGE_PARENT}" -maxdepth 1 -name '*.fpk' | head -n 1)"
    [ -n "${fpk_file}" ] || { echo "fnpack 未生成 .fpk" >&2; exit 1; }
    mv "${fpk_file}" "${OUT_DIR}/fnsite_${VERSION}_x86.fpk"
    echo "生成：${OUT_DIR}/fnsite_${VERSION}_x86.fpk"
else
    tar -czf "${OUT_DIR}/fnsite_${VERSION}_x86.unsigned-stage.tar.gz" -C "${STAGE_PARENT}" fnsite
    echo "未检测到 fnpack：已输出打包树归档 ${OUT_DIR}/fnsite_${VERSION}_x86.unsigned-stage.tar.gz（非正式 fpk，需在装有 fnpack 的环境重跑）"
fi
