#!/usr/bin/env bash
# 组装 Rust 版 fnSite 的 fnOS 打包目录，并在有 fnpack 时调用官方 fnpack 生成 .fpk。
#
# 用法：bash scripts/package-fpk.sh <fnsite二进制路径> [版本号，默认0.1.0]
# 环境变量：
#   APP_NAME   应用名，默认 fnsite；并行测试包传 APP_NAME=fnsite-rs（会同步隔离 manifest、UI 网关前缀和共享目录）
#   FNPACK     fnpack 路径，默认 PATH 中的 fnpack
#   FNPACK_KEY / FNPACK_CERT  都设置时签名，否则 --nosign
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BIN="${1:?用法: bash scripts/package-fpk.sh <二进制路径> [版本号]}"
VERSION="${2:-0.1.0}"
APP_NAME="${APP_NAME:-fnsite}"
[ -f "${BIN}" ] || { echo "找不到二进制：${BIN}" >&2; exit 1; }

BUILD="${ROOT}/build"
STAGE_PARENT="${BUILD}/stage-amd64"
STAGE="${STAGE_PARENT}/${APP_NAME}"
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

sed -i -E "s/^(appname[[:space:]]*=).*/\1 ${APP_NAME}/; s/^(version[[:space:]]*=).*/\1 ${VERSION}/; s/^(platform[[:space:]]*=).*/\1 x86/; s/^(desktop_applaunchname[[:space:]]*=).*/\1 ${APP_NAME}.main/" "${STAGE}/manifest"

# 并行测试包（appname != fnsite）同步改显示名、桌面图标 gatewayPrefix/url 和 data-share 目录，确保与正式版完全隔离
if [ "${APP_NAME}" != "fnsite" ]; then
    sed -i -E "s/^(display_name[[:space:]]*=).*/\1 HTTPS 网关 RS（测试）/" "${STAGE}/manifest"
    APP_NAME="${APP_NAME}" python3 - "${STAGE}" <<'PY'
import json, os, sys
stage = sys.argv[1]
app = os.environ["APP_NAME"]
uic = os.path.join(stage, "app", "ui", "config")
with open(uic, encoding="utf-8") as f:
    data = json.load(f)
urls = data[".url"]
old_key = next(iter(urls))
cfg = urls.pop(old_key)
cfg["gatewayPrefix"] = "/app/" + app
cfg["url"] = "/app/" + app + "/"
urls[app + ".main"] = cfg
with open(uic, "w", encoding="utf-8") as f:
    json.dump(data, f, ensure_ascii=False, indent=4)

res = os.path.join(stage, "config", "resource")
with open(res, encoding="utf-8") as f:
    r = json.load(f)
for sh_item in r.get("data-share", {}).get("shares", []):
    sh_item["name"] = app + "/certs"
with open(res, "w", encoding="utf-8") as f:
    json.dump(r, f, ensure_ascii=False, indent=2)
PY
fi

FNPACK="${FNPACK:-fnpack}"
if command -v "${FNPACK}" >/dev/null 2>&1; then
    sign=(--nosign)
    if [ -n "${FNPACK_KEY:-}" ] && [ -n "${FNPACK_CERT:-}" ]; then
        sign=(--key "${FNPACK_KEY}" --cert "${FNPACK_CERT}")
    fi
    (cd "${STAGE_PARENT}" && "${FNPACK}" build -d "${APP_NAME}" "${sign[@]}")
    fpk_file="$(find "${STAGE_PARENT}" -maxdepth 1 -name '*.fpk' | head -n 1)"
    [ -n "${fpk_file}" ] || { echo "fnpack 未生成 .fpk" >&2; exit 1; }
    mv "${fpk_file}" "${OUT_DIR}/${APP_NAME}_${VERSION}_x86.fpk"
    echo "生成：${OUT_DIR}/${APP_NAME}_${VERSION}_x86.fpk"
else
    tar -czf "${OUT_DIR}/${APP_NAME}_${VERSION}_x86.unsigned-stage.tar.gz" -C "${STAGE_PARENT}" "${APP_NAME}"
    echo "未检测到 fnpack：已输出打包树归档 ${OUT_DIR}/${APP_NAME}_${VERSION}_x86.unsigned-stage.tar.gz（非正式 fpk，需在装有 fnpack 的环境重跑）"
fi
