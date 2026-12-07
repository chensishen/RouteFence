#!/usr/bin/env bash
# 在 macOS 上交叉编译 Windows 版 RouteFence，产物输出到 windows/dist/。
#
# 依赖：
#   rustup target add x86_64-pc-windows-gnu
#   Homebrew: brew install mingw-w64   （提供 x86_64-w64-mingw32-gcc 与链接器）
#
# 生成的三个可执行文件（保持各自的 Cargo 目标名，不改名）：
#   RouteFence.exe  主程序（eframe / egui + 系统托盘，含图标与版本信息资源）
#   rf-daemon.exe   守护服务（rf-daemon 包）
#   rf-probe.exe    探针工具（rf-probe 包）
set -euo pipefail

TRIPLE="x86_64-pc-windows-gnu"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WINDOWS_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
DIST_DIR="${WINDOWS_DIR}/dist"
TARGET_DIR="${WINDOWS_DIR}/target/${TRIPLE}/release"

cd "${WINDOWS_DIR}"

echo "==> 目标：${TRIPLE}"
if ! rustup target list --installed 2>/dev/null | grep -qx "${TRIPLE}"; then
    echo "未安装目标 ${TRIPLE}，请先执行： rustup target add ${TRIPLE}" >&2
    exit 1
fi

echo "==> 编译（Release）：rf-app"
cargo build --release --target "${TRIPLE}" -p rf-app

# 定位 build.rs 为守护 / 探针生成的资源对象（本包的 bin 由 cargo 自动注入，其余两个在此注入）。
BUILD_BASE="${WINDOWS_DIR}/target/${TRIPLE}/release/build"
DAEMON_RES="$(find "${BUILD_BASE}" -path '*/rf-app-*/out/rf_daemon_resources.o' | head -1)"
PROBE_RES="$(find "${BUILD_BASE}" -path '*/rf-app-*/out/rf_probe_resources.o' | head -1)"
if [ -z "${DAEMON_RES}" ] || [ -z "${PROBE_RES}" ]; then
    echo "未找到守护 / 探针的资源对象，无法注入图标与版本信息" >&2
    exit 1
fi

echo "==> 编译（Release）：rf-daemon / rf-probe（注入图标与版本信息）"
cargo rustc --release --target "${TRIPLE}" -p rf-daemon --bin rf-daemon -- -C "link-arg=${DAEMON_RES}"
cargo rustc --release --target "${TRIPLE}" -p rf-probe --bin rf-probe -- -C "link-arg=${PROBE_RES}"

mkdir -p "${DIST_DIR}"
rm -f "${DIST_DIR}/RouteFence.exe" \
      "${DIST_DIR}/rf-daemon.exe" \
      "${DIST_DIR}/rf-probe.exe" \
      "${DIST_DIR}/SHA256SUMS"

echo "==> 汇集产物到 ${DIST_DIR}"
cp "${TARGET_DIR}/RouteFence.exe" "${DIST_DIR}/RouteFence.exe"
# 守护与探针保持其 Cargo 目标名 rf-daemon.exe / rf-probe.exe（rf-core 与守护安装代码按此名查找）。
cp "${TARGET_DIR}/rf-daemon.exe" "${DIST_DIR}/rf-daemon.exe"
cp "${TARGET_DIR}/rf-probe.exe" "${DIST_DIR}/rf-probe.exe"

echo "==> 校验三个可执行文件内嵌资源（图标 / 版本）"
for exe in RouteFence.exe rf-daemon.exe rf-probe.exe; do
python3 -I - "${DIST_DIR}/${exe}" <<'PY'
import struct
import sys

path = sys.argv[1]
data = open(path, "rb").read()
if data[:2] != b"MZ":
    sys.exit(f"不是有效的 PE 文件：{path}")
pe = struct.unpack_from("<I", data, 0x3C)[0]
if data[pe:pe + 4] != b"PE\x00\x00":
    sys.exit("缺少 PE 签名")
coff = pe + 4
num_sections = struct.unpack_from("<H", data, coff + 2)[0]
opt_size = struct.unpack_from("<H", data, coff + 16)[0]
opt = coff + 20
magic = struct.unpack_from("<H", data, opt)[0]
dd = opt + (112 if magic == 0x20B else 96)
res_rva, res_size = struct.unpack_from("<II", data, dd + 2 * 8)
sec = opt + opt_size
sections = []
for i in range(num_sections):
    off = sec + i * 40
    name = data[off:off + 8].rstrip(b"\x00").decode("latin1")
    vaddr = struct.unpack_from("<I", data, off + 12)[0]
    raw_size = struct.unpack_from("<I", data, off + 16)[0]
    raw_ptr = struct.unpack_from("<I", data, off + 20)[0]
    sections.append((name, vaddr, raw_size, raw_ptr))

def rva_to_off(rva):
    for _name, vaddr, raw_size, raw_ptr in sections:
        if vaddr <= rva < vaddr + raw_size:
            return raw_ptr + (rva - vaddr)
    return None

if res_rva == 0:
    sys.exit("未找到资源数据目录（DataDirectory[2] 为空）")
base = rva_to_off(res_rva)
if base is None:
    sys.exit("无法将资源 RVA 映射到文件偏移")
named, ids = struct.unpack_from("<HH", data, base + 12)
types = []
for i in range(named + ids):
    entry = base + 16 + i * 8
    name_id, _offset = struct.unpack_from("<II", data, entry)
    if name_id < 0x80000000:
        types.append(name_id)
names = {3: "RT_ICON", 14: "RT_GROUP_ICON", 16: "RT_VERSION"}
print("资源大小：{} 字节；资源类型：{}".format(
    res_size, ", ".join(f"{names.get(t, str(t))}({t})" for t in sorted(types))))
missing = [names.get(t, str(t)) for t in (3, 14, 16) if t not in types]
if missing:
    sys.exit("缺少资源类型：" + ", ".join(missing))
print("资源检查通过：图标（RT_ICON / RT_GROUP_ICON）与版本信息（RT_VERSION）均已内嵌。")
PY
done

echo "==> 生成 SHA256SUMS"
(
    cd "${DIST_DIR}"
    shasum -a 256 RouteFence.exe rf-daemon.exe rf-probe.exe > SHA256SUMS
)

echo "==> 产物大小"
ls -lh "${DIST_DIR}"/RouteFence.exe "${DIST_DIR}"/rf-daemon.exe "${DIST_DIR}"/rf-probe.exe
echo "==> 完成：${DIST_DIR}"
