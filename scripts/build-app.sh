#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${REPO_ROOT}"

SWIFT_ARCHS="${SWIFT_ARCHS:-arm64}"
APP_VERSION="${APP_VERSION:-0.2.0}"
APP_BUILD="${APP_BUILD:-1}"
CODESIGN_IDENTITY="${CODESIGN_IDENTITY:--}"
OUTPUT_DIR="${OUTPUT_DIR:-${REPO_ROOT}/dist}"
APP_BUNDLE="${OUTPUT_DIR}/RouteFence.app"

read -r -a ARCH_LIST <<< "${SWIFT_ARCHS}"
if [[ ${#ARCH_LIST[@]} -eq 0 ]]; then
    ARCH_LIST=("arm64")
fi

echo "==> Building RouteFence (RouteFence.app v${APP_VERSION}) for arch(s): ${ARCH_LIST[*]}"

PRODUCTS=("RouteGuard" "RouteGuardDaemon" "EgressProbe")
TMP_BIN_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_BIN_DIR}"' EXIT

if [[ ${#ARCH_LIST[@]} -eq 1 ]]; then
    ARCH="${ARCH_LIST[0]}"
    swift build -c release --arch "${ARCH}"
    BIN_DIR="$(swift build -c release --arch "${ARCH}" --show-bin-path)"
    for PRODUCT in "${PRODUCTS[@]}"; do
        cp "${BIN_DIR}/${PRODUCT}" "${TMP_BIN_DIR}/${PRODUCT}"
    done
else
    for ARCH in "${ARCH_LIST[@]}"; do
        echo "  -> Compiling release binaries for ${ARCH}..."
        swift build -c release --arch "${ARCH}"
    done
    for PRODUCT in "${PRODUCTS[@]}"; do
        LIPO_INPUTS=()
        for ARCH in "${ARCH_LIST[@]}"; do
            BIN_DIR="$(swift build -c release --arch "${ARCH}" --show-bin-path)"
            LIPO_INPUTS+=("${BIN_DIR}/${PRODUCT}")
        done
        echo "  -> Creating universal binary via lipo: ${PRODUCT}"
        lipo -create "${LIPO_INPUTS[@]}" -output "${TMP_BIN_DIR}/${PRODUCT}"
    done
fi

echo "==> Assembling ${APP_BUNDLE}"
rm -rf "${APP_BUNDLE}"
mkdir -p \
    "${APP_BUNDLE}/Contents/MacOS" \
    "${APP_BUNDLE}/Contents/Helpers" \
    "${APP_BUNDLE}/Contents/Resources"

cp "${TMP_BIN_DIR}/RouteGuard" "${APP_BUNDLE}/Contents/MacOS/RouteFence"
cp "${TMP_BIN_DIR}/RouteGuardDaemon" "${APP_BUNDLE}/Contents/Helpers/RouteGuardDaemon"
cp "${TMP_BIN_DIR}/EgressProbe" "${APP_BUNDLE}/Contents/Helpers/EgressProbe"
chmod 755 \
    "${APP_BUNDLE}/Contents/MacOS/RouteFence" \
    "${APP_BUNDLE}/Contents/Helpers/RouteGuardDaemon" \
    "${APP_BUNDLE}/Contents/Helpers/EgressProbe"

# Optional bundled mihomo binary (MIHOMO_BIN or packaging/mihomo)
RESOLVED_MIHOMO=""
if [[ -n "${MIHOMO_BIN:-}" && -f "${MIHOMO_BIN}" ]]; then
    RESOLVED_MIHOMO="${MIHOMO_BIN}"
elif [[ -f "${REPO_ROOT}/packaging/mihomo" ]]; then
    RESOLVED_MIHOMO="${REPO_ROOT}/packaging/mihomo"
fi

if [[ -n "${RESOLVED_MIHOMO}" ]]; then
    echo "==> Bundling mihomo from ${RESOLVED_MIHOMO}"
    cp "${RESOLVED_MIHOMO}" "${APP_BUNDLE}/Contents/Helpers/mihomo"
    chmod 755 "${APP_BUNDLE}/Contents/Helpers/mihomo"
else
    echo "WARNING: mihomo binary not supplied (set MIHOMO_BIN or place at packaging/mihomo); skipping Contents/Helpers/mihomo." >&2
fi

# Bundle custom PNG icon assets when Assets/Icons/*.png exists
if [[ -d "${REPO_ROOT}/Assets/Icons" ]]; then
    shopt -s nullglob
    ICON_PNGS=("${REPO_ROOT}/Assets/Icons"/*.png)
    shopt -u nullglob
    if [[ ${#ICON_PNGS[@]} -gt 0 ]]; then
        echo "==> Bundling custom icon assets into Contents/Resources/Icons"
        mkdir -p "${APP_BUNDLE}/Contents/Resources/Icons"
        cp "${ICON_PNGS[@]}" "${APP_BUNDLE}/Contents/Resources/Icons/"
    fi
fi

# Generate AppIcon.icns when iconutil is available
if command -v iconutil >/dev/null 2>&1; then
    echo "==> Generating AppIcon.icns"
    if [[ -f "${REPO_ROOT}/Assets/Icons/AppIcon.png" ]]; then
        swift "${SCRIPT_DIR}/generate-icon.swift" "${APP_BUNDLE}/Contents/Resources/AppIcon.icns" "${REPO_ROOT}/Assets/Icons/AppIcon.png"
    else
        swift "${SCRIPT_DIR}/generate-icon.swift" "${APP_BUNDLE}/Contents/Resources/AppIcon.icns"
    fi
else
    echo "WARNING: iconutil not found; skipping AppIcon.icns generation." >&2
fi

# Write Info.plist (M3.8: RouteFence display name; K3/R10: NO LSUIElement so Dock & Cmd+Tab remain visible!)
cat > "${APP_BUNDLE}/Contents/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleDevelopmentRegion</key>
    <string>zh_CN</string>
    <key>CFBundleDisplayName</key>
    <string>RouteFence</string>
    <key>CFBundleExecutable</key>
    <string>RouteFence</string>
    <key>CFBundleIconFile</key>
    <string>AppIcon</string>
    <key>CFBundleIdentifier</key>
    <string>com.routeguard.app</string>
    <key>CFBundleInfoDictionaryVersion</key>
    <string>6.0</string>
    <key>CFBundleName</key>
    <string>RouteFence</string>
    <key>CFBundlePackageType</key>
    <string>APPL</string>
    <key>CFBundleShortVersionString</key>
    <string>${APP_VERSION}</string>
    <key>CFBundleVersion</key>
    <string>${APP_BUILD}</string>
    <key>LSMinimumSystemVersion</key>
    <string>14.0</string>
    <key>NSHighResolutionCapable</key>
    <true/>
    <key>NSPrincipalClass</key>
    <string>NSApplication</string>
</dict>
</plist>
EOF

# Inside-out code signing
SIGN_ARGS=(--force --sign "${CODESIGN_IDENTITY}")
if [[ "${CODESIGN_IDENTITY}" != "-" ]]; then
    SIGN_ARGS+=(--options runtime --timestamp)
fi

echo "==> Signing helpers and app bundle (identity: ${CODESIGN_IDENTITY})"
codesign "${SIGN_ARGS[@]}" "${APP_BUNDLE}/Contents/Helpers/EgressProbe"
codesign "${SIGN_ARGS[@]}" "${APP_BUNDLE}/Contents/Helpers/RouteGuardDaemon"
if [[ -f "${APP_BUNDLE}/Contents/Helpers/mihomo" ]]; then
    codesign "${SIGN_ARGS[@]}" "${APP_BUNDLE}/Contents/Helpers/mihomo"
fi
codesign "${SIGN_ARGS[@]}" "${APP_BUNDLE}"

echo "==> Verifying signature"
codesign --verify --deep --strict --verbose=2 "${APP_BUNDLE}"

echo "==> Built successfully: ${APP_BUNDLE}"
