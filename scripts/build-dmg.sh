#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${REPO_ROOT}"

SKIP_BUILD=false
for arg in "$@"; do
    case "${arg}" in
        --skip-build)
            SKIP_BUILD=true
            ;;
        *)
            echo "Unknown option: ${arg}" >&2
            echo "Usage: $0 [--skip-build]" >&2
            exit 1
            ;;
    esac
done

SWIFT_ARCHS="${SWIFT_ARCHS:-arm64}"
APP_VERSION="${APP_VERSION:-0.2.0}"
CODESIGN_IDENTITY="${CODESIGN_IDENTITY:--}"
NOTARY_PROFILE="${NOTARY_PROFILE:-}"
OUTPUT_DIR="${OUTPUT_DIR:-${REPO_ROOT}/dist}"
APP_BUNDLE="${OUTPUT_DIR}/RouteGuard.app"

read -r -a ARCH_LIST <<< "${SWIFT_ARCHS}"
if [[ ${#ARCH_LIST[@]} -gt 1 ]]; then
    ARCH_LABEL="universal"
elif [[ ${#ARCH_LIST[@]} -eq 1 ]]; then
    ARCH_LABEL="${ARCH_LIST[0]}"
else
    ARCH_LABEL="arm64"
fi

if [[ "${SKIP_BUILD}" != "true" ]]; then
    "${SCRIPT_DIR}/build-app.sh"
fi

if [[ ! -d "${APP_BUNDLE}" ]]; then
    echo "ERROR: ${APP_BUNDLE} does not exist. Run scripts/build-app.sh first or omit --skip-build." >&2
    exit 1
fi

DMG_NAME="RouteGuard-${APP_VERSION}-${ARCH_LABEL}.dmg"
DMG_PATH="${OUTPUT_DIR}/${DMG_NAME}"
SHA_PATH="${DMG_PATH}.sha256"

STAGING_DIR="$(mktemp -d)"
trap 'rm -rf "${STAGING_DIR}"' EXIT

echo "==> Staging DMG contents"
cp -R "${APP_BUNDLE}" "${STAGING_DIR}/RouteGuard.app"
ln -s /Applications "${STAGING_DIR}/Applications"

rm -f "${DMG_PATH}" "${SHA_PATH}"

echo "==> Creating compressed UDZO disk image: ${DMG_PATH}"
hdiutil create \
    -volname "RouteFence" \
    -srcfolder "${STAGING_DIR}" \
    -ov \
    -format UDZO \
    -imagekey zlib-level=9 \
    "${DMG_PATH}"

if [[ "${CODESIGN_IDENTITY}" != "-" && -n "${CODESIGN_IDENTITY}" ]]; then
    echo "==> Signing DMG with identity: ${CODESIGN_IDENTITY}"
    codesign --force --sign "${CODESIGN_IDENTITY}" --timestamp "${DMG_PATH}"
fi

if [[ -n "${NOTARY_PROFILE}" ]]; then
    echo "==> Submitting DMG for Apple notarization (profile: ${NOTARY_PROFILE})"
    xcrun notarytool submit "${DMG_PATH}" --keychain-profile "${NOTARY_PROFILE}" --wait
    echo "==> Stapling notarization ticket"
    xcrun stapler staple "${DMG_PATH}"
fi

echo "==> Verifying DMG integrity"
hdiutil verify "${DMG_PATH}"

echo "==> Generating SHA-256 checksum"
(
    cd "${OUTPUT_DIR}"
    shasum -a 256 "${DMG_NAME}" > "${DMG_NAME}.sha256"
)

cat "${SHA_PATH}"
echo "==> Packaged successfully: ${DMG_PATH}"
