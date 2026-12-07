#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${REPO_ROOT}"

echo "============================================================"
echo "  RouteFence — Swift Testing Suite (target: RouteGuard)"
echo "============================================================"

TMP_LOG="$(mktemp)"
trap 'rm -f "${TMP_LOG}"' EXIT

set +e
swift test "$@" 2>&1 | tee "${TMP_LOG}"
TEST_EXIT=${PIPESTATUS[0]}
set -e

echo "------------------------------------------------------------"
SUMMARY_LINE="$(grep -E "Test run with [0-9]+ tests? in [0-9]+ suites?" "${TMP_LOG}" | tail -n 1 || true)"
if [[ -n "${SUMMARY_LINE}" ]]; then
    echo "Summary: ${SUMMARY_LINE}"
else
    PASSED_COUNT="$(grep -cE "^✔ Test " "${TMP_LOG}" || true)"
    FAILED_COUNT="$(grep -cE "^✘ Test " "${TMP_LOG}" || true)"
    SUITE_COUNT="$(grep -cE "^[✔✘] Suite " "${TMP_LOG}" || true)"
    echo "Summary: ${PASSED_COUNT} passed, ${FAILED_COUNT} failed across ${SUITE_COUNT} suites"
fi
echo "============================================================"

exit "${TEST_EXIT}"
