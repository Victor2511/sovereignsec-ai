#!/usr/bin/env bash
set -euo pipefail

CLEAN=0
if [[ "${1:-}" == "--clean" ]]; then
  CLEAN=1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
BUILD_DIR="${REPO_ROOT}/build/cpp"
INC_DIR="${REPO_ROOT}/native/kernels_cpp/include"
SRC_FILE="${REPO_ROOT}/native/kernels_cpp/src/sovereign_kernels.cpp"
SO_PATH="${BUILD_DIR}/libsovereign_kernels.so"

if [[ "${CLEAN}" -eq 1 ]]; then
  rm -rf "${BUILD_DIR}"
fi
mkdir -p "${BUILD_DIR}"

CXX="${CXX:-g++}"
"${CXX}" -std=c++17 -O3 -Wall -Wextra -Wpedantic -fPIC -shared \
  -I"${INC_DIR}" \
  "${SRC_FILE}" \
  -o "${SO_PATH}"

echo "[OK] Built Linux shared library: ${SO_PATH}"
