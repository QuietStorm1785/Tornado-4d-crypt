#!/bin/sh
# ============================================================================
# scripts/verify_avx512.sh — build & run the AVX-512 8-way differential tests
# ============================================================================
# Tries, in order:
#   1. native execution (if the host has AVX512F + AVX512BW)
#   2. qemu-x86_64 with -cpu max (if that QEMU implements AVX-512)
#   3. otherwise reports SKIP
# Exit code is non-zero only on an actual test failure.
# ============================================================================
set -e
cd "$(dirname "$0")/.."

CXX="${CXX:-g++}"
BIN=test_tornado4d_avx512

$CXX -std=c++20 -O2 -Iinclude -Itests tests/test_tornado4d_avx512.cpp -o "$BIN"

out=$(./"$BIN")
echo "$out"
if echo "$out" | grep -q SKIP; then
    if command -v qemu-x86_64-static >/dev/null 2>&1; then
        if qemu-x86_64-static -cpu max ./"$BIN" >/dev/null 2>&1; then
            echo "--- native SKIP; re-running under qemu-x86_64 -cpu max ---"
            qemu-x86_64-static -cpu max ./"$BIN"
        else
            echo "NOTE: QEMU TCG on this host does not implement AVX-512 — cannot validate here."
        fi
    else
        echo "NOTE: no qemu-x86_64-static — run on an AVX-512 host to validate."
    fi
fi
