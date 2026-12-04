#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DIST_DIR="${ROOT_DIR}/dist"
PKG_NAME="tornado4d-v5-nist"
STAGE="${DIST_DIR}/${PKG_NAME}"

rm -rf "${STAGE}"
mkdir -p "${STAGE}/Supporting_Documentation" \
         "${STAGE}/Implementations/crypto_aead/tornado4dtaev5/ref" \
         "${STAGE}/Implementations/crypto_aead/tornado4dtaev5/avx2" \
         "${STAGE}/Implementations/crypto_aead/tornado4dtaev5/avx512" \
         "${STAGE}/KAT"

# 1. Top-level documents & license
cp "${ROOT_DIR}/LICENSE"                          "${STAGE}/LICENSE"
cp "${ROOT_DIR}/docs/nist/00_Cover_Letter.md"     "${STAGE}/00_Cover_Letter.md"
cp "${ROOT_DIR}/docs/nist/04_IP_Statement.md"     "${STAGE}/04_IP_Statement.md"

# 2. Supporting documentation
cp "${ROOT_DIR}/docs/nist/01_Algorithm_Specification.md" "${STAGE}/Supporting_Documentation/"
cp "${ROOT_DIR}/docs/nist/02_Security_Analysis.md"       "${STAGE}/Supporting_Documentation/"
cp "${ROOT_DIR}/docs/nist/03_Performance_Report.md"      "${STAGE}/Supporting_Documentation/"
cp "${ROOT_DIR}/docs/Tornado-4d-Security-Proof.md"       "${STAGE}/Supporting_Documentation/"

# 3. Reference implementation
cp "${ROOT_DIR}/include/tornado4d.hpp" "${STAGE}/Implementations/crypto_aead/tornado4dtaev5/ref/"
cp "${ROOT_DIR}/include/nist_api.h"    "${STAGE}/Implementations/crypto_aead/tornado4dtaev5/ref/api.h"
cp "${ROOT_DIR}/src/nist_aead.cpp"     "${STAGE}/Implementations/crypto_aead/tornado4dtaev5/ref/encrypt.cpp"
sed -i 's|#include "nist_api.h"|#include "api.h"|' "${STAGE}/Implementations/crypto_aead/tornado4dtaev5/ref/encrypt.cpp"

# 4. AVX2 optimized implementation
cp "${ROOT_DIR}/include/tornado4d.hpp"      "${STAGE}/Implementations/crypto_aead/tornado4dtaev5/avx2/"
cp "${ROOT_DIR}/include/tornado4d_avx2.hpp" "${STAGE}/Implementations/crypto_aead/tornado4dtaev5/avx2/"
cp "${ROOT_DIR}/include/nist_api.h"         "${STAGE}/Implementations/crypto_aead/tornado4dtaev5/avx2/api.h"
cp "${ROOT_DIR}/src/nist_aead.cpp"          "${STAGE}/Implementations/crypto_aead/tornado4dtaev5/avx2/encrypt.cpp"
sed -i 's|#include "nist_api.h"|#include "api.h"|' "${STAGE}/Implementations/crypto_aead/tornado4dtaev5/avx2/encrypt.cpp"

# 5. AVX-512 optimized implementation (opt-in, pending HW verification)
cp "${ROOT_DIR}/include/tornado4d.hpp"        "${STAGE}/Implementations/crypto_aead/tornado4dtaev5/avx512/"
cp "${ROOT_DIR}/include/tornado4d_avx512.hpp" "${STAGE}/Implementations/crypto_aead/tornado4dtaev5/avx512/"
cp "${ROOT_DIR}/include/nist_api.h"           "${STAGE}/Implementations/crypto_aead/tornado4dtaev5/avx512/api.h"

# 6. KAT vectors
make -C "${ROOT_DIR}" kat_gen >/dev/null
"${ROOT_DIR}/kat_gen" --nist "${STAGE}/KAT/LWC_AEAD_KAT_512_128.txt"
"${ROOT_DIR}/kat_gen" --json "${STAGE}/KAT/kat_tornado4d_v5.json"

# 7. Create tarball
tar -C "${DIST_DIR}" -czf "${DIST_DIR}/${PKG_NAME}.tar.gz" "${PKG_NAME}"
echo "Created ${DIST_DIR}/${PKG_NAME}.tar.gz"
