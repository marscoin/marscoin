#!/usr/bin/env bash
# Verify byte-identity of vendored SLH-DSA-SHA2-128s sources in src/crypto/slhdsa/
# against pinned SHA-256 digests from upstream slhdsa-c (commit a0fc1ff2).
# Used in CI (WO-023 / MQ-27) to prevent unintended edits to vendored crypto.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT_DIR/src/crypto/slhdsa"

MANIFEST=$(cat <<'EOF'
91058b937e92736535be4c8372a6eae7cafd5ac00abc891476c7c23231c4cf80  cbmc.h
f5f353e7c2308465c5e82021a06acfba74d3d5e70d13e4af8226e9051a25ce2c  LICENSE
960145bea8fec1d21b00ffeaf5bb9de2aab8cb15b3ae22e8f847f5f44dfc594b  plat_local.h
8cca587dede6349470e6c38629de32f8dbc3d53352e5abf54fcffcadc322ae9e  README.md
b1b74abe3d4b6b925ca4ce3ded43a5f2188f0f16a41f8ae91c93de95fc0fa07b  sha2_256.c
84b914b342a16d07716b1830668e3728892b422fc322f05fadec3993f60f2832  sha2_512.c
4315f4891acfdcadfdc220770fd3a8a080aec94f6346eec9d8badbea1bb3a6ba  sha2_api.h
6a734cb673b12299165908f53fdade618d9005287b1a902de8ac90c211710d4c  slh_adrs.h
fbbf5c4ed4ea70bf9d90c1de4ddb168d5671e94621a708f110f57a81de0a5613  slh_dsa.c
aa5eb9234f9dc342d5a41af02a572fd68c4a832b05561cd4c95447a2be5cfe2e  slh_dsa.h
d848f41c5f5ac2b911d077209da0f9fb313ffcc8865c55b43dd09cdfce009ac7  slh_param.h
075066c5af445933868eeb42120451662aefd696cf5a4c71ce464fe758f07604  slh_sha2.c
7280d918931f9302c7bd47043f477796102e777fa1d30ff667b479eb0fe9ae94  slh_sys.h
0c87ae009a76c07f3c0c066b2d255e5f6cb18e6f38f7df3d805e395d37ef96b0  slh_var.h
EOF
)

if command -v sha256sum >/dev/null 2>&1; then
    echo "$MANIFEST" | sha256sum -c -
else
    echo "$MANIFEST" | shasum -a 256 -c -
fi

# Reject any unpinned extra files in src/crypto/slhdsa/ (ignoring autotools build outputs, L10).
EXPECTED_FILES=$(echo "$MANIFEST" | awk '{print $2}' | LC_ALL=C sort)
ACTUAL_FILES=$(find . -maxdepth 1 -mindepth 1 \
    ! -name '.deps' ! -name '.libs' ! -name '.dirstamp' \
    ! -name '*.o' ! -name '*.lo' ! -name '*.la' \
    | sed 's|^\./||' | LC_ALL=C sort)
if [ "$EXPECTED_FILES" != "$ACTUAL_FILES" ]; then
    echo "ERROR: Unexpected or missing files in src/crypto/slhdsa/:" >&2
    diff -u <(printf '%s\n' "$EXPECTED_FILES") <(printf '%s\n' "$ACTUAL_FILES") >&2 || true
    exit 1
fi

echo "SLH-DSA vendor manifest verified (14 files, no extra files)."
