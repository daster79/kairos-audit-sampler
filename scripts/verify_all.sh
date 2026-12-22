#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Kairos Audit Sampler Contributors
#
# Full 7-Language Verification & Clean-Room Hygiene Suite for kairos-audit-sampler v1.0.0:
#   0. MIT License & Open-Source Clean-Room Hygiene Audit
#   1. JavaScript / TypeScript ESM root package (node --test + emitter + npm pack --dry-run)
#   2. Java 21 (javac --release 21 -Xlint:all -Werror, zero external JARs)
#   3. ISO C11 (cc -std=c11 -O2 -Wall -Wextra -Werror -fsanitize=address,undefined)
#   4. C++20 (c++ -std=c++20 -O2 -Wall -Wextra -Werror -fsanitize=address,undefined)
#   5. Go (go vet ./... + go test -race -count=1 ./... + go run ./cmd/emit)
#   6. Rust (rustc --test -D warnings + rustc -O -D warnings, 0 crates)
#   7. Python 3 (stdlib unittest + canonical JSON emitter)
#   8. 7-Way Byte-for-Byte Canonical JSON Parity Check (diff -u == 0 bytes) + exact vector verification
#   9. Zero-leftover build artifact verification
set -euo pipefail

export PYTHONDONTWRITEBYTECODE=1

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BUILD_DIR="$(mktemp -d "${TMPDIR:-/tmp}/kairos-audit-sampler-verify.XXXXXX")"
trap 'rm -rf "$BUILD_DIR"' EXIT

CC_BIN="${CC:-cc}"
CXX_BIN="${CXX:-c++}"

JAVAC_BIN=""
JAVA_BIN=""
if [ -n "${JAVA_HOME:-}" ] && [ -x "$JAVA_HOME/bin/javac" ]; then
  JAVAC_BIN="$JAVA_HOME/bin/javac"
  JAVA_BIN="$JAVA_HOME/bin/java"
elif [ -x "/opt/homebrew/opt/openjdk@21/bin/javac" ]; then
  JAVAC_BIN="/opt/homebrew/opt/openjdk@21/bin/javac"
  JAVA_BIN="/opt/homebrew/opt/openjdk@21/bin/java"
elif command -v javac >/dev/null 2>&1; then
  JAVAC_BIN="$(command -v javac)"
  JAVA_BIN="$(command -v java)"
else
  echo "ERROR: OpenJDK 21 (javac/java) not found" >&2
  exit 1
fi

echo "=== [0/9] MIT License & Clean-Room Hygiene Audit ==="
NON_MIT_PAT="Apach""e-2\.0|Apach""e License"
CLEAN_ROOM_PAT="License""Ref-|Pro""prietary|BEG""IN .* PRI""VATE KEY|AK""IA[0-9A-Z]{16}|/User""s/|/hom""e/"
if grep -rnE "$NON_MIT_PAT" "$ROOT" --exclude-dir=.git --exclude-dir=node_modules >/dev/null 2>&1; then
  echo "ERROR: Non-MIT license reference detected!" >&2
  grep -rnE "$NON_MIT_PAT" "$ROOT" --exclude-dir=.git --exclude-dir=node_modules >&2
  exit 1
fi
if grep -rniE "$CLEAN_ROOM_PAT" "$ROOT" --exclude-dir=.git --exclude-dir=node_modules >/dev/null 2>&1; then
  echo "ERROR: Clean-room / host-path / secret leakage detected!" >&2
  grep -rniE "$CLEAN_ROOM_PAT" "$ROOT" --exclude-dir=.git --exclude-dir=node_modules >&2
  exit 1
fi
echo "  [OK] MIT license and clean-room hygiene verified (0 forbidden matches)"

echo ""
echo "=== [1/9] JavaScript / TypeScript ESM Package (node --test + emitter + npm pack --dry-run) ==="
node --test "$ROOT/test/kairos_audit_sampler.test.mjs"
node "$ROOT/test/emit_conformance.mjs" > "$BUILD_DIR/js.json"
if command -v npm >/dev/null 2>&1; then
  (cd "$ROOT" && npm pack --dry-run --cache "$BUILD_DIR/npm-cache" 2>&1 | sed 's/^/  [npm] /')
fi

echo ""
echo "=== [2/9] Java 21 (javac --release 21 -Xlint:all -Werror) ==="
mkdir -p "$BUILD_DIR/java-classes"
"$JAVAC_BIN" --release 21 -Xlint:all -Werror -d "$BUILD_DIR/java-classes" \
  "$ROOT/java21/src/main/java/org/kairos/sampler/KairosAuditSampler.java" \
  "$ROOT/java21/src/test/java/org/kairos/sampler/KairosAuditSamplerTest.java"
"$JAVA_BIN" -cp "$BUILD_DIR/java-classes" org.kairos.sampler.KairosAuditSamplerTest > "$BUILD_DIR/java21.json"

echo ""
echo "=== [3/9] ISO C11 (${CC_BIN} -std=c11 -O2 -Wall -Wextra -Werror -fsanitize=address,undefined) ==="
"$CC_BIN" -std=c11 -O2 -Wall -Wextra -Werror -fsanitize=address,undefined \
  "$ROOT/c11/kairos_audit_sampler.c" -o "$BUILD_DIR/kairos_audit_sampler_c11"
"$BUILD_DIR/kairos_audit_sampler_c11" > "$BUILD_DIR/c11.json"

echo ""
echo "=== [4/9] C++20 (${CXX_BIN} -std=c++20 -O2 -Wall -Wextra -Werror -fsanitize=address,undefined) ==="
"$CXX_BIN" -std=c++20 -O2 -Wall -Wextra -Werror -fsanitize=address,undefined \
  "$ROOT/cpp20/kairos_audit_sampler.cpp" -o "$BUILD_DIR/kairos_audit_sampler_cpp20"
"$BUILD_DIR/kairos_audit_sampler_cpp20" > "$BUILD_DIR/cpp20.json"

echo ""
echo "=== [5/9] Go (go vet ./... + go test -race -count=1 ./... + go run ./cmd/emit) ==="
(cd "$ROOT/go" && go vet ./... && go test -race -count=1 ./...)
(cd "$ROOT/go" && go run ./cmd/emit) > "$BUILD_DIR/go.json"

echo ""
echo "=== [6/9] Rust (rustc --test -D warnings & rustc -O -D warnings) ==="
rustc --test -D warnings "$ROOT/rust/kairos_audit_sampler.rs" -o "$BUILD_DIR/kairos_audit_sampler_rs_test"
"$BUILD_DIR/kairos_audit_sampler_rs_test"
rustc -O -D warnings "$ROOT/rust/kairos_audit_sampler.rs" -o "$BUILD_DIR/kairos_audit_sampler_rs"
"$BUILD_DIR/kairos_audit_sampler_rs" > "$BUILD_DIR/rust.json"

echo ""
echo "=== [7/9] Python 3 (stdlib unittest + canonical JSON emitter) ==="
python3 -m unittest discover -s "$ROOT/python" -v
python3 "$ROOT/python/test_kairos_audit_sampler.py" --emit > "$BUILD_DIR/py.json"

echo ""
echo "=== [8/9] 7-Language Byte-for-Byte Canonical JSON Parity & Vector Validation ==="
for lang in java21 c11 cpp20 go rust py; do
  if ! diff -u "$BUILD_DIR/js.json" "$BUILD_DIR/${lang}.json"; then
    echo "ERROR: Parity mismatch between js and ${lang}!" >&2
    exit 1
  fi
  echo "  [OK] js.json == ${lang}.json (diff -u: 0 bytes)"
done

python3 -c '
import hashlib, json, sys
with open(sys.argv[1], "r", encoding="utf-8") as f:
    vectors = json.load(f)
with open(sys.argv[2], "rb") as f:
    raw = f.read()
actual = json.loads(raw.decode("utf-8"))
exp = vectors["expected_canonical_conformance_output"]
if list(actual.keys()) != list(exp.keys()):
    sys.stderr.write(f"Key order/set mismatch:\n  expected={list(exp.keys())}\n  actual={list(actual.keys())}\n")
    sys.exit(1)
for k, v in exp.items():
    av = actual[k]
    if type(av) is not type(v) or av != v:
        sys.stderr.write(
            f"Vector mismatch on {k}: expected={v!r} ({type(v).__name__}), "
            f"actual={av!r} ({type(av).__name__})\n"
        )
        sys.exit(1)
digest = hashlib.sha256(raw).hexdigest()
print(f"  [OK] Canonical JSON matches vectors/audit_sampler_vectors.json ({len(exp)}/{len(exp)} exact fields)")
print(f"  [OK] Canonical JSON SHA-256: {digest} ({len(raw)} bytes)")
' "$ROOT/vectors/audit_sampler_vectors.json" "$BUILD_DIR/js.json"

echo ""
echo "=== [9/9] Zero-Leftover Build Artifact Check ==="
LEFTOVERS="$(find "$ROOT" \( -name '__pycache__' -o -name '*.pyc' -o -name '*.class' -o -name '*.o' -o -name '*.tgz' \) -not -path '*/.git/*')"
if [ -n "$LEFTOVERS" ]; then
  echo "ERROR: Leftover build artifacts detected:" >&2
  echo "$LEFTOVERS" >&2
  exit 1
fi
echo "  [OK] Zero leftover build artifacts in repository tree"

echo ""
echo "KAIROS_AUDIT_SAMPLER_VERIFY_ALL=PASS (7/7 Languages: JS/TS + Java 21 + C11 + C++20 + Go + Rust + Python 3 100% byte-for-byte parity)"
