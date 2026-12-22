# Tests & Conformance Findings

**Package:** `kairos-audit-sampler` `v1.0.0` (`kairos-audit-sampler-v1`)
**Canonical Conformance JSON SHA-256:** `23ea2b84b78f0bd8c46542aa550a39fa9062a5a5735fcae3e5dc43332c69d950` (`886` bytes)
**Parity Status:** **7/7 Languages PASS** (`diff -u` = `0` bytes across all pairs, `29/29` exact vector fields)

---

## 1. 7-Language Verification Matrix

All 7 zero-dependency implementations are verified in one command via `bash scripts/verify_all.sh`:

| Gate | Implementation | Compiler / Runtime Command | Result |
| --- | --- | --- | --- |
| `[0/9]` | Clean-Room & MIT Hygiene | Regex audit for non-MIT licenses, host paths, and secret patterns | PASS (`0` matches) |
| `[1/9]` | JavaScript / TypeScript (ESM) | `node --test test/kairos_audit_sampler.test.mjs` + `emit_conformance.mjs` + `npm pack --dry-run` | PASS (8/8 tests) |
| `[2/9]` | Java 21 | `javac --release 21 -Xlint:all -Werror` + `KairosAuditSamplerTest` | PASS (0 warnings) |
| `[3/9]` | ISO C11 | `cc -std=c11 -O2 -Wall -Wextra -Werror -fsanitize=address,undefined` | PASS (ASan+UBSan clean) |
| `[4/9]` | C++20 | `c++ -std=c++20 -O2 -Wall -Wextra -Werror -fsanitize=address,undefined` | PASS (ASan+UBSan clean) |
| `[5/9]` | Go | `go vet ./... && go test -race -count=1 ./... && go run ./cmd/emit` | PASS (race-clean) |
| `[6/9]` | Rust | `rustc --test -D warnings` + `rustc -O -D warnings` (0 crates) | PASS (2/2 tests, 0 warnings) |
| `[7/9]` | Python 3 | `PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s python -v` + `--emit` | PASS (5/5 tests) |
| `[8/9]` | Cross-Language Parity | `diff -u` across all 7 JSON outputs + exact 29-field vector & type validation | PASS (`0` bytes diff) |
| `[9/9]` | Artifact Cleanliness | Repository tree scan for `.pyc`, `__pycache__`, `.class`, `.o`, `.tgz` | PASS (`0` leftovers) |

In addition, `.github/workflows/ci.yml` executes an isolated npm tarball installation (`npm pack` into a temporary staging directory) and runs `npx tsc --strict --noEmit --target ES2022 --module NodeNext --moduleResolution NodeNext --types node check.ts && node check.ts` to verify the published package's TypeScript `.d.ts` declarations end-to-end.

---

## 2. Canonical Vector & Adversarial Edge-Guard Coverage

Every language implementation enforces and emits exact verification results for all 29 canonical fields in `vectors/audit_sampler_vectors.json`:

1. **FIPS 180-4 SHA-256 Known-Answer Tests (`sha256_kat_ok = true`):**
   - `SHA-256("") = e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`
   - `SHA-256("abc") = ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad`
   - `SHA-256("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq") = 248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1`
   - C11 & C++20 `sha256_update(NULL/nullptr, 0)` (and C++20 `update(nullptr, 16)`) verified under UBSan.
2. **Golden Deterministic Sampling Vectors:**
   - `bucket_golden_8147 = 8147` (`epoch-2026-block-26581`, `u64_be = 5286315349197488147`)
   - `bucket_epoch42_9400 = 9400` (`epoch-42`, `u64_be = 10045673992796079400`)
   - `bucket_trigger_356 = 356` (`epoch-2026-block-2`, `u64_be = 4400052282175750356`)
   - `bucket_ascii_trimmed = 8147` (all 6 ASCII whitespace bytes `SP`, `HT`, `LF`, `VT`, `FF`, `CR` trimmed symmetrically)
   - `bucket_empty_entropy = 7214` (empty `epochEntropy = ""` explicitly permitted)
   - `bucket_streaming_4096 = 3974` (4,096-byte `epochEntropy` streamed without fixed stack buffer cap)
3. **NUL-Delimited Domain-Separated SHA-256:**
   - `founder_lineage_prefix = "cea95e4972e6084a"` (`sha256DomainHex("kairos-founder-lineage-v2", "kairos-r4-mainnet|peer-alpha-01")`)
   - `domain_empty_prefix = "9e8180f661aa5bc6"` (`sha256DomainHex("domain", "") == sha256DomainHex("domain", b"")`)
   - Boundary separation verified: `sha256DomainHex("a", "bc") != sha256DomainHex("ab", "c")`.
   - Empty domain `""` and NUL-containing domain `"bad\0dom"` rejected across all 7 ports.
4. **Rate Threshold & Strict `<` Boundary Checks:**
   - At `800 bps`: golden (`8147`) $\to$ `false`, epoch42 (`9400`) $\to$ `false`, trigger (`356`) $\to$ `true`.
   - Exact boundary on bucket `356`: `rateBps = 356` $\to$ `false`, `rateBps = 357` $\to$ `true`.
   - Extremes: `rateBps = 0` $\to$ `false`, `rateBps = 10000` $\to$ `true` (while still rejecting invalid `|`/`\0` identifiers).
   - Out-of-range rates `-1` and `10001` (plus non-integers / `NaN` / `Infinity` in JS and `bool` in Python) rejected.
5. **Adversarial Input Hardening:**
   - `pipe_rejected = true`: `|` rejected in all 5 fields (`room`, `genesisId`, `jobId`, `workerId`, `epochEntropy`) and inside whitespace (`" | "`).
   - `nul_rejected = true`: `\0` rejected pre-trim at leading (`"\0job"`), trailing (`"job\0"`), wrapped (`"\0job\0"`), space-padded (`"  \0job  "`), `epochEntropy` (`"ep\0inject"`), and `domain` (`"bad\0dom"`).
   - `c0_trim_bypass_rejected = true`: C0 `0x01` (`bucket = 6270`), C0 `0x1F` (`bucket = 234`), and Unicode ideographic space `U+3000` (`bucket = 6047`) are preserved verbatim and never alias `8147`.
   - `utf8_129_byte_rejected = true`: 128 ASCII bytes (with padding trimmed) and 32 4-byte emojis (128 UTF-8 bytes, `bucket = 6978`) are accepted; 129 ASCII bytes, 33 4-byte emojis (132 UTF-8 bytes despite only 66 UTF-16 code units), and ASCII-whitespace-only identifiers are rejected.

---

## 3. 10,000-Job Statistical Uniformity Findings

Running `job-0` through `job-9999` under `room = "kairos-r4-mainnet"`, `genesisId = "kairos-genesis-2026-v1"`, `workerId = "peer-alpha-01"`, `epochEntropy = "epoch-sample-test"`, `rateBps = 800`:

| Metric | Observed Value | Ideal / Theoretical Expectation | Status |
| --- | --- | --- | --- |
| Audited at `800 bps` | `780` (`7.80%`) | `800` ($\sigma = 27.13$, $z = -0.74$, gate `[720, 880]`) | PASS |
| Bucket Sum | `50,144,436` | `49,995,000` (mean `5014.44` vs `4999.50`) | PASS |
| Min / Max Bucket | `1` / `9999` | `[0, 9999]` | PASS |
| Decile Counts (`[0..999]` .. `[9000..9999]`) | `[972, 1029, 960, 971, 990, 1043, 1063, 1012, 995, 965]` | `1000` each | PASS |
| Decile Pearson $\chi^2$ ($\mathrm{df} = 9$) | `11.378` ($p \approx 0.25$) | Critical $\chi^2_{0.99,9} = 21.666$ | PASS |
| Exact Modulo TVD (`2^64 mod 10000 = 1616`) | `7.345e-17` | `< 5.4e-16` | PROVED |

---

## 4. Cross-Language Pitfalls Eliminated During Design

| ID | Affected Languages | Root Cause | Hardened Mitigation |
| --- | --- | --- | --- |
| **P-01** | Java | `String.trim()` strips all characters `<= 0x20`, silently stripping `\0` and C0 controls `0x01..0x08`, `0x0E..0x1F` | Explicit 6-byte `trimAsciiWhitespace` + pre-trim `|`/`\0` scan |
| **P-02** | Python 3 | `str.strip()` strips C0 controls `0x1C..0x1F` and Unicode spaces (`U+00A0`, `U+3000`) | Explicit `value.strip(" \t\n\r\f\v")` |
| **P-03** | Rust | `u8::is_ascii_whitespace()` omits vertical tab VT (`0x0B`), diverging from the other 6 runtimes | Explicit `matches!(b, 0x20 \| 0x09 \| 0x0a \| 0x0b \| 0x0c \| 0x0d)` |
| **P-04** | JavaScript / Go | `String.prototype.trim()` and `strings.TrimSpace()` strip Unicode whitespace (`U+3000`, `U+00A0`, `U+FEFF`) | Explicit 6-byte ASCII whitespace loop in both JS and Go |
| **P-05** | ISO C11 / C++20 | `isspace()` is locale-dependent; C-string `strlen()` stops at embedded `\0`; fixed stack buffers truncate long `epochEntropy`; `memcpy(dst, NULL, 0)` triggers UBSan | Explicit byte-length spans, locale-free 6-byte check, streaming `Sha256`, and `len == 0 \|\| data == NULL` guards verified under ASan+UBSan |
| **P-06** | Java / JavaScript | `.length()` counts UTF-16 code units instead of UTF-8 bytes (33 emojis = 66 UTF-16 units vs 132 UTF-8 bytes) | Enforce `MAX_ID_UTF8_BYTES = 128` via UTF-8 byte length across all 7 runtimes |
