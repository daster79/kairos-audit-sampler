# kairos-audit-sampler

[![CI](https://github.com/daster79/kairos-audit-sampler/actions/workflows/ci.yml/badge.svg)](https://github.com/daster79/kairos-audit-sampler/actions/workflows/ci.yml)
[![npm](https://img.shields.io/npm/v/kairos-audit-sampler)](https://www.npmjs.com/package/kairos-audit-sampler)
[![Release v1.0.0](https://img.shields.io/badge/release-v1.0.0-blue)](https://github.com/daster79/kairos-audit-sampler/releases/tag/v1.0.0)
[![Go Reference](https://pkg.go.dev/badge/github.com/daster79/kairos-audit-sampler/go.svg)](https://pkg.go.dev/github.com/daster79/kairos-audit-sampler/go)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](./LICENSE)

**Delimiter-Hardened Deterministic SHA-256 Spot-Audit Sampler & NUL-Delimited Domain Hasher (v1.0.0, MIT)**

- **npm package (Node.js / TypeScript ESM + `.d.ts`):** https://www.npmjs.com/package/kairos-audit-sampler (`npm install kairos-audit-sampler`)
- **GitHub release & `SHA256SUMS.txt`:** https://github.com/daster79/kairos-audit-sampler/releases/tag/v1.0.0
- **Go module (`go/v1.0.0`):** `go get github.com/daster79/kairos-audit-sampler/go@v1.0.0`
- **Formal whitepaper & proofs:** [`WHITEPAPER.md`](./WHITEPAPER.md) | **Tests & findings:** [`TESTS_AND_FINDINGS.md`](./TESTS_AND_FINDINGS.md)

Zero external runtime dependencies across **7 bit-for-bit identical implementations**:
JavaScript/TypeScript (ESM, Node 20+), Java 21, ISO C11, C++20, Go, Rust, and Python 3.

```text
bucket = u64_be(SHA-256("kairos-audit-select-v2|" + room + "|" + genesisId + "|" + jobId + "|" + workerId + "|" + epochEntropy)[0..8]) % 10000
shouldAudit = (bucket < rateBps)   // rateBps in [0..10000]
domainHash = hex(SHA-256(utf8(domain) || 0x00 || payload))
```

## Security Properties

- **Preimage Injectivity:** Pre-trim rejection of `|` (`0x7C`) and NUL (`0x00`) across all five fields (`room`, `genesisId`, `jobId`, `workerId`, `epochEntropy`) eliminates cross-field boundary injection.
- **Exact Modulo Uniformity (`< 5.4e-16` TVD):** Because $2^{64} \bmod 10000 = 1616$, the exact Total Variation Distance from ideal uniform over `[0, 9999]` is $\frac{1616 \times 8384}{10000 \times 2^{64}} \approx 7.345 \times 10^{-17}$ (and relative per-bucket deviation $\le 4.545 \times 10^{-16}$).
- **NUL & C0 Control Trim Hardening:** Custom 6-byte `trimAsciiWhitespace` (`0x20`, `0x09`, `0x0A`, `0x0B`, `0x0C`, `0x0D`) never strips `\0`, C0 controls (`0x01..0x08`, `0x0E..0x1F`), or Unicode whitespace (`U+00A0`, `U+3000`), preventing Java `String.trim()`, Python `str.strip()`, and Unicode-trimmer aliasing bugs.
- **Cross-Language UTF-8 Byte Cap:** Enforces the `128`-byte identifier cap strictly in UTF-8 bytes across all 7 runtimes (accepting 32 4-byte emojis = 128 bytes; rejecting 33 = 132 bytes), preventing UTF-16 vs. UTF-8 split-brain differentials.
- **Unbounded Streaming `epochEntropy`:** Accepts empty `""` and arbitrarily long beacon/VRF entropy strings via streaming SHA-256 with no fixed stack buffer cap.
- **NUL-Delimited Domain Hashing:** `sha256DomainHex(domain, payload)` enforces non-empty NUL-free domains separated from arbitrary UTF-8 or binary payloads by an explicit `0x00` byte.

> **Operational Requirement:** To prevent selective grinding, `epochEntropy` **must** be committed *after* `(room, genesisId, jobId, workerId)` is assigned (e.g., future finalized block hash, threshold VRF beacon, or commit-reveal seed). See [`WHITEPAPER.md`](./WHITEPAPER.md) Section 5.

---

## Quick Start (JavaScript / TypeScript ESM)

```bash
npm install kairos-audit-sampler
```

```ts
import {
  AUDIT_SELECT_PREFIX,
  BPS_DENOMINATOR,
  MAX_ID_UTF8_BYTES,
  computeAuditBucket,
  createAuditSampler,
  sha256DomainHex,
  shouldAudit,
  validateEpochEntropy,
  validateIdentifier,
} from "kairos-audit-sampler";

// Stateless API
const bucket = computeAuditBucket(
  "kairos-r4-mainnet",
  "kairos-genesis-2026-v1",
  "job-deterministic-001",
  "peer-alpha-01",
  "epoch-2026-block-26581",
); // => 8147

const audit = shouldAudit(
  "kairos-r4-mainnet",
  "kairos-genesis-2026-v1",
  "job-deterministic-001",
  "peer-alpha-01",
  "epoch-2026-block-2",
  800,
); // => true (bucket 356 < 800 bps)

// Immutable room/genesis-bound sampler
const sampler = createAuditSampler({
  room: "kairos-r4-mainnet",
  genesisId: "kairos-genesis-2026-v1",
  defaultRateBps: 800,
});

const decision = sampler.evaluate("job-deterministic-001", "peer-alpha-01", "epoch-2026-block-2");
// => { room, genesisId, jobId, workerId, epochEntropy, bucket: 356, rateBps: 800, audit: true }

// NUL-delimited domain-separated SHA-256
const lineage = sha256DomainHex("kairos-founder-lineage-v2", "kairos-r4-mainnet|peer-alpha-01");
// => "cea95e4972e6084acf69912e7a1c3b4f6e56085098959c6098b654bad110b07c"
```

---

## Exported JavaScript / TypeScript API

| Export | Description |
| --- | --- |
| `BPS_DENOMINATOR` | `10000` (100.00% in basis points) |
| `MAX_ID_UTF8_BYTES` | `128` (maximum normalized identifier UTF-8 byte length) |
| `AUDIT_SELECT_PREFIX` | `"kairos-audit-select-v2"` |
| `trimAsciiWhitespace(value)` | Strips strictly `{SP, HT, LF, VT, FF, CR}`, preserving NUL, C0 controls, and Unicode whitespace |
| `validateIdentifier(value, label?)` | Pre-trim `|`/`\0` rejection, ASCII trim, non-empty check, `<= 128` UTF-8 bytes |
| `validateEpochEntropy(value, label?)` | Allows `""` and arbitrary lengths without trimming; rejects `|` and `\0` |
| `sha256DomainHex(domain, payload)` | Lowercase hex `SHA-256(utf8(domain) \|\| 0x00 \|\| bytes(payload))` |
| `computeAuditBucket(room, genesisId, jobId, workerId, epochEntropy)` | Deterministic bucket in `[0, 9999]` |
| `shouldAudit(room, genesisId, jobId, workerId, epochEntropy, rateBps)` | Validates all inputs and returns `bucket < rateBps` for integer `rateBps` in `[0, 10000]` |
| `createAuditSampler({ room, genesisId, defaultRateBps? })` | Frozen room- and genesis-bound sampler with `.bucket()`, `.shouldAudit()`, `.evaluate()`, `.domainHash()` |

---

## Golden Conformance Vectors

All 7 language implementations match `vectors/audit_sampler_vectors.json` byte-for-byte:

| Vector | Input (`epochEntropy` / override) | Expected Output |
| --- | --- | --- |
| `canonical_golden_8147` | `epoch-2026-block-26581` | `bucket = 8147`, `shouldAudit@800 = false` |
| `secondary_epoch_42` | `epoch-42` | `bucket = 9400`, `shouldAudit@800 = false` |
| `positive_audit_trigger` | `epoch-2026-block-2` | `bucket = 356`, `shouldAudit@800 = true` |
| `empty_epoch_entropy` | `""` | `bucket = 7214`, `shouldAudit@800 = false` |
| `c0_soh_non_aliasing` | `jobId = "\x01job-deterministic-001"` | `bucket = 6270` (`!= 8147`) |
| `c0_us_non_aliasing` | `jobId = "\x1fjob-deterministic-001"` | `bucket = 234` (`!= 8147`) |
| `unicode_space_non_aliasing` | `jobId = "\u3000job-deterministic-001"` | `bucket = 6047` (`!= 8147`) |
| `utf8_128_byte_emoji_exact` | `jobId = "😀" * 32`, `epoch-utf8-128` | `bucket = 6978` (33 emojis rejected) |
| `streaming_4096_entropy` | `"e" * 4096` | `bucket = 3974` |
| `founder_lineage_alpha` | `sha256DomainHex("kairos-founder-lineage-v2", "kairos-r4-mainnet\|peer-alpha-01")` | `cea95e4972e6084a...` |
| `uniformity_10k` | `job-0`..`job-9999`, `epoch-sample-test`, `800 bps` | `audited = 780`, `bucketSum = 50144436`, $\chi^2 = 11.378$ |

**Canonical 7-Language Conformance JSON SHA-256:**
`23ea2b84b78f0bd8c46542aa550a39fa9062a5a5735fcae3e5dc43332c69d950` (`886` bytes)

---

## Repository Layout & Multi-Language Ports

| Language | Path | Toolchain / Verification Flags |
| --- | --- | --- |
| **JavaScript / TypeScript (ESM)** | [`src/index.mjs`](./src/index.mjs), [`src/index.d.ts`](./src/index.d.ts), [`test/`](./test/) | Node 20+ (`node --test`), `tsc --strict` in CI |
| **Java 21** | [`java21/src/main/java/org/kairos/sampler/KairosAuditSampler.java`](./java21/src/main/java/org/kairos/sampler/KairosAuditSampler.java) | `javac --release 21 -Xlint:all -Werror`, zero external JARs |
| **ISO C11** | [`c11/kairos_audit_sampler.c`](./c11/kairos_audit_sampler.c) | `cc -std=c11 -O2 -Wall -Wextra -Werror -fsanitize=address,undefined` |
| **C++20** | [`cpp20/kairos_audit_sampler.cpp`](./cpp20/kairos_audit_sampler.cpp) | `c++ -std=c++20 -O2 -Wall -Wextra -Werror -fsanitize=address,undefined` |
| **Go** | [`go/sampler.go`](./go/sampler.go), [`go/sampler_test.go`](./go/sampler_test.go), [`go/cmd/emit/main.go`](./go/cmd/emit/main.go) | `go vet ./... && go test -race -count=1 ./...` |
| **Rust** | [`rust/kairos_audit_sampler.rs`](./rust/kairos_audit_sampler.rs) | `rustc --test -D warnings` & `rustc -O -D warnings` (0 crates) |
| **Python 3** | [`python/kairos_audit_sampler.py`](./python/kairos_audit_sampler.py), [`python/test_kairos_audit_sampler.py`](./python/test_kairos_audit_sampler.py) | stdlib `unittest` + JSON emitter |
| **Vectors & Docs** | [`vectors/audit_sampler_vectors.json`](./vectors/audit_sampler_vectors.json), [`WHITEPAPER.md`](./WHITEPAPER.md), [`TESTS_AND_FINDINGS.md`](./TESTS_AND_FINDINGS.md) | 29/29 exact schema & vector fields |

---

## Running Full 7-Language Verification

```bash
bash scripts/verify_all.sh
# or:
make verify
```

This runs MIT clean-room hygiene checks, compiles and tests all 7 languages into an ephemeral temporary directory (leaving zero build artifacts in the workspace), verifies `0`-byte `diff -u` parity across all 7 canonical JSON outputs, validates all 29 fields against `vectors/audit_sampler_vectors.json`, and runs `npm pack --dry-run`.

---

## License

MIT License — see [`LICENSE`](./LICENSE) and [`NOTICE`](./NOTICE).
