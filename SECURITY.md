# Security Policy

## Supported Versions

| Version | Supported |
| ------- | --------- |
| `1.x`   | Yes       |

## Security Properties & Scope

`kairos-audit-sampler` is designed for adversarial distributed compute, verification, and consensus environments where participants may attempt to evade or bias probabilistic spot-audits. Its core security invariants are:

1. **Preimage Injectivity**: All identifier fields (`room`, `genesisId`, `jobId`, `workerId`) and `epochEntropy` strictly reject `|` (`0x7C`) and NUL (`0x00`) bytes prior to trimming, eliminating cross-field delimiter injection.
2. **NUL & C0 Trim Hardening**: Only the 6 ASCII whitespace bytes (`0x20`, `0x09`, `0x0A`, `0x0B`, `0x0C`, `0x0D`) are trimmed from identifiers. NUL (`0x00`), C0 controls (`0x01..0x08`, `0x0E..0x1F`), and non-ASCII Unicode spaces (`U+00A0`, `U+3000`, etc.) are never silently stripped to alias canonical IDs.
3. **Cross-Language UTF-8 Length Parity**: All 7 implementations enforce the `128`-byte identifier cap strictly on UTF-8 byte length rather than UTF-16 code units, preventing split-brain acceptance between JVM/JS and C/C++/Go/Rust nodes.
4. **Domain-Separated Hashing**: `sha256DomainHex` enforces non-empty NUL-free domain labels separated from arbitrary payloads by an explicit `0x00` byte.
5. **Unbounded Streaming Entropy**: All ports stream the preimage into SHA-256 without fixed stack buffers, preventing truncation or stack overflow on large `epochEntropy` values.

### Integrator Responsibility: Post-Assignment Entropy

Deterministic audit selection prevents selective grinding **only** when `epochEntropy` is unpredictable at the moment `(room, genesisId, jobId, workerId)` is committed (for example, a future finality block hash, threshold VRF beacon, or commit-reveal epoch seed). See `WHITEPAPER.md` Section 5 for the formal requirement and proof.

## Reporting a Vulnerability

Please report suspected vulnerabilities responsibly via GitHub Security Advisories at:

https://github.com/daster79/kairos-audit-sampler/security/advisories/new

Please include:
- A minimal proof-of-concept input or cross-language divergence test case.
- The affected language port(s) and toolchain versions.
- Expected vs. observed behavior.

We aim to acknowledge reports within 48 hours and provide a coordinated fix and regression vector across all 7 language ports.
