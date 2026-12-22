# Kairos Audit Sampler: Delimiter-Hardened Deterministic SHA-256 Spot-Audit Sampling

**Version:** `1.0.0` (`kairos-audit-sampler-v1`)
**License:** MIT (Clean-Room Open-Source Specification & 7-Language Reference Implementations)
**Canonical Conformance JSON SHA-256:** `23ea2b84b78f0bd8c46542aa550a39fa9062a5a5735fcae3e5dc43332c69d950` (`886` bytes, 7/7 languages)

---

## Abstract

Verifiable distributed compute networks, decentralized task markets, and optimistic verification protocols rely on probabilistic spot-audits to deter worker dishonesty at sub-linear verification cost. When multiple independent nodes (coordinators, workers, auditors, and dispute verifiers running heterogeneous stacks across JavaScript/TypeScript, Java, C, C++, Go, Rust, and Python) must independently agree on whether a given job is selected for audit, the selection predicate must be **deterministic**, **statistically uniform**, **domain-separated**, **preimage-injective**, and **immune to cross-runtime parsing differentials**.

This whitepaper specifies **`kairos-audit-sampler` v1.0.0**, a zero-dependency deterministic SHA-256 spot-audit sampler computing:

$$\mathrm{bucket}(r, g, j, w, e) = \mathrm{u64\_be}\!\Big(\mathrm{SHA\text{-}256}\big(\texttt{"kairos-audit-select-v2|"} \parallel \tilde{r} \parallel \texttt{"|"} \parallel \tilde{g} \parallel \texttt{"|"} \parallel \tilde{j} \parallel \texttt{"|"} \parallel \tilde{w} \parallel \texttt{"|"} \parallel e\big)[0..8]\Big) \bmod 10000$$

together with its companion NUL-delimited domain-separated hasher:

$$\mathrm{sha256DomainHex}(d, p) = \mathrm{hex}\!\Big(\mathrm{SHA\text{-}256}\big(\mathrm{utf8}(d) \parallel \texttt{0x00} \parallel p\big)\Big).$$

We present:
1. The complete formal specification and exact cross-language input normalization grammar.
2. An adversarial threat model covering selective grinding, pipe (`|`) delimiter injection, NUL/C0 control trim bypasses, and UTF-16 vs. UTF-8 length differentials.
3. A **Preimage Injectivity Proof** (Theorems 1 and 1b).
4. An **Exact Modulo Uniformity Proof** establishing $2^{64} \bmod 10000 = 1616$, exact Total Variation Distance $\mathrm{TVD}(P, U) \approx 7.345 \times 10^{-17} < 5.4 \times 10^{-16}$, and multi-sample distinguishing bounds (Theorem 2).
5. The **Post-Assignment Entropy Requirement** quantifying why `epochEntropy` must be committed after job assignment (Theorem 3).
6. A **7-Language Byte-for-Byte Conformance Proof** verified across JavaScript/TypeScript (ESM), Java 21, ISO C11, C++20, Go, Rust, and Python 3.

---

## 1. Formal Specification

### 1.1 Protocol Constants

| Constant | Value | Meaning |
| --- | --- | --- |
| `BPS_DENOMINATOR` | `10000` | 100.00% expressed in basis points; bucket codomain is $\{0, 1, \dots, 9999\}$. |
| `MAX_ID_UTF8_BYTES` | `128` | Maximum normalized UTF-8 byte length for `room`, `genesisId`, `jobId`, and `workerId`. |
| `AUDIT_SELECT_PREFIX` | `"kairos-audit-select-v2"` | Fixed ASCII version/domain prefix (`22` bytes). |
| ASCII Whitespace Set $\mathcal{W}_{\mathrm{ASCII}}$ | `0x20`, `0x09`, `0x0A`, `0x0B`, `0x0C`, `0x0D` | Exact 6-byte set: `SP`, `HT`, `LF`, `VT`, `FF`, `CR`. |

### 1.2 Strictly ASCII Whitespace Trimming

Define $\mathrm{trimAsciiWhitespace}(s)$ on any UTF-8 string $s$ as removing the longest leading and trailing sequences of bytes belonging strictly to:

$$\mathcal{W}_{\mathrm{ASCII}} = \{\texttt{0x20}, \texttt{0x09}, \texttt{0x0A}, \texttt{0x0B}, \texttt{0x0C}, \texttt{0x0D}\}.$$

Crucially, $\mathrm{trimAsciiWhitespace}$ **never** strips:
- NUL (`0x00`),
- C0 control bytes `0x01..0x08` or `0x0E..0x1F`,
- DEL (`0x7F`), or
- non-ASCII Unicode whitespace (`U+0085`, `U+00A0`, `U+1680`, `U+2000..U+200A`, `U+2028`, `U+2029`, `U+202F`, `U+205F`, `U+3000`, `U+FEFF`).

### 1.3 Identifier & Entropy Validation

Let $\Sigma_{\mathrm{UTF8}}^*$ denote valid UTF-8 byte sequences (represented as strings in high-level runtimes and explicit `(ptr, len)` byte spans in C11).

1. **`validateIdentifier(x, label)`** (applied to `room`, `genesisId`, `jobId`, `workerId`):
   - **Step 1 (Pre-Trim Delimiter & NUL Rejection):** Reject if the raw untrimmed input $x$ contains `0x7C` (`'|'`) or `0x00` (`'\0'`).
   - **Step 2 (ASCII Trim):** Compute $\tilde{x} = \mathrm{trimAsciiWhitespace}(x)$.
   - **Step 3 (Non-Empty Check):** Reject if $|\tilde{x}|_{\mathrm{UTF8}} = 0$.
   - **Step 4 (UTF-8 Byte Cap):** Reject if $|\tilde{x}|_{\mathrm{UTF8}} > 128$.
   - Return $\tilde{x}$.

2. **`validateEpochEntropy(e, label)`** (applied to `epochEntropy`):
   - Reject if $e$ contains `0x7C` (`'|'`) or `0x00` (`'\0'`).
   - Empty string `""` (`|e| = 0`) is **permitted**.
   - Whitespace is **not** trimmed, and **no** 128-byte cap is imposed (implementations stream `e` directly into SHA-256 without fixed-size stack buffers).
   - Return $e$ verbatim.

3. **`validateRateBps(k)`** (applied to `rateBps` and `defaultRateBps`):
   - Reject unless $k \in \mathbb{Z}$ and $0 \le k \le 10000$.

### 1.4 Deterministic Bucket & Audit Decision

Given validated normalized identifiers $(\tilde{r}, \tilde{g}, \tilde{j}, \tilde{w})$ and validated entropy $e$:

1. Stream the exact UTF-8 byte sequence into FIPS 180-4 SHA-256:
   $$M = \texttt{"kairos-audit-select-v2"} \parallel \texttt{0x7C} \parallel \tilde{r} \parallel \texttt{0x7C} \parallel \tilde{g} \parallel \texttt{0x7C} \parallel \tilde{j} \parallel \texttt{0x7C} \parallel \tilde{w} \parallel \texttt{0x7C} \parallel e$$
2. Let $D = \mathrm{SHA\text{-}256}(M) \in \{0, \dots, 255\}^{32}$.
3. Interpret the first 8 bytes as an unsigned 64-bit big-endian integer:
   $$X = \sum_{i=0}^{7} D[i] \cdot 2^{8(7 - i)} \in [0, 2^{64} - 1].$$
4. Compute the bucket:
   $$B = X \bmod 10000 \in \{0, 1, \dots, 9999\}.$$
5. For any validated rate $k \in \{0, \dots, 10000\}$, **`shouldAudit`** validates all 5 string arguments and $k$ first (even when $k = 0$ or $k = 10000$) and returns:
   $$\mathrm{shouldAudit}(r, g, j, w, e, k) \iff (B < k).$$
   - When $k = 0$: $B \ge 0 \implies \texttt{false}$ (0.00% audit probability).
   - When $k = 10000$: $B \le 9999 < 10000 \implies \texttt{true}$ (100.00% mandatory audit).

### 1.5 NUL-Delimited Domain-Separated SHA-256

Given `domain` $d$ and byte payload $p \in \{0, \dots, 255\}^*$ (UTF-8 encoded if supplied as a string):
- Reject if $|d|_{\mathrm{UTF8}} = 0$ or $\texttt{0x00} \in d$.
- Do **not** trim `domain`.
- Binary payloads $p$ **may** contain `0x00` bytes without ambiguity.
- Return lowercase 64-character hexadecimal encoding of:
  $$\mathrm{SHA\text{-}256}\big(\mathrm{utf8}(d) \parallel \texttt{0x00} \parallel p\big).$$

---

## 2. Adversarial Threat Model

We consider a Byzantine worker or colluding scheduler attempting to evade spot-audits or induce consensus disagreement across heterogeneous validator nodes.

### Threat 1: Selective Grinding
If a malicious worker can choose or influence `jobId`, `workerId`, or `epochEntropy` *after* observing all remaining inputs, the worker can iterate candidate identifiers offline at SHA-256 speed ($\sim 10^9$ hashes/sec on commodity GPUs) until $\mathrm{bucket} \ge k$, reducing its true audit probability to $0$.

**Mitigation:** Bind every tuple to `(room, genesisId, jobId, workerId, epochEntropy)` and enforce the **Post-Assignment Entropy Requirement** (Section 5).

### Threat 2: Pipe (`|`) Delimiter Injection (Cross-Field Boundary Smuggling)
Suppose an unhardened sampler concatenates fields with `|` without rejecting `|` inside fields. Then:
- `(jobId = "j1|w1", workerId = "x", epochEntropy = "e")` and
- `(jobId = "j1", workerId = "w1|x", epochEntropy = "e")`

produce the **exact same SHA-256 preimage**. Worse, an attacker controlling `jobId` could smuggle a fake `workerId` and chosen `epochEntropy` suffix inside `jobId` to collide with an already-known un-audited bucket.

**Mitigation:** Pre-trim rejection of `|` (`0x7C`) across all five fields (`room`, `genesisId`, `jobId`, `workerId`, `epochEntropy`).

### Threat 3: Pre-Trim NUL (`0x00`) & C0 Control Trim Bypasses
Standard library string trimmers diverge dangerously across languages:

| Language / Stdlib | Native Trim Method | Security Hazard |
| --- | --- | --- |
| Java | `String.trim()` | Strips **all** code units $\le \texttt{0x20}$, silently stripping `\0` (`0x00`) and C0 controls `0x01..0x08`, `0x0E..0x1F`. Thus `"\0job-1".trim()` and `"\u0001job-1".trim()` alias `"job-1"`. |
| Python 3 | `str.strip()` | Strips C0 control bytes `0x1C..0x1F` (FS, GS, RS, US) and Unicode spaces (`U+0085`, `U+00A0`, `U+3000`, etc.). |
| JavaScript / Go / Rust | `.trim()` / `strings.TrimSpace` | Strips Unicode whitespace (`U+00A0`, `U+3000`, `U+FEFF`, etc.). |
| Rust | `u8::is_ascii_whitespace()` | Omits vertical tab VT (`0x0B`), diverging from Java/Python/C/C++. |
| C / C++ | `isspace()` / `std::isspace()` | Locale-dependent behavior outside `"C"` locale; C-string `strlen()` silently truncates at embedded `\0`. |

An attacker can submit `"\0job-1"`, `"\x01job-1"`, `"\x1fjob-1"`, or `"\u3000job-1"` to create **aliasing or split-brain audit verdicts**: a Java node using `String.trim()` hashes `"job-1"` (`bucket = 8147`, un-audited at `800 bps`), while a Go/Rust node hashes `"\x1fjob-1"` (`bucket = 234`, audited at `800 bps`)!

**Mitigation:**
1. Scan full raw inputs (using explicit byte lengths in C11) to reject `|` and `\0` **prior** to trimming.
2. Implement the identical explicit 6-byte `trimAsciiWhitespace` (`0x20`, `0x09`, `0x0A`, `0x0B`, `0x0C`, `0x0D`) in all 7 languages.

### Threat 4: UTF-16 vs. UTF-8 Length Differentials
Java `String.length()` and JavaScript `str.length` count **UTF-16 code units**, whereas C11, C++20, Go, and Rust count **UTF-8 bytes**. Consider 33 four-byte emoji characters (`U+1F600`, `😀` repeated 33 times):
- UTF-16 length = `66` code units ($\le 128$ — mistakenly accepted by naive JVM/JS checks!),
- UTF-8 byte length = `132` bytes ($> 128$ — rejected by C/C++/Go/Rust!).

Conversely, 32 copies of `U+1F600` have UTF-8 byte length `128` (accepted by all 7 runtimes).

**Mitigation:** Measure identifier length strictly in **UTF-8 bytes** (`Buffer.byteLength(s, "utf8")`, `s.getBytes(UTF_8).length`, `len(s.encode("utf-8"))`, raw byte length in C/C++/Go/Rust).

---

## 3. Injectivity Proof

### Theorem 1 (Preimage Injectivity of `computeAuditBucket`)
Let $\mathcal{I} \subset \Sigma_{\mathrm{UTF8}}^*$ be the set of normalized valid identifiers:

$$\mathcal{I} = \big\{ x \in \Sigma_{\mathrm{UTF8}}^* \;\big|\; 1 \le |x|_{\mathrm{UTF8}} \le 128,\; \texttt{0x7C} \notin x,\; \texttt{0x00} \notin x,\; \mathrm{trimAsciiWhitespace}(x) = x \big\},$$

and let $\mathcal{E} \subset \Sigma_{\mathrm{UTF8}}^*$ be the set of valid `epochEntropy` strings:

$$\mathcal{E} = \big\{ e \in \Sigma_{\mathrm{UTF8}}^* \;\big|\; \texttt{0x7C} \notin e,\; \texttt{0x00} \notin e \big\}.$$

Define the preimage encoding map $\Phi : \mathcal{I}^4 \times \mathcal{E} \to \Sigma_{\mathrm{UTF8}}^*$ by:

$$\Phi(r, g, j, w, e) = P \parallel \texttt{0x7C} \parallel r \parallel \texttt{0x7C} \parallel g \parallel \texttt{0x7C} \parallel j \parallel \texttt{0x7C} \parallel w \parallel \texttt{0x7C} \parallel e$$

where $P = \texttt{"kairos-audit-select-v2"}$ (and $\texttt{0x7C} \notin P$). Then $\Phi$ is **strictly injective**.

**Proof.** Suppose $\Phi(r_1, g_1, j_1, w_1, e_1) = \Phi(r_2, g_2, j_2, w_2, e_2) = M$. Because the single byte `0x7C` (`|`) never occurs inside $P$, any element of $\mathcal{I}$, or any element of $\mathcal{E}$, `0x7C` appears in $M$ at **exactly** 5 byte indices $i_1 < i_2 < i_3 < i_4 < i_5$. Splitting $M$ at those 5 indices uniquely determines:
- $P = M[0..i_1)$,
- $r_1 = M[i_1+1..i_2) = r_2$,
- $g_1 = M[i_2+1..i_3) = g_2$,
- $j_1 = M[i_3+1..i_4) = j_2$,
- $w_1 = M[i_4+1..i_5) = w_2$,
- $e_1 = M[i_5+1..|M|) = e_2$.

Hence $(r_1, g_1, j_1, w_1, e_1) = (r_2, g_2, j_2, w_2, e_2)$. $\square$

*Corollary (Collision Resistance).* Under SHA-256 collision resistance, no probabilistic polynomial-time adversary can find two distinct valid tuples $(r_1, g_1, j_1, w_1, e_1) \ne (r_2, g_2, j_2, w_2, e_2)$ that produce the same 256-bit digest, and preimages produced by `computeAuditBucket` are disjoint from any protocol using a different prefix before the first `|`.

### Theorem 1b (Preimage Injectivity of `sha256DomainHex`)
Let $\mathcal{D} = \{ d \in \Sigma_{\mathrm{UTF8}}^+ \mid \texttt{0x00} \notin d \}$ and let $\mathcal{B} = \{0, \dots, 255\}^*$ be arbitrary binary payloads (which **may** contain `0x00` bytes). Define $\Psi : \mathcal{D} \times \mathcal{B} \to \mathcal{B}$ by $\Psi(d, p) = d \parallel \texttt{0x00} \parallel p$. Then $\Psi$ is **strictly injective**.

**Proof.** Suppose $\Psi(d_1, p_1) = \Psi(d_2, p_2) = M$. Since $\texttt{0x00} \notin d_1$ and $\texttt{0x00} \notin d_2$, the **first** occurrence of `0x00` in $M$ occurs at index $k = |d_1|_{\mathrm{UTF8}} = |d_2|_{\mathrm{UTF8}}$. Therefore $d_1 = M[0..k) = d_2$ and $p_1 = M[k+1..|M|) = p_2$. $\square$

---

## 4. Exact Modulo Uniformity Proof

### Theorem 2 (Exact TVD and Per-Bucket Bias of `u64_be % 10000`)
Let $N = 2^{64} = 18{,}446{,}744{,}073{,}709{,}551{,}616$ and $m = 10{,}000$. Let $X \sim \mathrm{Uniform}(\{0, 1, \dots, N - 1\})$ (modeling the first 64 bits of SHA-256 in the Random Oracle Model), and let $B = X \bmod m$ have distribution $P$ on $\{0, \dots, m - 1\}$. Let $U$ denote the ideal uniform distribution $U(b) = 1/m$. Then:

1. **Exact Euclidean Decomposition:**
   $$2^{64} = m \cdot q + r, \quad q = \left\lfloor \frac{2^{64}}{10000} \right\rfloor = 1{,}844{,}674{,}407{,}370{,}955, \quad r = 2^{64} \bmod 10000 = 1{,}616.$$

2. **Exact Bucket Probabilities:**
   $$P(B = b) = \begin{cases} \dfrac{q + 1}{2^{64}} & \text{for } 0 \le b \le 1615 \quad (1{,}616 \text{ buckets}), \\[8pt] \dfrac{q}{2^{64}} & \text{for } 1616 \le b \le 9999 \quad (8{,}384 \text{ buckets}). \end{cases}$$

3. **Exact Total Variation Distance (TVD):**
   $$\mathrm{TVD}(P, U) = \frac{1}{2} \sum_{b=0}^{m-1} \left| P(B = b) - \frac{1}{m} \right| = \frac{r(m - r)}{m \cdot 2^{64}} = \frac{1{,}616 \times 8{,}384}{10{,}000 \times 2^{64}} \approx 7.34468 \times 10^{-17} < 5.4 \times 10^{-16}.$$

4. **Worst-Case Audit Rate Error Across All $k \in \{0, \dots, 10000\}$:**
   $$\max_{0 \le k \le 10000} \left| \Pr[B < k] - \frac{k}{10000} \right| = \Pr[B < 1616] - \frac{1616}{10000} = \frac{r(m - r)}{m \cdot 2^{64}} \approx 7.34468 \times 10^{-17}.$$

5. **Relative Per-Bucket Deviation & Max-to-Min Ratio:**
   $$\max_{b} \frac{|P(b) - 1/m|}{1/m} = \frac{m - r}{2^{64}} = \frac{8{,}384}{2^{64}} \approx 4.54498 \times 10^{-16} < 5.4 \times 10^{-16},$$
   $$\frac{\max_b P(b)}{\min_b P(b)} - 1 = \frac{1}{q} \approx 5.42101 \times 10^{-16}.$$

**Proof.** For $0 \le b < r$:
$$P(b) - \frac{1}{m} = \frac{q + 1}{N} - \frac{1}{m} = \frac{m(q+1) - (mq+r)}{mN} = \frac{m - r}{mN} > 0.$$
For $r \le b < m$:
$$\frac{1}{m} - P(b) = \frac{1}{m} - \frac{q}{N} = \frac{(mq+r) - mq}{mN} = \frac{r}{mN} > 0.$$
Summing absolute differences:
$$\mathrm{TVD}(P, U) = \frac{1}{2}\!\left(r \cdot \frac{m-r}{mN} + (m-r) \cdot \frac{r}{mN}\right) = \frac{r(m-r)}{mN}.$$
Since $P(b) > 1/m$ strictly on $[0, r-1]$ and $P(b) < 1/m$ strictly on $[r, m-1]$, the cumulative error $\Pr[B < k] - k/m = \sum_{b=0}^{k-1}(P(b) - 1/m)$ is strictly increasing on $0 \le k \le r$ and strictly decreasing on $r \le k \le m$, attaining its unique maximum at $k = r = 1616$ with value $r(m-r)/(mN) = \mathrm{TVD}(P, U)$. Substituting $m = 10000$, $r = 1616$, $N = 2^{64}$ yields $\frac{13{,}548{,}544}{184{,}467{,}440{,}737{,}095{,}516{,}160{,}000} \approx 7.34468 \times 10^{-17}$. $\square$

### Practical Indistinguishability Bound
By the sub-additivity of Total Variation Distance over $Q$ independent samples:

$$\mathrm{TVD}(P^{\otimes Q}, U^{\otimes Q}) \le Q \cdot \mathrm{TVD}(P, U) \approx 7.345 \times 10^{-17} \cdot Q.$$

Even after $Q = 10^{12}$ audited jobs (one trillion jobs), the statistical distinguishing advantage of any unbounded adversary between `u64_be % 10000` and ideal rejection sampling is at most $7.35 \times 10^{-5}$, while `u64_be % 10000` avoids variable-iteration rejection loops, maintains constant single-SHA-256 cost, and is trivially verifiable across all 7 languages.

---

## 5. Post-Assignment Entropy Requirement

### Theorem 3 (Grinding Resistance Requires Post-Assignment Entropy)
Let a job assignment tuple $T = (\tilde{r}, \tilde{g}, \tilde{j}, \tilde{w})$ be fixed at time $t_{\mathrm{assign}}$, and let `epochEntropy` $e$ be sampled from a source with min-entropy $H_\infty(e \mid \mathcal{F}_{t_{\mathrm{assign}}})$ conditioned on all information available to the worker at $t_{\mathrm{assign}}$.

1. **Pre-Assignment Predictable Entropy (Insecure):** If $e$ is known to the worker before choosing $\tilde{j}$ or $\tilde{w}$, and the worker can make $G$ offline SHA-256 evaluations per candidate job before accepting/selecting one, the worker can find an un-audited identifier ($B \ge k$) with probability:
   $$1 - \left(\frac{k}{10000}\right)^G.$$
   At $k = 800$ (8% audit rate), just $G = 5$ tries yields $1 - 0.08^5 = 99.9997\%$ evasion.

2. **Post-Assignment Unpredictable Entropy (Secure):** If $T$ is cryptographically committed (e.g., signed assignment receipt or on-chain/log inclusion) **before** $e$ is revealed, and $e$ has conditional min-entropy $H_\infty(e \mid \mathcal{F}_{t_{\mathrm{assign}}}) \ge \lambda$ bits (e.g., $\lambda \ge 128$ from a future finalized block hash, threshold VRF beacon such as drand, or commit-reveal epoch seed), then in the Random Oracle Model an adversary making $q_H$ hash queries prior to $e$'s reveal guesses $e$ with probability at most $q_H \cdot 2^{-\lambda}$. Conditioned on not guessing $e$, the audit probability on $T$ is:
   $$\left| \Pr[\mathrm{shouldAudit}(T, e, k)] - \frac{k}{10000} \right| \le \mathrm{TVD}(P, U) + q_H \cdot 2^{-\lambda} \approx 7.345 \times 10^{-17} + q_H \cdot 2^{-\lambda}.$$

**Operational Guidance for Integrators:**
- **Always** commit `(room, genesisId, jobId, workerId)` and the worker's output digest *before* the randomness beacon pulse `epochEntropy` is finalized.
- **Never** derive `epochEntropy` solely from worker-controlled timestamps, nonces, or job payload fields.
- Empty `epochEntropy` (`""`) is accepted by the primitive for deterministic test harnesses and replay fixtures, **never** for production adversarial scheduling.

---

## 6. 7-Language Conformance Proof

All 7 zero-dependency implementations execute the identical conformance harness covering:
1. **FIPS 180-4 SHA-256 Known-Answer Tests** (`""`, `"abc"`, NIST two-block vector) + domain-hash empty parity + empty/NUL domain rejection + C/C++ `NULL`/0-len UBSan guards.
2. **Canonical Golden Sampling Vectors** (`8147`, `9400`, `356`), ASCII 6-byte whitespace trimming parity (`8147`), empty `epochEntropy` (`7214`), and 4096-byte streaming `epochEntropy` (`3974`).
3. **C0 & Unicode Whitespace Non-Aliasing** (`\x01` $\to$ `6270`, `\x1f` $\to$ `234`, `\u3000` $\to$ `6047`; none alias `8147`).
4. **UTF-8 Byte-Length Cap Parity** (32 emojis = 128 UTF-8 bytes $\to$ `6978`; 33 emojis = 132 UTF-8 bytes rejected; 129 ASCII bytes rejected).
5. **Rate Threshold & Boundary Verification** (`800 bps`, strict `<` at `356` vs `357`, `0 bps`, `10000 bps`, rejection of `-1` and `10001`, plus input validation preserved at `0` and `10000`).
6. **NUL-Delimited Domain Hashing** (`kairos-founder-lineage-v2`, `"kairos-r4-mainnet|peer-alpha-01"` $\to$ `cea95e4972e6084a...`; `"domain"`, `""` $\to$ `9e8180f661aa5bc6...`).
7. **10,000-Job Statistical Uniformity Check** (`job-0`..`job-9999`, `rateBps = 800`): exact count `780` (within binomial `[720, 880]`), exact bucket sum `50,144,436` (mean `5014.44` vs ideal `4999.5`), decile Pearson $\chi^2 = 11.378 < \chi^2_{0.99,9} = 21.666$.

Every language emits a single canonical minified JSON record verified with `diff -u` (`0` bytes difference across all 7 outputs) and exact type/value validation against `vectors/audit_sampler_vectors.json`:

- **Canonical JSON Byte Length:** `886` bytes
- **Canonical JSON SHA-256:** `23ea2b84b78f0bd8c46542aa550a39fa9062a5a5735fcae3e5dc43332c69d950`
- **Verified Languages (7/7):** JavaScript/TypeScript (Node ESM), Java 21, ISO C11 (ASan+UBSan), C++20 (ASan+UBSan), Go (`-race`), Rust (`-D warnings`), Python 3.
