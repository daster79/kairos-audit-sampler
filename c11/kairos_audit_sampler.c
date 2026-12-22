/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 Kairos Audit Sampler Contributors
 *
 * kairos_audit_sampler.c — Standalone Zero-Dependency ISO C11 Delimiter-Hardened
 * Deterministic SHA-256 Spot-Audit Sampler & Conformance Suite.
 *
 * Properties:
 *   - Pure ISO C11 streaming FIPS 180-4 SHA-256 (zero fixed stack cap on epochEntropy).
 *   - Explicit byte-length APIs scanning full input spans for pre-trim '|' and NUL bytes.
 *   - Explicit 6-byte ASCII whitespace trimmer (SP, HT, LF, VT, FF, CR), never locale-dependent
 *     and never stripping NUL, C0 controls (0x01..0x08 / 0x0E..0x1F), or Unicode whitespace.
 *   - ASan + UBSan clean (-std=c11 -O2 -Wall -Wextra -Werror -fsanitize=address,undefined).
 *
 * Bit-for-bit identical canonical JSON output with JavaScript/TypeScript, Java 21,
 * C++20, Go, Rust, and Python 3.
 */

#include <inttypes.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define KAIROS_BPS_DENOMINATOR      10000
#define KAIROS_MAX_ID_UTF8_BYTES    128u
#define KAIROS_AUDIT_SELECT_PREFIX  "kairos-audit-select-v2"

static void must(bool cond, const char *msg) {
    if (!cond) {
        fprintf(stderr, "ASSERTION FAILED: %s\n", msg);
        abort();
    }
}

/* -------------------------------------------------------------------------
 * Zero-Dependency Streaming FIPS 180-4 SHA-256
 * ------------------------------------------------------------------------- */
static const uint32_t kSha256K[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u,
};

typedef struct {
    uint32_t state[8];
    uint8_t buf[64];
    size_t buf_len;
    uint64_t total_len;
} Sha256Ctx;

static inline uint32_t rotr32(uint32_t x, unsigned int n) {
    return (x >> n) | (x << (32u - n));
}

static void sha256_init(Sha256Ctx *ctx) {
    memset(ctx, 0, sizeof(*ctx));
    ctx->state[0] = 0x6a09e667u;
    ctx->state[1] = 0xbb67ae85u;
    ctx->state[2] = 0x3c6ef372u;
    ctx->state[3] = 0xa54ff53au;
    ctx->state[4] = 0x510e527fu;
    ctx->state[5] = 0x9b05688cu;
    ctx->state[6] = 0x1f83d9abu;
    ctx->state[7] = 0x5be0cd19u;
}

static void sha256_compress(Sha256Ctx *ctx, const uint8_t block[64]) {
    uint32_t w[64] = {0};
    for (size_t i = 0; i < 16; ++i) {
        size_t off = i * 4;
        w[i] = ((uint32_t)block[off + 0] << 24) |
               ((uint32_t)block[off + 1] << 16) |
               ((uint32_t)block[off + 2] << 8)  |
               ((uint32_t)block[off + 3]);
    }
    for (size_t i = 16; i < 64; ++i) {
        uint32_t s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint32_t a = ctx->state[0], b = ctx->state[1], c = ctx->state[2], d = ctx->state[3];
    uint32_t e = ctx->state[4], f = ctx->state[5], g = ctx->state[6], h = ctx->state[7];
    for (size_t i = 0; i < 64; ++i) {
        uint32_t s1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t temp1 = h + s1 + ch + kSha256K[i] + w[i];
        uint32_t s0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t temp2 = s0 + maj;
        h = g; g = f; f = e; e = d + temp1;
        d = c; c = b; b = a; a = temp1 + temp2;
    }
    ctx->state[0] += a; ctx->state[1] += b; ctx->state[2] += c; ctx->state[3] += d;
    ctx->state[4] += e; ctx->state[5] += f; ctx->state[6] += g; ctx->state[7] += h;
}

static void sha256_update(Sha256Ctx *ctx, const uint8_t *data, size_t len) {
    if (len == 0 || data == NULL) {
        return;
    }
    ctx->total_len += (uint64_t)len;
    size_t off = 0;
    if (ctx->buf_len > 0) {
        size_t space = 64u - ctx->buf_len;
        size_t take = (space < len) ? space : len;
        memcpy(ctx->buf + ctx->buf_len, data, take);
        ctx->buf_len += take;
        off += take;
        if (ctx->buf_len == 64u) {
            sha256_compress(ctx, ctx->buf);
            ctx->buf_len = 0;
        }
    }
    while (len - off >= 64u) {
        sha256_compress(ctx, data + off);
        off += 64u;
    }
    if (off < len) {
        size_t rem = len - off;
        memcpy(ctx->buf, data + off, rem);
        ctx->buf_len = rem;
    }
}

static void sha256_final(Sha256Ctx *ctx, uint8_t out[32]) {
    uint64_t bit_len = ctx->total_len * 8ULL;
    ctx->buf[ctx->buf_len++] = 0x80u;
    if (ctx->buf_len > 56u) {
        memset(ctx->buf + ctx->buf_len, 0, 64u - ctx->buf_len);
        sha256_compress(ctx, ctx->buf);
        ctx->buf_len = 0;
    }
    memset(ctx->buf + ctx->buf_len, 0, 56u - ctx->buf_len);
    for (int i = 0; i < 8; ++i) {
        ctx->buf[56 + i] = (uint8_t)((bit_len >> (56 - 8 * i)) & 0xffu);
    }
    sha256_compress(ctx, ctx->buf);
    for (size_t i = 0; i < 8; ++i) {
        out[i * 4 + 0] = (uint8_t)((ctx->state[i] >> 24) & 0xffu);
        out[i * 4 + 1] = (uint8_t)((ctx->state[i] >> 16) & 0xffu);
        out[i * 4 + 2] = (uint8_t)((ctx->state[i] >> 8) & 0xffu);
        out[i * 4 + 3] = (uint8_t)(ctx->state[i] & 0xffu);
    }
}

static void hex_encode_32(const uint8_t digest[32], char out[65]) {
    static const char kHex[] = "0123456789abcdef";
    for (size_t i = 0; i < 32; ++i) {
        out[i * 2 + 0] = kHex[(digest[i] >> 4) & 0x0fu];
        out[i * 2 + 1] = kHex[digest[i] & 0x0fu];
    }
    out[64] = '\0';
}

static void sha256_bytes_hex(const uint8_t *data, size_t len, char out[65]) {
    Sha256Ctx ctx;
    uint8_t digest[32] = {0};
    sha256_init(&ctx);
    sha256_update(&ctx, data, len);
    sha256_final(&ctx, digest);
    hex_encode_32(digest, out);
}

/* -------------------------------------------------------------------------
 * Delimiter-Hardened Validation, Domain Hashing & Streaming Audit Sampler
 * ------------------------------------------------------------------------- */
typedef struct {
    const char *ptr;
    size_t len;
} ByteSpan;

static inline bool is_ascii_whitespace(uint8_t b) {
    return b == 0x20u || b == 0x09u || b == 0x0au || b == 0x0bu || b == 0x0cu || b == 0x0du;
}

static ByteSpan trim_ascii_whitespace(const char *data, size_t len) {
    ByteSpan span = {data, len};
    if (data == NULL || len == 0) {
        span.len = 0;
        return span;
    }
    size_t start = 0;
    size_t end = len;
    while (start < end && is_ascii_whitespace((uint8_t)data[start])) {
        start++;
    }
    while (end > start && is_ascii_whitespace((uint8_t)data[end - 1])) {
        end--;
    }
    span.ptr = data + start;
    span.len = end - start;
    return span;
}

static bool contains_pipe_or_nul(const char *data, size_t len) {
    for (size_t i = 0; i < len; ++i) {
        unsigned char c = (unsigned char)data[i];
        if (c == '|' || c == '\0') {
            return true;
        }
    }
    return false;
}

static bool validate_identifier(const char *data, size_t len, ByteSpan *out) {
    if (data == NULL || out == NULL) {
        return false;
    }
    /* Pre-trim rejection of '|' and NUL across the entire raw span. */
    if (contains_pipe_or_nul(data, len)) {
        return false;
    }
    ByteSpan trimmed = trim_ascii_whitespace(data, len);
    if (trimmed.len == 0 || trimmed.len > KAIROS_MAX_ID_UTF8_BYTES) {
        return false;
    }
    *out = trimmed;
    return true;
}

static bool validate_epoch_entropy(const char *data, size_t len, ByteSpan *out) {
    if (data == NULL || out == NULL) {
        return false;
    }
    if (contains_pipe_or_nul(data, len)) {
        return false;
    }
    out->ptr = data;
    out->len = len;
    return true;
}

static bool sha256_domain_hex_len(
    const char *domain,
    size_t domain_len,
    const uint8_t *payload,
    size_t payload_len,
    char out[65]
) {
    if (domain == NULL || domain_len == 0 || out == NULL) {
        return false;
    }
    if (payload == NULL && payload_len > 0) {
        return false;
    }
    for (size_t i = 0; i < domain_len; ++i) {
        if (domain[i] == '\0') {
            return false;
        }
    }
    Sha256Ctx ctx;
    const uint8_t nul = 0x00u;
    uint8_t digest[32] = {0};
    sha256_init(&ctx);
    sha256_update(&ctx, (const uint8_t *)domain, domain_len);
    sha256_update(&ctx, &nul, 1u);
    sha256_update(&ctx, payload, payload_len);
    sha256_final(&ctx, digest);
    hex_encode_32(digest, out);
    return true;
}

static bool compute_audit_bucket_len(
    const char *room, size_t room_len,
    const char *genesis_id, size_t genesis_len,
    const char *job_id, size_t job_len,
    const char *worker_id, size_t worker_len,
    const char *epoch_entropy, size_t entropy_len,
    uint32_t *out_bucket
) {
    if (out_bucket == NULL) {
        return false;
    }
    ByteSpan r = {0}, g = {0}, j = {0}, w = {0}, e = {0};
    if (!validate_identifier(room, room_len, &r) ||
        !validate_identifier(genesis_id, genesis_len, &g) ||
        !validate_identifier(job_id, job_len, &j) ||
        !validate_identifier(worker_id, worker_len, &w) ||
        !validate_epoch_entropy(epoch_entropy, entropy_len, &e)) {
        return false;
    }

    static const uint8_t kPipe = (uint8_t)'|';
    const char *prefix = KAIROS_AUDIT_SELECT_PREFIX;
    Sha256Ctx ctx;
    uint8_t digest[32] = {0};
    sha256_init(&ctx);
    sha256_update(&ctx, (const uint8_t *)prefix, strlen(prefix));
    sha256_update(&ctx, &kPipe, 1u);
    sha256_update(&ctx, (const uint8_t *)r.ptr, r.len);
    sha256_update(&ctx, &kPipe, 1u);
    sha256_update(&ctx, (const uint8_t *)g.ptr, g.len);
    sha256_update(&ctx, &kPipe, 1u);
    sha256_update(&ctx, (const uint8_t *)j.ptr, j.len);
    sha256_update(&ctx, &kPipe, 1u);
    sha256_update(&ctx, (const uint8_t *)w.ptr, w.len);
    sha256_update(&ctx, &kPipe, 1u);
    sha256_update(&ctx, (const uint8_t *)e.ptr, e.len);
    sha256_final(&ctx, digest);

    uint64_t sample = 0;
    for (size_t i = 0; i < 8; ++i) {
        sample = (sample << 8) | (uint64_t)digest[i];
    }
    *out_bucket = (uint32_t)(sample % (uint64_t)KAIROS_BPS_DENOMINATOR);
    return true;
}

static bool should_audit_len(
    const char *room, size_t room_len,
    const char *genesis_id, size_t genesis_len,
    const char *job_id, size_t job_len,
    const char *worker_id, size_t worker_len,
    const char *epoch_entropy, size_t entropy_len,
    int32_t rate_bps,
    bool *out_audit
) {
    if (out_audit == NULL || rate_bps < 0 || rate_bps > KAIROS_BPS_DENOMINATOR) {
        return false;
    }
    uint32_t bucket = 0;
    if (!compute_audit_bucket_len(
            room, room_len,
            genesis_id, genesis_len,
            job_id, job_len,
            worker_id, worker_len,
            epoch_entropy, entropy_len,
            &bucket)) {
        return false;
    }
    *out_audit = bucket < (uint32_t)rate_bps;
    return true;
}

typedef struct {
    char room[KAIROS_MAX_ID_UTF8_BYTES + 1];
    size_t room_len;
    char genesis_id[KAIROS_MAX_ID_UTF8_BYTES + 1];
    size_t genesis_len;
    int32_t default_rate_bps;
    bool has_default_rate;
} AuditSampler;

static bool audit_sampler_init(
    AuditSampler *s,
    const char *room, size_t room_len,
    const char *genesis_id, size_t genesis_len,
    bool has_default_rate,
    int32_t default_rate_bps
) {
    if (s == NULL) {
        return false;
    }
    memset(s, 0, sizeof(*s));
    ByteSpan r = {0}, g = {0};
    if (!validate_identifier(room, room_len, &r) ||
        !validate_identifier(genesis_id, genesis_len, &g)) {
        return false;
    }
    if (has_default_rate && (default_rate_bps < 0 || default_rate_bps > KAIROS_BPS_DENOMINATOR)) {
        return false;
    }
    memcpy(s->room, r.ptr, r.len);
    s->room[r.len] = '\0';
    s->room_len = r.len;
    memcpy(s->genesis_id, g.ptr, g.len);
    s->genesis_id[g.len] = '\0';
    s->genesis_len = g.len;
    s->has_default_rate = has_default_rate;
    s->default_rate_bps = default_rate_bps;
    return true;
}

static bool audit_sampler_bucket(
    const AuditSampler *s,
    const char *job_id, size_t job_len,
    const char *worker_id, size_t worker_len,
    const char *epoch_entropy, size_t entropy_len,
    uint32_t *out_bucket
) {
    if (s == NULL) {
        return false;
    }
    return compute_audit_bucket_len(
        s->room, s->room_len,
        s->genesis_id, s->genesis_len,
        job_id, job_len,
        worker_id, worker_len,
        epoch_entropy, entropy_len,
        out_bucket);
}

static bool audit_sampler_should_audit(
    const AuditSampler *s,
    const char *job_id, size_t job_len,
    const char *worker_id, size_t worker_len,
    const char *epoch_entropy, size_t entropy_len,
    int32_t rate_bps,
    bool *out_audit
) {
    if (s == NULL) {
        return false;
    }
    return should_audit_len(
        s->room, s->room_len,
        s->genesis_id, s->genesis_len,
        job_id, job_len,
        worker_id, worker_len,
        epoch_entropy, entropy_len,
        rate_bps, out_audit);
}

/* -------------------------------------------------------------------------
 * Canonical Cross-Language Conformance Suite & JSON Emitter
 * ------------------------------------------------------------------------- */
int main(void) {
    static const char kRoom[] = "kairos-r4-mainnet";
    static const char kGenesis[] = "kairos-genesis-2026-v1";
    static const char kJob[] = "job-deterministic-001";
    static const char kWorker[] = "peer-alpha-01";

    /* 1. FIPS 180-4 SHA-256 KATs + NULL/0-len guard + domain hash checks */
    char hex[65] = {0};
    sha256_bytes_hex((const uint8_t *)"", 0, hex);
    must(strcmp(hex, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855") == 0,
        "sha256 empty KAT");
    sha256_bytes_hex(NULL, 0, hex);
    must(strcmp(hex, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855") == 0,
        "sha256 NULL/0-len guard");
    sha256_bytes_hex((const uint8_t *)"abc", 3, hex);
    must(strcmp(hex, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad") == 0,
        "sha256 abc KAT");
    static const char kTwoBlock[] = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
    sha256_bytes_hex((const uint8_t *)kTwoBlock, strlen(kTwoBlock), hex);
    must(strcmp(hex, "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1") == 0,
        "sha256 two-block KAT");

    char domain_empty_hex[65] = {0};
    must(sha256_domain_hex_len("domain", 6, (const uint8_t *)"", 0, domain_empty_hex),
        "domain hash empty payload");
    must(strcmp(domain_empty_hex, "9e8180f661aa5bc6db1c0baf864124f18afc6185c8c4695eb014337c03e8e747") == 0,
        "domain empty hex vector");
    char dom_a[65] = {0}, dom_b[65] = {0};
    must(sha256_domain_hex_len("a", 1, (const uint8_t *)"bc", 2, dom_a), "dom a");
    must(sha256_domain_hex_len("ab", 2, (const uint8_t *)"c", 1, dom_b), "dom ab");
    must(strcmp(dom_a, dom_b) != 0, "NUL domain boundary separation");
    must(!sha256_domain_hex_len("", 0, (const uint8_t *)"abc", 3, hex), "empty domain rejected");
    must(!sha256_domain_hex_len("bad\0dom", 7, (const uint8_t *)"abc", 3, hex), "NUL domain rejected");
    bool sha256_kat_ok = true;

    /* 2. Canonical sampling vectors & edge cases */
    AuditSampler sampler;
    must(audit_sampler_init(&sampler, " kairos-r4-mainnet ", 19, "\tkairos-genesis-2026-v1\n", 24, true, 800),
        "init sampler");

    uint32_t bucket_golden = 0, bucket_epoch42 = 0, bucket_trigger = 0;
    uint32_t bucket_ascii_trimmed = 0, bucket_empty_entropy = 0;
    uint32_t bucket_c0_soh = 0, bucket_c0_us = 0, bucket_unicode_space = 0;
    uint32_t bucket_utf8_128 = 0, bucket_streaming_4096 = 0;

    must(audit_sampler_bucket(&sampler, kJob, strlen(kJob), kWorker, strlen(kWorker),
        "epoch-2026-block-26581", 22, &bucket_golden), "golden");
    must(audit_sampler_bucket(&sampler, kJob, strlen(kJob), kWorker, strlen(kWorker),
        "epoch-42", 8, &bucket_epoch42), "epoch42");
    must(audit_sampler_bucket(&sampler, kJob, strlen(kJob), kWorker, strlen(kWorker),
        "epoch-2026-block-2", 18, &bucket_trigger), "trigger");

    static const char kPaddedRoom[] = " \tkairos-r4-mainnet\r\n";
    static const char kPaddedGenesis[] = "\f\vkairos-genesis-2026-v1 ";
    static const char kPaddedJob[] = " \t\r\n\f\vjob-deterministic-001 \t\r\n\f\v";
    static const char kPaddedWorker[] = " peer-alpha-01\t";
    must(compute_audit_bucket_len(
        kPaddedRoom, strlen(kPaddedRoom),
        kPaddedGenesis, strlen(kPaddedGenesis),
        kPaddedJob, strlen(kPaddedJob),
        kPaddedWorker, strlen(kPaddedWorker),
        "epoch-2026-block-26581", 22, &bucket_ascii_trimmed), "ascii trimmed");

    must(audit_sampler_bucket(&sampler, kJob, strlen(kJob), kWorker, strlen(kWorker),
        "", 0, &bucket_empty_entropy), "empty entropy");

    static const char kC0SohJob[] = "\x01job-deterministic-001";
    static const char kC0UsJob[] = "\x1fjob-deterministic-001";
    /* UTF-8 for U+3000 IDEOGRAPHIC SPACE is E3 80 80 */
    static const char kUniSpaceJob[] = "\xe3\x80\x80job-deterministic-001";
    must(audit_sampler_bucket(&sampler, kC0SohJob, sizeof(kC0SohJob) - 1, kWorker, strlen(kWorker),
        "epoch-2026-block-26581", 22, &bucket_c0_soh), "c0 soh");
    must(audit_sampler_bucket(&sampler, kC0UsJob, sizeof(kC0UsJob) - 1, kWorker, strlen(kWorker),
        "epoch-2026-block-26581", 22, &bucket_c0_us), "c0 us");
    must(audit_sampler_bucket(&sampler, kUniSpaceJob, sizeof(kUniSpaceJob) - 1, kWorker, strlen(kWorker),
        "epoch-2026-block-26581", 22, &bucket_unicode_space), "unicode space");

    /* 32 x U+1F600 (F0 9F 98 80) = 128 UTF-8 bytes; 33 x U+1F600 = 132 UTF-8 bytes */
    char emoji32[129] = {0};
    char emoji33[133] = {0};
    for (size_t i = 0; i < 32; ++i) {
        memcpy(emoji32 + i * 4, "\xf0\x9f\x98\x80", 4);
    }
    for (size_t i = 0; i < 33; ++i) {
        memcpy(emoji33 + i * 4, "\xf0\x9f\x98\x80", 4);
    }
    must(audit_sampler_bucket(&sampler, emoji32, 128, kWorker, strlen(kWorker),
        "epoch-utf8-128", 14, &bucket_utf8_128), "utf8 128 emoji");

    char large_entropy[4097] = {0};
    memset(large_entropy, 'e', 4096);
    must(audit_sampler_bucket(&sampler, kJob, strlen(kJob), kWorker, strlen(kWorker),
        large_entropy, 4096, &bucket_streaming_4096), "streaming 4096 entropy");

    must(bucket_golden == 8147u, "golden 8147");
    must(bucket_epoch42 == 9400u, "epoch42 9400");
    must(bucket_trigger == 356u, "trigger 356");
    must(bucket_ascii_trimmed == 8147u, "ascii trimmed 8147");
    must(bucket_empty_entropy == 7214u, "empty entropy 7214");
    must(bucket_c0_soh == 6270u, "c0 soh 6270");
    must(bucket_c0_us == 234u, "c0 us 234");
    must(bucket_unicode_space == 6047u, "unicode space 6047");
    must(bucket_utf8_128 == 6978u, "utf8 128 emoji 6978");
    must(bucket_streaming_4096 == 3974u, "streaming 4096 3974");

    /* 3. shouldAudit decisions */
    bool should_golden_800 = false, should_epoch42_800 = false, should_trigger_800 = false;
    bool should_boundary_eq_356 = false, should_boundary_gt_357 = false;
    bool should_rate_0 = false, should_rate_10000 = false;

    must(audit_sampler_should_audit(&sampler, kJob, strlen(kJob), kWorker, strlen(kWorker),
        "epoch-2026-block-26581", 22, 800, &should_golden_800), "should golden");
    must(audit_sampler_should_audit(&sampler, kJob, strlen(kJob), kWorker, strlen(kWorker),
        "epoch-42", 8, 800, &should_epoch42_800), "should epoch42");
    must(audit_sampler_should_audit(&sampler, kJob, strlen(kJob), kWorker, strlen(kWorker),
        "epoch-2026-block-2", 18, 800, &should_trigger_800), "should trigger");
    must(audit_sampler_should_audit(&sampler, kJob, strlen(kJob), kWorker, strlen(kWorker),
        "epoch-2026-block-2", 18, 356, &should_boundary_eq_356), "boundary eq 356");
    must(audit_sampler_should_audit(&sampler, kJob, strlen(kJob), kWorker, strlen(kWorker),
        "epoch-2026-block-2", 18, 357, &should_boundary_gt_357), "boundary gt 357");
    must(audit_sampler_should_audit(&sampler, kJob, strlen(kJob), kWorker, strlen(kWorker),
        "epoch-2026-block-2", 18, 0, &should_rate_0), "rate 0");
    must(audit_sampler_should_audit(&sampler, kJob, strlen(kJob), kWorker, strlen(kWorker),
        "epoch-2026-block-26581", 22, 10000, &should_rate_10000), "rate 10000");

    /* 4. Domain-separated NUL-delimited hashing */
    char founder_hex[65] = {0};
    static const char kFounderPayload[] = "kairos-r4-mainnet|peer-alpha-01";
    must(sha256_domain_hex_len(
        "kairos-founder-lineage-v2", 25,
        (const uint8_t *)kFounderPayload, strlen(kFounderPayload),
        founder_hex), "founder lineage");
    must(strcmp(founder_hex, "cea95e4972e6084acf69912e7a1c3b4f6e56085098959c6098b654bad110b07c") == 0,
        "founder lineage exact hex");
    char founder_prefix[17] = {0};
    char domain_empty_prefix[17] = {0};
    memcpy(founder_prefix, founder_hex, 16);
    memcpy(domain_empty_prefix, domain_empty_hex, 16);

    /* 5. Adversarial rejections & C0 non-aliasing */
    uint32_t dummy_bucket = 0;
    bool dummy_audit = false;
    ByteSpan dummy_span = {0};

    bool pipe_rejected =
        !compute_audit_bucket_len("r|1", 3, kGenesis, strlen(kGenesis), kJob, strlen(kJob), kWorker, strlen(kWorker), "ep", 2, &dummy_bucket) &&
        !compute_audit_bucket_len(kRoom, strlen(kRoom), "g|1", 3, kJob, strlen(kJob), kWorker, strlen(kWorker), "ep", 2, &dummy_bucket) &&
        !compute_audit_bucket_len(kRoom, strlen(kRoom), kGenesis, strlen(kGenesis), "j|1", 3, kWorker, strlen(kWorker), "ep", 2, &dummy_bucket) &&
        !compute_audit_bucket_len(kRoom, strlen(kRoom), kGenesis, strlen(kGenesis), kJob, strlen(kJob), "w|1", 3, "ep", 2, &dummy_bucket) &&
        !compute_audit_bucket_len(kRoom, strlen(kRoom), kGenesis, strlen(kGenesis), kJob, strlen(kJob), kWorker, strlen(kWorker), "e|1", 3, &dummy_bucket) &&
        !validate_identifier(" | ", 3, &dummy_span) &&
        !should_audit_len(kRoom, strlen(kRoom), kGenesis, strlen(kGenesis), "bad|job", 7, kWorker, strlen(kWorker), "ep", 2, 0, &dummy_audit);

    static const char kLeadNul[] = "\0job-deterministic-001";
    static const char kTrailNul[] = "job-deterministic-001\0";
    static const char kWrapNul[] = "\0job-deterministic-001\0";
    static const char kSpaceNul[] = "  \0job-deterministic-001  ";
    static const char kEntNul[] = "ep\0inject";
    bool nul_rejected =
        !validate_identifier(kLeadNul, sizeof(kLeadNul) - 1, &dummy_span) &&
        !validate_identifier(kTrailNul, sizeof(kTrailNul) - 1, &dummy_span) &&
        !validate_identifier(kWrapNul, sizeof(kWrapNul) - 1, &dummy_span) &&
        !validate_identifier(kSpaceNul, sizeof(kSpaceNul) - 1, &dummy_span) &&
        !validate_epoch_entropy(kEntNul, sizeof(kEntNul) - 1, &dummy_span) &&
        !sha256_domain_hex_len("bad\0dom", 7, (const uint8_t *)"abc", 3, hex) &&
        !should_audit_len(kRoom, strlen(kRoom), kGenesis, strlen(kGenesis), kLeadNul, sizeof(kLeadNul) - 1, kWorker, strlen(kWorker), "ep", 2, 10000, &dummy_audit);

    ByteSpan t_c0 = trim_ascii_whitespace("\x01""abc\x1f", 5);
    ByteSpan t_nul = trim_ascii_whitespace("\0abc\0", 5);
    static const char kUniWrap[] = "\xe3\x80\x80" "abc\xc2\xa0";
    ByteSpan t_uni = trim_ascii_whitespace(kUniWrap, sizeof(kUniWrap) - 1);
    ByteSpan v_soh = {0}, v_us = {0};
    bool c0_trim_bypass_rejected =
        t_c0.len == 5 && memcmp(t_c0.ptr, "\x01""abc\x1f", 5) == 0 &&
        t_nul.len == 5 && memcmp(t_nul.ptr, "\0abc\0", 5) == 0 &&
        t_uni.len == sizeof(kUniWrap) - 1 && memcmp(t_uni.ptr, kUniWrap, sizeof(kUniWrap) - 1) == 0 &&
        validate_identifier(kC0SohJob, sizeof(kC0SohJob) - 1, &v_soh) && v_soh.len == sizeof(kC0SohJob) - 1 &&
        validate_identifier(kC0UsJob, sizeof(kC0UsJob) - 1, &v_us) && v_us.len == sizeof(kC0UsJob) - 1 &&
        bucket_c0_soh != bucket_golden &&
        bucket_c0_us != bucket_golden &&
        bucket_unicode_space != bucket_golden;

    char padded128[133] = {0};
    padded128[0] = ' ';
    padded128[1] = ' ';
    memset(padded128 + 2, 'x', 128);
    padded128[130] = ' ';
    padded128[131] = ' ';
    char ascii129[130] = {0};
    memset(ascii129, 'x', 129);
    ByteSpan v128 = {0};
    bool utf8_129_byte_rejected =
        validate_identifier(padded128, 132, &v128) && v128.len == 128 &&
        !validate_identifier(ascii129, 129, &dummy_span) &&
        !validate_identifier(emoji33, 132, &dummy_span) &&
        !validate_identifier(" \t\r\n\f\v ", 7, &dummy_span);

    bool invalid_rate_rejected =
        !should_audit_len(kRoom, strlen(kRoom), kGenesis, strlen(kGenesis), kJob, strlen(kJob), kWorker, strlen(kWorker), "ep", 2, -1, &dummy_audit) &&
        !should_audit_len(kRoom, strlen(kRoom), kGenesis, strlen(kGenesis), kJob, strlen(kJob), kWorker, strlen(kWorker), "ep", 2, 10001, &dummy_audit);

    must(pipe_rejected && nul_rejected && c0_trim_bypass_rejected && utf8_129_byte_rejected && invalid_rate_rejected,
        "all adversarial rejections");

    /* 6. 10,000-job statistical uniformity check */
    uint32_t audited_800 = 0;
    uint64_t bucket_sum = 0;
    uint32_t deciles[10] = {0};
    char job_buf[32] = {0};
    for (int i = 0; i < 10000; ++i) {
        int n = snprintf(job_buf, sizeof(job_buf), "job-%d", i);
        must(n > 0 && (size_t)n < sizeof(job_buf), "snprintf job_buf");
        uint32_t b = 0;
        must(audit_sampler_bucket(&sampler, job_buf, (size_t)n, kWorker, strlen(kWorker),
            "epoch-sample-test", 17, &b), "10k bucket");
        must(b < (uint32_t)KAIROS_BPS_DENOMINATOR, "bucket < 10000");
        if (b < 800u) audited_800++;
        bucket_sum += b;
        deciles[b / 1000u]++;
    }
    double chi2 = 0.0;
    for (size_t i = 0; i < 10; ++i) {
        double diff = (double)deciles[i] - 1000.0;
        chi2 += (diff * diff) / 1000.0;
    }
    bool uniformity_ok = audited_800 >= 720u && audited_800 <= 880u && chi2 < 21.666;
    must(uniformity_ok && audited_800 == 780u && bucket_sum == 50144436ULL, "10k uniformity stats");

    fprintf(stderr,
        "[ISO C11] Kairos Audit Sampler Conformance PASS | golden=%" PRIu32 " | epoch42=%" PRIu32
        " | trigger=%" PRIu32 " | 10k_audited=%" PRIu32 "\n",
        bucket_golden, bucket_epoch42, bucket_trigger, audited_800);

    printf(
        "{\"spec\":\"kairos-audit-sampler-v1\","
        "\"sha256_kat_ok\":%s,"
        "\"bucket_golden_8147\":%" PRIu32 ","
        "\"bucket_epoch42_9400\":%" PRIu32 ","
        "\"bucket_trigger_356\":%" PRIu32 ","
        "\"bucket_ascii_trimmed\":%" PRIu32 ","
        "\"bucket_empty_entropy\":%" PRIu32 ","
        "\"bucket_c0_soh_non_alias\":%" PRIu32 ","
        "\"bucket_c0_us_non_alias\":%" PRIu32 ","
        "\"bucket_unicode_space_non_alias\":%" PRIu32 ","
        "\"bucket_utf8_128_emoji\":%" PRIu32 ","
        "\"bucket_streaming_4096\":%" PRIu32 ","
        "\"should_audit_golden_800\":%s,"
        "\"should_audit_epoch42_800\":%s,"
        "\"should_audit_trigger_800\":%s,"
        "\"should_audit_boundary_eq_356\":%s,"
        "\"should_audit_boundary_gt_357\":%s,"
        "\"should_audit_rate_0\":%s,"
        "\"should_audit_rate_10000\":%s,"
        "\"founder_lineage_prefix\":\"%s\","
        "\"domain_empty_prefix\":\"%s\","
        "\"pipe_rejected\":%s,"
        "\"nul_rejected\":%s,"
        "\"c0_trim_bypass_rejected\":%s,"
        "\"utf8_129_byte_rejected\":%s,"
        "\"invalid_rate_rejected\":%s,"
        "\"uniformity_10k_audited_800\":%" PRIu32 ","
        "\"uniformity_10k_bucket_sum\":%" PRIu64 ","
        "\"uniformity_10k_ok\":%s}\n",
        sha256_kat_ok ? "true" : "false",
        bucket_golden, bucket_epoch42, bucket_trigger,
        bucket_ascii_trimmed, bucket_empty_entropy,
        bucket_c0_soh, bucket_c0_us, bucket_unicode_space,
        bucket_utf8_128, bucket_streaming_4096,
        should_golden_800 ? "true" : "false",
        should_epoch42_800 ? "true" : "false",
        should_trigger_800 ? "true" : "false",
        should_boundary_eq_356 ? "true" : "false",
        should_boundary_gt_357 ? "true" : "false",
        should_rate_0 ? "true" : "false",
        should_rate_10000 ? "true" : "false",
        founder_prefix, domain_empty_prefix,
        pipe_rejected ? "true" : "false",
        nul_rejected ? "true" : "false",
        c0_trim_bypass_rejected ? "true" : "false",
        utf8_129_byte_rejected ? "true" : "false",
        invalid_rate_rejected ? "true" : "false",
        audited_800, bucket_sum,
        uniformity_ok ? "true" : "false");
    return 0;
}
