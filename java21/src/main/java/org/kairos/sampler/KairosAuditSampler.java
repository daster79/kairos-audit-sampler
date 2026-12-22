/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 Kairos Audit Sampler Contributors
 */
package org.kairos.sampler;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Objects;

/**
 * Kairos Audit Sampler v1.0.0 — Zero-Dependency Java 21 Reference Implementation.
 *
 * <p>Implements the delimiter-hardened deterministic SHA-256 spot-audit sampler:
 * {@code u64_be(SHA-256("kairos-audit-select-v2|" + room + "|" + genesisId + "|" + jobId + "|" + workerId + "|" + epochEntropy)[0..8]) % 10000}
 * and NUL-delimited domain-separated SHA-256 hashing:
 * {@code SHA-256(utf8(domain) || 0x00 || payload)}.
 *
 * <p>Bit-for-bit identical across JavaScript/TypeScript, Java 21, ISO C11, C++20, Go, Rust, and Python 3.
 */
public final class KairosAuditSampler {
    /** 100.00% expressed in basis points ({@code [0, 10000]}). */
    public static final int BPS_DENOMINATOR = 10_000;

    /** Maximum trimmed identifier length in UTF-8 bytes ({@code 128}). */
    public static final int MAX_ID_UTF8_BYTES = 128;

    /** Canonical protocol version prefix ({@code "kairos-audit-select-v2"}). */
    public static final String AUDIT_SELECT_PREFIX = "kairos-audit-select-v2";

    private static final byte[] PREFIX_BYTES = AUDIT_SELECT_PREFIX.getBytes(StandardCharsets.UTF_8);
    private static final byte PIPE_BYTE = (byte) '|';
    private static final byte NUL_BYTE = (byte) 0x00;

    private KairosAuditSampler() {}

    /** Immutable decision record returned by {@link AuditSampler#evaluate}. */
    public record AuditDecision(
        String room,
        String genesisId,
        String jobId,
        String workerId,
        String epochEntropy,
        int bucket,
        int rateBps,
        boolean audit
    ) {}

    /** Room- and genesis-bound immutable deterministic spot-audit sampler. */
    public static final class AuditSampler {
        private final String room;
        private final String genesisId;
        private final Integer defaultRateBps;

        private AuditSampler(String room, String genesisId, Integer defaultRateBps) {
            this.room = validateIdentifier(room, "room");
            this.genesisId = validateIdentifier(genesisId, "genesisId");
            if (defaultRateBps != null) {
                validateRateBps(defaultRateBps, "defaultRateBps");
            }
            this.defaultRateBps = defaultRateBps;
        }

        public String room() { return room; }
        public String genesisId() { return genesisId; }
        public Integer defaultRateBps() { return defaultRateBps; }

        public int bucket(String jobId, String workerId, String epochEntropy) {
            return computeAuditBucket(room, genesisId, jobId, workerId, epochEntropy);
        }

        public boolean shouldAudit(String jobId, String workerId, String epochEntropy) {
            if (defaultRateBps == null) {
                throw new IllegalArgumentException(
                    "kairos-audit-sampler: rateBps is required when defaultRateBps is not configured");
            }
            return KairosAuditSampler.shouldAudit(
                room, genesisId, jobId, workerId, epochEntropy, defaultRateBps);
        }

        public boolean shouldAudit(String jobId, String workerId, String epochEntropy, int rateBps) {
            return KairosAuditSampler.shouldAudit(
                room, genesisId, jobId, workerId, epochEntropy, rateBps);
        }

        public AuditDecision evaluate(String jobId, String workerId, String epochEntropy) {
            if (defaultRateBps == null) {
                throw new IllegalArgumentException(
                    "kairos-audit-sampler: rateBps is required when defaultRateBps is not configured");
            }
            return evaluate(jobId, workerId, epochEntropy, defaultRateBps);
        }

        public AuditDecision evaluate(String jobId, String workerId, String epochEntropy, int rateBps) {
            validateRateBps(rateBps, "rateBps");
            String cleanJobId = validateIdentifier(jobId, "jobId");
            String cleanWorkerId = validateIdentifier(workerId, "workerId");
            String cleanEntropy = validateEpochEntropy(epochEntropy, "epochEntropy");
            int b = computeAuditBucket(room, genesisId, cleanJobId, cleanWorkerId, cleanEntropy);
            return new AuditDecision(
                room, genesisId, cleanJobId, cleanWorkerId, cleanEntropy, b, rateBps, b < rateBps);
        }

        public String domainHash(String domain, String payload) {
            return sha256DomainHex(domain, payload);
        }

        public String domainHash(String domain, byte[] payload) {
            return sha256DomainHex(domain, payload);
        }
    }

    /** Creates an immutable sampler bound to {@code room} and {@code genesisId} without a default rate. */
    public static AuditSampler createAuditSampler(String room, String genesisId) {
        return new AuditSampler(room, genesisId, null);
    }

    /** Creates an immutable sampler bound to {@code room}, {@code genesisId}, and {@code defaultRateBps}. */
    public static AuditSampler createAuditSampler(String room, String genesisId, int defaultRateBps) {
        return new AuditSampler(room, genesisId, defaultRateBps);
    }

    private static boolean isAsciiWhitespace(char c) {
        return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '\u000B';
    }

    /**
     * Trims strictly ASCII whitespace ({@code 0x20, 0x09, 0x0A, 0x0B, 0x0C, 0x0D}).
     * Never strips NUL ({@code 0x00}), C0 controls ({@code 0x01..0x08}, {@code 0x0E..0x1F}),
     * or non-ASCII Unicode whitespace.
     */
    public static String trimAsciiWhitespace(String value) {
        if (value == null) {
            throw new IllegalArgumentException("kairos-audit-sampler: null value");
        }
        int start = 0;
        int end = value.length();
        while (start < end && isAsciiWhitespace(value.charAt(start))) {
            start++;
        }
        while (end > start && isAsciiWhitespace(value.charAt(end - 1))) {
            end--;
        }
        return (start == 0 && end == value.length()) ? value : value.substring(start, end);
    }

    /**
     * Validates and normalizes an identifier: rejects null, rejects {@code |} and {@code \0}
     * prior to ASCII whitespace trimming, rejects empty trimmed values, and caps UTF-8 byte
     * length at {@link #MAX_ID_UTF8_BYTES} ({@code 128}).
     */
    public static String validateIdentifier(String value, String label) {
        String name = (label == null || label.isEmpty()) ? "identifier" : label;
        if (value == null) {
            throw new IllegalArgumentException("kairos-audit-sampler: null " + name);
        }
        if (value.indexOf('|') >= 0 || value.indexOf('\0') >= 0) {
            throw new IllegalArgumentException(
                "kairos-audit-sampler: " + name + " must not contain '|' delimiter or NUL");
        }
        String trimmed = trimAsciiWhitespace(value);
        if (trimmed.isEmpty()) {
            throw new IllegalArgumentException("kairos-audit-sampler: empty " + name);
        }
        if (trimmed.getBytes(StandardCharsets.UTF_8).length > MAX_ID_UTF8_BYTES) {
            throw new IllegalArgumentException(
                "kairos-audit-sampler: " + name + " exceeds " + MAX_ID_UTF8_BYTES + " UTF-8 bytes");
        }
        return trimmed;
    }

    /** Convenience overload with default label {@code "identifier"}. */
    public static String validateIdentifier(String value) {
        return validateIdentifier(value, "identifier");
    }

    /**
     * Validates {@code epochEntropy}: allows {@code ""} and arbitrary UTF-8 byte lengths
     * without trimming, while rejecting null, {@code |}, and {@code \0}.
     */
    public static String validateEpochEntropy(String value, String label) {
        String name = (label == null || label.isEmpty()) ? "epochEntropy" : label;
        if (value == null) {
            throw new IllegalArgumentException("kairos-audit-sampler: null " + name);
        }
        if (value.indexOf('|') >= 0 || value.indexOf('\0') >= 0) {
            throw new IllegalArgumentException(
                "kairos-audit-sampler: " + name + " must not contain '|' delimiter or NUL");
        }
        return value;
    }

    /** Convenience overload with default label {@code "epochEntropy"}. */
    public static String validateEpochEntropy(String value) {
        return validateEpochEntropy(value, "epochEntropy");
    }

    private static void validateRateBps(int rateBps, String label) {
        if (rateBps < 0 || rateBps > BPS_DENOMINATOR) {
            throw new IllegalArgumentException(
                "kairos-audit-sampler: " + label + " must be in [0.." + BPS_DENOMINATOR + "] (got " + rateBps + ")");
        }
    }

    /**
     * Computes NUL-delimited domain-separated SHA-256 lowercase hex:
     * {@code SHA-256(utf8(domain) || 0x00 || payload)}.
     */
    public static String sha256DomainHex(String domain, byte[] payload) {
        if (domain == null || domain.isEmpty() || domain.indexOf('\0') >= 0) {
            throw new IllegalArgumentException(
                "kairos-audit-sampler: domain must be non-empty and must not contain NUL bytes");
        }
        Objects.requireNonNull(payload, "payload");
        MessageDigest md = newSha256();
        md.update(domain.getBytes(StandardCharsets.UTF_8));
        md.update(NUL_BYTE);
        md.update(payload);
        return hexEncode(md.digest());
    }

    /** Convenience overload hashing a UTF-8 string payload with NUL-delimited domain separation. */
    public static String sha256DomainHex(String domain, String payload) {
        Objects.requireNonNull(payload, "payload");
        return sha256DomainHex(domain, payload.getBytes(StandardCharsets.UTF_8));
    }

    /**
     * Computes the deterministic SHA-256 audit sampling bucket in {@code [0, 9999]}.
     */
    public static int computeAuditBucket(
        String room,
        String genesisId,
        String jobId,
        String workerId,
        String epochEntropy
    ) {
        String r = validateIdentifier(room, "room");
        String g = validateIdentifier(genesisId, "genesisId");
        String jid = validateIdentifier(jobId, "jobId");
        String wid = validateIdentifier(workerId, "workerId");
        String ent = validateEpochEntropy(epochEntropy, "epochEntropy");

        MessageDigest md = newSha256();
        md.update(PREFIX_BYTES);
        md.update(PIPE_BYTE);
        md.update(r.getBytes(StandardCharsets.UTF_8));
        md.update(PIPE_BYTE);
        md.update(g.getBytes(StandardCharsets.UTF_8));
        md.update(PIPE_BYTE);
        md.update(jid.getBytes(StandardCharsets.UTF_8));
        md.update(PIPE_BYTE);
        md.update(wid.getBytes(StandardCharsets.UTF_8));
        md.update(PIPE_BYTE);
        md.update(ent.getBytes(StandardCharsets.UTF_8));

        byte[] digest = md.digest();
        long raw64 = ByteBuffer.wrap(digest, 0, 8).getLong();
        return (int) Long.remainderUnsigned(raw64, BPS_DENOMINATOR);
    }

    /**
     * Returns {@code true} iff {@code computeAuditBucket(...) < rateBps} for {@code rateBps} in {@code [0, 10000]}.
     * Always validates all inputs even when {@code rateBps} is {@code 0} or {@code 10000}.
     */
    public static boolean shouldAudit(
        String room,
        String genesisId,
        String jobId,
        String workerId,
        String epochEntropy,
        int rateBps
    ) {
        validateRateBps(rateBps, "rateBps");
        return computeAuditBucket(room, genesisId, jobId, workerId, epochEntropy) < rateBps;
    }

    static MessageDigest newSha256() {
        try {
            return MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException("SHA-256 unavailable", ex);
        }
    }

    static String hexEncode(byte[] bytes) {
        StringBuilder sb = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) {
            sb.append(Character.forDigit((b >>> 4) & 0x0F, 16));
            sb.append(Character.forDigit(b & 0x0F, 16));
        }
        return sb.toString();
    }
}
