/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 Kairos Audit Sampler Contributors
 */
package org.kairos.sampler;

import java.nio.charset.StandardCharsets;
import org.kairos.sampler.KairosAuditSampler.AuditDecision;
import org.kairos.sampler.KairosAuditSampler.AuditSampler;

/**
 * Zero-dependency Java 21 conformance test suite & canonical JSON emitter for
 * {@link KairosAuditSampler}.
 */
public final class KairosAuditSamplerTest {
    private static final String ROOM = "kairos-r4-mainnet";
    private static final String GENESIS = "kairos-genesis-2026-v1";
    private static final String JOB = "job-deterministic-001";
    private static final String WORKER = "peer-alpha-01";

    private KairosAuditSamplerTest() {}

    private static void must(boolean cond, String msg) {
        if (!cond) {
            throw new AssertionError("ASSERTION FAILED: " + msg);
        }
    }

    private static boolean throwsRuntime(Runnable action) {
        try {
            action.run();
            return false;
        } catch (RuntimeException expected) {
            return true;
        }
    }

    private static String sha256Hex(String input) {
        return KairosAuditSampler.hexEncode(
            KairosAuditSampler.newSha256().digest(input.getBytes(StandardCharsets.UTF_8)));
    }

    public static void main(String[] args) {
        // 1. FIPS 180-4 SHA-256 KATs + NUL-delimited domain hash guards
        must(sha256Hex("").equals("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
            "sha256 empty KAT");
        must(sha256Hex("abc").equals("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"),
            "sha256 abc KAT");
        must(sha256Hex("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq")
                .equals("248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"),
            "sha256 two-block KAT");
        String domainEmptyHex = KairosAuditSampler.sha256DomainHex("domain", "");
        must(domainEmptyHex.equals(KairosAuditSampler.sha256DomainHex("domain", new byte[0])),
            "domain hash empty parity");
        must(domainEmptyHex.equals("9e8180f661aa5bc6db1c0baf864124f18afc6185c8c4695eb014337c03e8e747"),
            "domain hash empty vector");
        must(!KairosAuditSampler.sha256DomainHex("a", "bc").equals(
                KairosAuditSampler.sha256DomainHex("ab", "c")),
            "NUL domain boundary separation");
        must(throwsRuntime(() -> KairosAuditSampler.sha256DomainHex("", "abc")), "empty domain rejected");
        must(throwsRuntime(() -> KairosAuditSampler.sha256DomainHex("bad\0dom", "abc")), "NUL domain rejected");
        boolean sha256KatOk = true;

        // 2. Canonical sampling vectors & edge cases
        AuditSampler sampler = KairosAuditSampler.createAuditSampler(" " + ROOM + " ", "\t" + GENESIS + "\n", 800);
        must(sampler.room().equals(ROOM) && sampler.genesisId().equals(GENESIS), "sampler trims config IDs");
        int bucketGolden = sampler.bucket(JOB, WORKER, "epoch-2026-block-26581");
        int bucketEpoch42 = sampler.bucket(JOB, WORKER, "epoch-42");
        int bucketTrigger = sampler.bucket(JOB, WORKER, "epoch-2026-block-2");
        int bucketAsciiTrimmed = KairosAuditSampler.computeAuditBucket(
            " \t" + ROOM + "\r\n",
            "\f\u000B" + GENESIS + " ",
            " \t\r\n\f\u000B" + JOB + " \t\r\n\f\u000B",
            " " + WORKER + "\t",
            "epoch-2026-block-26581"
        );
        int bucketEmptyEntropy = sampler.bucket(JOB, WORKER, "");
        int bucketC0Soh = sampler.bucket("\u0001" + JOB, WORKER, "epoch-2026-block-26581");
        int bucketC0Us = sampler.bucket("\u001F" + JOB, WORKER, "epoch-2026-block-26581");
        int bucketUnicodeSpace = sampler.bucket("\u3000" + JOB, WORKER, "epoch-2026-block-26581");
        String emoji32 = "\uD83D\uDE00".repeat(32);
        String emoji33 = "\uD83D\uDE00".repeat(33);
        must(emoji32.getBytes(StandardCharsets.UTF_8).length == 128, "32 emojis == 128 UTF-8 bytes");
        must(emoji33.getBytes(StandardCharsets.UTF_8).length == 132, "33 emojis == 132 UTF-8 bytes");
        int bucketUtf8128 = sampler.bucket(emoji32, WORKER, "epoch-utf8-128");
        int bucketStreaming4096 = sampler.bucket(JOB, WORKER, "e".repeat(4096));

        must(bucketGolden == 8147, "golden bucket 8147");
        must(bucketEpoch42 == 9400, "epoch42 bucket 9400");
        must(bucketTrigger == 356, "trigger bucket 356");
        must(bucketAsciiTrimmed == 8147, "ASCII whitespace trimmed bucket 8147");
        must(bucketEmptyEntropy == 7214, "empty entropy bucket 7214");
        must(bucketC0Soh == 6270, "C0 SOH non-alias bucket 6270");
        must(bucketC0Us == 234, "C0 US non-alias bucket 234");
        must(bucketUnicodeSpace == 6047, "Unicode U+3000 non-alias bucket 6047");
        must(bucketUtf8128 == 6978, "128 UTF-8 byte emoji bucket 6978");
        must(bucketStreaming4096 == 3974, "4096-byte streaming entropy bucket 3974");

        // 3. shouldAudit & evaluate decisions
        boolean shouldGolden800 = sampler.shouldAudit(JOB, WORKER, "epoch-2026-block-26581");
        boolean shouldEpoch42800 = sampler.shouldAudit(JOB, WORKER, "epoch-42");
        boolean shouldTrigger800 = sampler.shouldAudit(JOB, WORKER, "epoch-2026-block-2");
        boolean shouldBoundaryEq356 = sampler.shouldAudit(JOB, WORKER, "epoch-2026-block-2", 356);
        boolean shouldBoundaryGt357 = sampler.shouldAudit(JOB, WORKER, "epoch-2026-block-2", 357);
        boolean shouldRate0 = sampler.shouldAudit(JOB, WORKER, "epoch-2026-block-2", 0);
        boolean shouldRate10000 = sampler.shouldAudit(JOB, WORKER, "epoch-2026-block-26581", 10_000);

        AuditDecision dec = sampler.evaluate(" " + JOB + " ", " " + WORKER + " ", "epoch-2026-block-2");
        must(dec.jobId().equals(JOB) && dec.workerId().equals(WORKER)
                && dec.bucket() == 356 && dec.rateBps() == 800 && dec.audit(),
            "evaluate decision fields");
        AuditSampler noDefault = KairosAuditSampler.createAuditSampler(ROOM, GENESIS);
        must(throwsRuntime(() -> noDefault.shouldAudit(JOB, WORKER, "ep")), "no default rate throws");
        must(noDefault.shouldAudit(JOB, WORKER, "epoch-2026-block-2", 800), "explicit rate works");

        // 4. Domain-separated NUL-delimited hashing
        String founderLineage = KairosAuditSampler.sha256DomainHex("kairos-founder-lineage-v2", ROOM + "|" + WORKER);
        must(founderLineage.equals("cea95e4972e6084acf69912e7a1c3b4f6e56085098959c6098b654bad110b07c"),
            "founder lineage exact hex");
        String founderLineagePrefix = founderLineage.substring(0, 16);
        String domainEmptyPrefix = domainEmptyHex.substring(0, 16);

        // 5. Adversarial rejections & C0 non-aliasing
        boolean pipeRejected =
            throwsRuntime(() -> KairosAuditSampler.computeAuditBucket("r|1", GENESIS, JOB, WORKER, "ep")) &&
            throwsRuntime(() -> KairosAuditSampler.computeAuditBucket(ROOM, "g|1", JOB, WORKER, "ep")) &&
            throwsRuntime(() -> KairosAuditSampler.computeAuditBucket(ROOM, GENESIS, "j|1", WORKER, "ep")) &&
            throwsRuntime(() -> KairosAuditSampler.computeAuditBucket(ROOM, GENESIS, JOB, "w|1", "ep")) &&
            throwsRuntime(() -> KairosAuditSampler.computeAuditBucket(ROOM, GENESIS, JOB, WORKER, "e|1")) &&
            throwsRuntime(() -> KairosAuditSampler.validateIdentifier(" | ")) &&
            throwsRuntime(() -> KairosAuditSampler.shouldAudit(ROOM, GENESIS, "bad|job", WORKER, "ep", 0));

        boolean nulRejected =
            throwsRuntime(() -> KairosAuditSampler.validateIdentifier("\0" + JOB)) &&
            throwsRuntime(() -> KairosAuditSampler.validateIdentifier(JOB + "\0")) &&
            throwsRuntime(() -> KairosAuditSampler.validateIdentifier("\0" + JOB + "\0")) &&
            throwsRuntime(() -> KairosAuditSampler.validateIdentifier("  \0" + JOB + "  ")) &&
            throwsRuntime(() -> KairosAuditSampler.validateEpochEntropy("ep\0inject")) &&
            throwsRuntime(() -> KairosAuditSampler.sha256DomainHex("bad\0dom", "abc")) &&
            throwsRuntime(() -> KairosAuditSampler.shouldAudit(ROOM, GENESIS, "\0job", WORKER, "ep", 10_000));

        boolean c0TrimBypassRejected =
            KairosAuditSampler.trimAsciiWhitespace("\u0001abc\u001F").equals("\u0001abc\u001F") &&
            KairosAuditSampler.trimAsciiWhitespace("\0abc\0").equals("\0abc\0") &&
            KairosAuditSampler.trimAsciiWhitespace("\u3000abc\u00A0").equals("\u3000abc\u00A0") &&
            KairosAuditSampler.validateIdentifier("\u0001" + JOB).equals("\u0001" + JOB) &&
            KairosAuditSampler.validateIdentifier("\u001F" + JOB).equals("\u001F" + JOB) &&
            bucketC0Soh != bucketGolden &&
            bucketC0Us != bucketGolden &&
            bucketUnicodeSpace != bucketGolden;

        boolean utf8129ByteRejected =
            KairosAuditSampler.validateIdentifier("  " + "x".repeat(128) + "  ").equals("x".repeat(128)) &&
            throwsRuntime(() -> KairosAuditSampler.validateIdentifier("x".repeat(129))) &&
            throwsRuntime(() -> KairosAuditSampler.validateIdentifier(emoji33)) &&
            throwsRuntime(() -> KairosAuditSampler.validateIdentifier(" \t\r\n\f\u000B "));

        boolean invalidRateRejected =
            throwsRuntime(() -> KairosAuditSampler.shouldAudit(ROOM, GENESIS, JOB, WORKER, "ep", -1)) &&
            throwsRuntime(() -> KairosAuditSampler.shouldAudit(ROOM, GENESIS, JOB, WORKER, "ep", 10_001));

        must(pipeRejected && nulRejected && c0TrimBypassRejected && utf8129ByteRejected && invalidRateRejected,
            "all adversarial rejections");

        // 6. 10,000-job statistical uniformity check
        int audited800 = 0;
        long bucketSum = 0L;
        int[] deciles = new int[10];
        for (int i = 0; i < 10_000; i++) {
            int b = sampler.bucket("job-" + i, WORKER, "epoch-sample-test");
            must(b >= 0 && b < KairosAuditSampler.BPS_DENOMINATOR, "bucket in [0, 9999]");
            if (b < 800) audited800++;
            bucketSum += b;
            deciles[b / 1000]++;
        }
        double chi2 = 0.0;
        for (int c : deciles) {
            double diff = c - 1000.0;
            chi2 += (diff * diff) / 1000.0;
        }
        boolean uniformityOk = audited800 >= 720 && audited800 <= 880 && chi2 < 21.666;
        must(uniformityOk && audited800 == 780 && bucketSum == 50_144_436L, "10k uniformity stats");

        System.err.printf(
            "[JAVA 21] Kairos Audit Sampler Conformance PASS | golden=%d | epoch42=%d | trigger=%d | 10k_audited=%d%n",
            bucketGolden, bucketEpoch42, bucketTrigger, audited800);

        String json = "{"
            + "\"spec\":\"kairos-audit-sampler-v1\","
            + "\"sha256_kat_ok\":" + sha256KatOk + ","
            + "\"bucket_golden_8147\":" + bucketGolden + ","
            + "\"bucket_epoch42_9400\":" + bucketEpoch42 + ","
            + "\"bucket_trigger_356\":" + bucketTrigger + ","
            + "\"bucket_ascii_trimmed\":" + bucketAsciiTrimmed + ","
            + "\"bucket_empty_entropy\":" + bucketEmptyEntropy + ","
            + "\"bucket_c0_soh_non_alias\":" + bucketC0Soh + ","
            + "\"bucket_c0_us_non_alias\":" + bucketC0Us + ","
            + "\"bucket_unicode_space_non_alias\":" + bucketUnicodeSpace + ","
            + "\"bucket_utf8_128_emoji\":" + bucketUtf8128 + ","
            + "\"bucket_streaming_4096\":" + bucketStreaming4096 + ","
            + "\"should_audit_golden_800\":" + shouldGolden800 + ","
            + "\"should_audit_epoch42_800\":" + shouldEpoch42800 + ","
            + "\"should_audit_trigger_800\":" + shouldTrigger800 + ","
            + "\"should_audit_boundary_eq_356\":" + shouldBoundaryEq356 + ","
            + "\"should_audit_boundary_gt_357\":" + shouldBoundaryGt357 + ","
            + "\"should_audit_rate_0\":" + shouldRate0 + ","
            + "\"should_audit_rate_10000\":" + shouldRate10000 + ","
            + "\"founder_lineage_prefix\":\"" + founderLineagePrefix + "\","
            + "\"domain_empty_prefix\":\"" + domainEmptyPrefix + "\","
            + "\"pipe_rejected\":" + pipeRejected + ","
            + "\"nul_rejected\":" + nulRejected + ","
            + "\"c0_trim_bypass_rejected\":" + c0TrimBypassRejected + ","
            + "\"utf8_129_byte_rejected\":" + utf8129ByteRejected + ","
            + "\"invalid_rate_rejected\":" + invalidRateRejected + ","
            + "\"uniformity_10k_audited_800\":" + audited800 + ","
            + "\"uniformity_10k_bucket_sum\":" + bucketSum + ","
            + "\"uniformity_10k_ok\":" + uniformityOk
            + "}";
        System.out.println(json);
    }
}
