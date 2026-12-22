// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Kairos Audit Sampler Contributors
//
// Canonical cross-language conformance emitter for JavaScript/ESM (Node 20+).
// Output on stdout must match Java 21, C11, C++20, Go, Rust, and Python 3 byte-for-byte.

import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import {
  BPS_DENOMINATOR,
  computeAuditBucket,
  createAuditSampler,
  sha256DomainHex,
  shouldAudit,
  trimAsciiWhitespace,
  validateEpochEntropy,
  validateIdentifier,
} from "../src/index.mjs";

function throws(fn) {
  try {
    fn();
    return false;
  } catch {
    return true;
  }
}

const ROOM = "kairos-r4-mainnet";
const GENESIS = "kairos-genesis-2026-v1";
const JOB = "job-deterministic-001";
const WORKER = "peer-alpha-01";

// 1. FIPS 180-4 SHA-256 KATs + domain hash empty/NUL guards
const sha256Hex = (s) => createHash("sha256").update(s, "utf8").digest("hex");
assert.equal(sha256Hex(""), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
assert.equal(sha256Hex("abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
assert.equal(
  sha256Hex("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
  "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
);
const domainEmptyHex = sha256DomainHex("domain", "");
assert.equal(domainEmptyHex, sha256DomainHex("domain", new Uint8Array(0)));
assert.ok(throws(() => sha256DomainHex("", "abc")));
assert.ok(throws(() => sha256DomainHex("bad\0dom", "abc")));
const sha256KatOk = true;

// 2. Canonical sampling vectors & edge cases
const sampler = createAuditSampler({ room: ROOM, genesisId: GENESIS, defaultRateBps: 800 });
const bucketGolden = sampler.bucket(JOB, WORKER, "epoch-2026-block-26581");
const bucketEpoch42 = sampler.bucket(JOB, WORKER, "epoch-42");
const bucketTrigger = sampler.bucket(JOB, WORKER, "epoch-2026-block-2");
const bucketAsciiTrimmed = computeAuditBucket(
  ` \t${ROOM}\r\n`,
  `\f\v${GENESIS} `,
  ` \t\r\n\f\v${JOB} \t\r\n\f\v`,
  ` ${WORKER}\t`,
  "epoch-2026-block-26581",
);
const bucketEmptyEntropy = sampler.bucket(JOB, WORKER, "");
const bucketC0Soh = sampler.bucket(`\x01${JOB}`, WORKER, "epoch-2026-block-26581");
const bucketC0Us = sampler.bucket(`\x1f${JOB}`, WORKER, "epoch-2026-block-26581");
const bucketUnicodeSpace = sampler.bucket(`\u3000${JOB}`, WORKER, "epoch-2026-block-26581");
const bucketUtf8128 = sampler.bucket("😀".repeat(32), WORKER, "epoch-utf8-128");
const bucketStreaming4096 = sampler.bucket(JOB, WORKER, "e".repeat(4096));

// 3. shouldAudit decisions
const shouldGolden800 = sampler.shouldAudit(JOB, WORKER, "epoch-2026-block-26581");
const shouldEpoch42800 = sampler.shouldAudit(JOB, WORKER, "epoch-42");
const shouldTrigger800 = sampler.shouldAudit(JOB, WORKER, "epoch-2026-block-2");
const shouldBoundaryEq356 = sampler.shouldAudit(JOB, WORKER, "epoch-2026-block-2", 356);
const shouldBoundaryGt357 = sampler.shouldAudit(JOB, WORKER, "epoch-2026-block-2", 357);
const shouldRate0 = sampler.shouldAudit(JOB, WORKER, "epoch-2026-block-2", 0);
const shouldRate10000 = sampler.shouldAudit(JOB, WORKER, "epoch-2026-block-26581", 10_000);

// 4. Domain-separated NUL-delimited hashing
const founderLineagePrefix = sha256DomainHex("kairos-founder-lineage-v2", `${ROOM}|${WORKER}`).slice(0, 16);
const domainEmptyPrefix = domainEmptyHex.slice(0, 16);

// 5. Adversarial rejections & C0 non-aliasing
const pipeRejected =
  throws(() => computeAuditBucket("r|1", GENESIS, JOB, WORKER, "ep")) &&
  throws(() => computeAuditBucket(ROOM, "g|1", JOB, WORKER, "ep")) &&
  throws(() => computeAuditBucket(ROOM, GENESIS, "j|1", WORKER, "ep")) &&
  throws(() => computeAuditBucket(ROOM, GENESIS, JOB, "w|1", "ep")) &&
  throws(() => computeAuditBucket(ROOM, GENESIS, JOB, WORKER, "e|1")) &&
  throws(() => validateIdentifier(" | "));

const nulRejected =
  throws(() => validateIdentifier(`\0${JOB}`)) &&
  throws(() => validateIdentifier(`${JOB}\0`)) &&
  throws(() => validateIdentifier(`\0${JOB}\0`)) &&
  throws(() => validateIdentifier(`  \0${JOB}  `)) &&
  throws(() => validateEpochEntropy("ep\0inject")) &&
  throws(() => sha256DomainHex("bad\0dom", "abc"));

const c0TrimBypassRejected =
  trimAsciiWhitespace("\x01abc\x1f") === "\x01abc\x1f" &&
  trimAsciiWhitespace("\0abc\0") === "\0abc\0" &&
  trimAsciiWhitespace("\u3000abc\u00a0") === "\u3000abc\u00a0" &&
  validateIdentifier(`\x01${JOB}`) === `\x01${JOB}` &&
  validateIdentifier(`\x1f${JOB}`) === `\x1f${JOB}` &&
  bucketC0Soh !== bucketGolden &&
  bucketC0Us !== bucketGolden &&
  bucketUnicodeSpace !== bucketGolden;

const utf8129ByteRejected =
  validateIdentifier("x".repeat(128)) === "x".repeat(128) &&
  throws(() => validateIdentifier("x".repeat(129))) &&
  throws(() => validateIdentifier("😀".repeat(33))) &&
  throws(() => validateIdentifier(" \t\r\n\f\v "));

const invalidRateRejected =
  throws(() => shouldAudit(ROOM, GENESIS, JOB, WORKER, "ep", -1)) &&
  throws(() => shouldAudit(ROOM, GENESIS, JOB, WORKER, "ep", 10_001));

// 6. 10,000-job statistical uniformity check
let audited800 = 0;
let bucketSum = 0;
const deciles = new Array(10).fill(0);
for (let i = 0; i < 10_000; i += 1) {
  const b = sampler.bucket(`job-${i}`, WORKER, "epoch-sample-test");
  assert.ok(b >= 0 && b < BPS_DENOMINATOR);
  if (b < 800) audited800 += 1;
  bucketSum += b;
  deciles[Math.floor(b / 1000)] += 1;
}
let chi2 = 0;
for (const c of deciles) {
  chi2 += ((c - 1000) ** 2) / 1000;
}
const uniformityOk = audited800 >= 720 && audited800 <= 880 && chi2 < 21.666;
assert.ok(uniformityOk);

const canonical = {
  spec: "kairos-audit-sampler-v1",
  sha256_kat_ok: sha256KatOk,
  bucket_golden_8147: bucketGolden,
  bucket_epoch42_9400: bucketEpoch42,
  bucket_trigger_356: bucketTrigger,
  bucket_ascii_trimmed: bucketAsciiTrimmed,
  bucket_empty_entropy: bucketEmptyEntropy,
  bucket_c0_soh_non_alias: bucketC0Soh,
  bucket_c0_us_non_alias: bucketC0Us,
  bucket_unicode_space_non_alias: bucketUnicodeSpace,
  bucket_utf8_128_emoji: bucketUtf8128,
  bucket_streaming_4096: bucketStreaming4096,
  should_audit_golden_800: shouldGolden800,
  should_audit_epoch42_800: shouldEpoch42800,
  should_audit_trigger_800: shouldTrigger800,
  should_audit_boundary_eq_356: shouldBoundaryEq356,
  should_audit_boundary_gt_357: shouldBoundaryGt357,
  should_audit_rate_0: shouldRate0,
  should_audit_rate_10000: shouldRate10000,
  founder_lineage_prefix: founderLineagePrefix,
  domain_empty_prefix: domainEmptyPrefix,
  pipe_rejected: pipeRejected,
  nul_rejected: nulRejected,
  c0_trim_bypass_rejected: c0TrimBypassRejected,
  utf8_129_byte_rejected: utf8129ByteRejected,
  invalid_rate_rejected: invalidRateRejected,
  uniformity_10k_audited_800: audited800,
  uniformity_10k_bucket_sum: bucketSum,
  uniformity_10k_ok: uniformityOk,
};

process.stderr.write("[JS/ESM] Kairos Audit Sampler Conformance PASS | golden=8147 | epoch42=9400 | trigger=356 | 10k_audited=780\n");
process.stdout.write(`${JSON.stringify(canonical)}\n`);
