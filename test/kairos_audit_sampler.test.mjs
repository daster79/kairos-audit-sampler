// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Kairos Audit Sampler Contributors

import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import {
  AUDIT_SELECT_PREFIX,
  BPS_DENOMINATOR,
  MAX_ID_UTF8_BYTES,
  computeAuditBucket,
  createAuditSampler,
  sha256DomainHex,
  shouldAudit,
  trimAsciiWhitespace,
  validateEpochEntropy,
  validateIdentifier,
} from "../src/index.mjs";

const ROOM = "kairos-r4-mainnet";
const GENESIS = "kairos-genesis-2026-v1";
const JOB = "job-deterministic-001";
const WORKER = "peer-alpha-01";

test("constants match canonical specification", () => {
  assert.equal(BPS_DENOMINATOR, 10_000);
  assert.equal(MAX_ID_UTF8_BYTES, 128);
  assert.equal(AUDIT_SELECT_PREFIX, "kairos-audit-select-v2");
});

test("FIPS 180-4 SHA-256 KATs and NUL-delimited domain hashing", () => {
  const sha256Hex = (s) => createHash("sha256").update(s, "utf8").digest("hex");
  assert.equal(sha256Hex(""), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
  assert.equal(sha256Hex("abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
  assert.equal(
    sha256Hex("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
    "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
  );

  const founderLineage = sha256DomainHex("kairos-founder-lineage-v2", `${ROOM}|${WORKER}`);
  assert.equal(founderLineage, "cea95e4972e6084acf69912e7a1c3b4f6e56085098959c6098b654bad110b07c");
  assert.equal(founderLineage.slice(0, 16), "cea95e4972e6084a");

  const emptyStr = sha256DomainHex("domain", "");
  const emptyBytes = sha256DomainHex("domain", new Uint8Array(0));
  assert.equal(emptyStr, emptyBytes);
  assert.equal(emptyStr, "9e8180f661aa5bc6db1c0baf864124f18afc6185c8c4695eb014337c03e8e747");

  // Uint8Array subarray with non-zero byteOffset hashes only the slice
  const backing = new Uint8Array([0xff, 0x61, 0x62, 0x63, 0xee]);
  const slice = backing.subarray(1, 4);
  assert.equal(sha256DomainHex("dom", slice), sha256DomainHex("dom", "abc"));

  // Binary payload containing NUL bytes is permitted (domain is NUL-free, so boundary is unambiguous)
  const withNul = sha256DomainHex("dom", new Uint8Array([0x00, 0x01, 0x00]));
  assert.equal(withNul.length, 64);

  // Domain collisions prevented by NUL delimiter: ("a", "bc") != ("ab", "c")
  assert.notEqual(sha256DomainHex("a", "bc"), sha256DomainHex("ab", "c"));

  assert.throws(() => sha256DomainHex("", "abc"), /non-empty/);
  assert.throws(() => sha256DomainHex("bad\0dom", "abc"), /NUL/);
  assert.throws(() => sha256DomainHex(/** @type {any} */ (123), "abc"), TypeError);
  assert.throws(() => sha256DomainHex("dom", /** @type {any} */ (42)), TypeError);
});

test("golden SHA-256 sampling vectors (8147, 9400, 356), empty entropy, and streaming 4096-byte entropy", () => {
  assert.equal(computeAuditBucket(ROOM, GENESIS, JOB, WORKER, "epoch-2026-block-26581"), 8147);
  assert.equal(computeAuditBucket(ROOM, GENESIS, JOB, WORKER, "epoch-42"), 9400);
  assert.equal(computeAuditBucket(ROOM, GENESIS, JOB, WORKER, "epoch-2026-block-2"), 356);
  assert.equal(computeAuditBucket(ROOM, GENESIS, JOB, WORKER, ""), 7214);
  assert.equal(computeAuditBucket(ROOM, GENESIS, JOB, WORKER, "e".repeat(4096)), 3974);

  // ASCII whitespace trimming parity on identifiers
  assert.equal(
    computeAuditBucket(
      ` \t${ROOM}\r\n`,
      `\f\v${GENESIS} `,
      ` \t\r\n\f\v${JOB} \t\r\n\f\v`,
      ` ${WORKER}\t`,
      "epoch-2026-block-26581",
    ),
    8147,
  );
});

test("shouldAudit rate thresholds (800 bps, exact boundary, 0 bps, 10000 bps, invalid rates)", () => {
  assert.equal(shouldAudit(ROOM, GENESIS, JOB, WORKER, "epoch-2026-block-26581", 800), false);
  assert.equal(shouldAudit(ROOM, GENESIS, JOB, WORKER, "epoch-42", 800), false);
  assert.equal(shouldAudit(ROOM, GENESIS, JOB, WORKER, "epoch-2026-block-2", 800), true);

  // Exact bucket boundary (bucket == 356): strict < comparison
  assert.equal(shouldAudit(ROOM, GENESIS, JOB, WORKER, "epoch-2026-block-2", 356), false);
  assert.equal(shouldAudit(ROOM, GENESIS, JOB, WORKER, "epoch-2026-block-2", 357), true);

  // 0 bps never audits; 10000 bps always audits
  assert.equal(shouldAudit(ROOM, GENESIS, JOB, WORKER, "epoch-2026-block-2", 0), false);
  assert.equal(shouldAudit(ROOM, GENESIS, JOB, WORKER, "epoch-2026-block-26581", 10_000), true);

  // Inputs are still strictly validated at rateBps == 0 and rateBps == 10000
  assert.throws(() => shouldAudit(ROOM, GENESIS, "bad|job", WORKER, "ep", 0), /delimiter/);
  assert.throws(() => shouldAudit(ROOM, GENESIS, "\0job", WORKER, "ep", 10_000), /NUL/);

  // Invalid rates rejected
  assert.throws(() => shouldAudit(ROOM, GENESIS, JOB, WORKER, "ep", -1), RangeError);
  assert.throws(() => shouldAudit(ROOM, GENESIS, JOB, WORKER, "ep", 10_001), RangeError);
  assert.throws(() => shouldAudit(ROOM, GENESIS, JOB, WORKER, "ep", 800.5), RangeError);
  assert.throws(() => shouldAudit(ROOM, GENESIS, JOB, WORKER, "ep", Number.NaN), RangeError);
  assert.throws(() => shouldAudit(ROOM, GENESIS, JOB, WORKER, "ep", Number.POSITIVE_INFINITY), RangeError);
});

test("trimAsciiWhitespace and C0 / NUL / Unicode whitespace non-aliasing hardening", () => {
  assert.equal(trimAsciiWhitespace(" \t\n\r\f\vabc \t\r\n"), "abc");
  assert.equal(trimAsciiWhitespace("\0abc\0"), "\0abc\0");
  assert.equal(trimAsciiWhitespace("\x01abc\x08"), "\x01abc\x08");
  assert.equal(trimAsciiWhitespace("\x0eabc\x1f"), "\x0eabc\x1f");
  assert.equal(trimAsciiWhitespace("\u3000abc\u00a0"), "\u3000abc\u00a0");

  // C0 0x01, C0 0x1F, and Unicode U+3000 are NEVER stripped to alias canonical IDs
  assert.equal(validateIdentifier(`\x01${JOB}`), `\x01${JOB}`);
  assert.equal(validateIdentifier(`\x1f${JOB}`), `\x1f${JOB}`);
  assert.equal(validateIdentifier(`\u3000${JOB}`), `\u3000${JOB}`);
  assert.equal(computeAuditBucket(ROOM, GENESIS, `\x01${JOB}`, WORKER, "epoch-2026-block-26581"), 6270);
  assert.equal(computeAuditBucket(ROOM, GENESIS, `\x1f${JOB}`, WORKER, "epoch-2026-block-26581"), 234);
  assert.equal(computeAuditBucket(ROOM, GENESIS, `\u3000${JOB}`, WORKER, "epoch-2026-block-26581"), 6047);
});

test("pre-trim pipe/NUL rejection, 128 UTF-8 byte cap, and epochEntropy semantics", () => {
  // Pipe rejection in all 5 positions
  assert.throws(() => computeAuditBucket("r|1", GENESIS, JOB, WORKER, "ep"), /delimiter/);
  assert.throws(() => computeAuditBucket(ROOM, "g|1", JOB, WORKER, "ep"), /delimiter/);
  assert.throws(() => computeAuditBucket(ROOM, GENESIS, "j|1", WORKER, "ep"), /delimiter/);
  assert.throws(() => computeAuditBucket(ROOM, GENESIS, JOB, "w|1", "ep"), /delimiter/);
  assert.throws(() => computeAuditBucket(ROOM, GENESIS, JOB, WORKER, "e|1"), /delimiter/);
  assert.throws(() => validateIdentifier(" | "), /delimiter/);

  // Pre-trim NUL rejection (leading, trailing, wrapped, interior)
  for (const bad of [`\0${JOB}`, `${JOB}\0`, `\0${JOB}\0`, `  \0${JOB}  `, "a\0b"]) {
    assert.throws(() => validateIdentifier(bad), /NUL/);
  }
  assert.throws(() => validateEpochEntropy("\0"), /NUL/);
  assert.throws(() => validateEpochEntropy("ep\0inject"), /NUL/);
  assert.throws(() => validateEpochEntropy("ep|inject"), /delimiter/);

  // Empty and ASCII-whitespace-only identifiers rejected; empty epochEntropy allowed and preserved
  assert.throws(() => validateIdentifier(""), /empty/);
  assert.throws(() => validateIdentifier(" \t\r\n\f\v "), /empty/);
  assert.equal(validateEpochEntropy(""), "");
  assert.equal(validateEpochEntropy("  ep  "), "  ep  ");

  // 128 UTF-8 byte cap (ASCII & 4-byte UTF-8 emoji vs UTF-16 code units)
  const ascii128 = "x".repeat(128);
  const ascii129 = "x".repeat(129);
  assert.equal(validateIdentifier(`  ${ascii128}  `), ascii128);
  assert.throws(() => validateIdentifier(ascii129), RangeError);

  const emoji32 = "😀".repeat(32); // 64 UTF-16 code units, 128 UTF-8 bytes -> ACCEPTED
  const emoji33 = "😀".repeat(33); // 66 UTF-16 code units, 132 UTF-8 bytes -> REJECTED
  assert.equal(Buffer.byteLength(emoji32, "utf8"), 128);
  assert.equal(Buffer.byteLength(emoji33, "utf8"), 132);
  assert.equal(computeAuditBucket(ROOM, GENESIS, emoji32, WORKER, "epoch-utf8-128"), 6978);
  assert.throws(() => computeAuditBucket(ROOM, GENESIS, emoji33, WORKER, "epoch-utf8-128"), RangeError);
});

test("createAuditSampler immutable factory", () => {
  const sampler = createAuditSampler({ room: ` ${ROOM} `, genesisId: ` ${GENESIS} `, defaultRateBps: 800 });
  assert.ok(Object.isFrozen(sampler));
  assert.equal(sampler.room, ROOM);
  assert.equal(sampler.genesisId, GENESIS);
  assert.equal(sampler.defaultRateBps, 800);

  assert.equal(sampler.bucket(JOB, WORKER, "epoch-2026-block-26581"), 8147);
  assert.equal(sampler.shouldAudit(JOB, WORKER, "epoch-2026-block-26581"), false);
  assert.equal(sampler.shouldAudit(JOB, WORKER, "epoch-2026-block-2"), true);
  assert.equal(sampler.shouldAudit(JOB, WORKER, "epoch-2026-block-2", 0), false);
  assert.equal(sampler.shouldAudit(JOB, WORKER, "epoch-2026-block-26581", 10_000), true);

  const decision = sampler.evaluate(` ${JOB} `, ` ${WORKER} `, "epoch-2026-block-2");
  assert.ok(Object.isFrozen(decision));
  assert.deepEqual(decision, {
    room: ROOM,
    genesisId: GENESIS,
    jobId: JOB,
    workerId: WORKER,
    epochEntropy: "epoch-2026-block-2",
    bucket: 356,
    rateBps: 800,
    audit: true,
  });
  assert.equal(
    sampler.domainHash("kairos-founder-lineage-v2", `${ROOM}|${WORKER}`).slice(0, 16),
    "cea95e4972e6084a",
  );

  const noDefault = createAuditSampler({ room: ROOM, genesisId: GENESIS });
  assert.equal(noDefault.defaultRateBps, undefined);
  assert.throws(() => noDefault.shouldAudit(JOB, WORKER, "ep"), RangeError);
  assert.equal(noDefault.shouldAudit(JOB, WORKER, "epoch-2026-block-2", 800), true);
  assert.throws(() => createAuditSampler(/** @type {any} */ (null)), TypeError);
  assert.throws(() => createAuditSampler({ room: "bad|room", genesisId: GENESIS }), /delimiter/);
});

test("10,000-job statistical uniformity check (binomial 800 bps + decile chi-squared)", () => {
  const sampler = createAuditSampler({ room: ROOM, genesisId: GENESIS, defaultRateBps: 800 });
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
  for (const count of deciles) {
    chi2 += ((count - 1000) ** 2) / 1000;
  }
  assert.equal(audited800, 780);
  assert.equal(bucketSum, 50_144_436);
  assert.ok(audited800 >= 720 && audited800 <= 880);
  assert.ok(chi2 < 21.666);
});
