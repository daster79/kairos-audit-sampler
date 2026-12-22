/**
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 Kairos Audit Sampler Contributors
 *
 * kairos-audit-sampler v1.0.0 — Zero-Dependency ESM Reference Implementation (Node 20+).
 * Delimiter-hardened deterministic SHA-256 spot-audit sampler and NUL-delimited domain hasher.
 * Bit-for-bit identical across JavaScript/TypeScript, Java 21, ISO C11, C++20, Go, Rust, and Python 3.
 */

import { createHash } from "node:crypto";

/** 100.00% expressed in basis points (`[0, 10000]`). */
export const BPS_DENOMINATOR = 10_000;

/** Maximum trimmed identifier length in UTF-8 bytes. */
export const MAX_ID_UTF8_BYTES = 128;

/** Canonical protocol version prefix for deterministic audit bucket selection. */
export const AUDIT_SELECT_PREFIX = "kairos-audit-select-v2";

const BIG_BPS_DENOMINATOR = BigInt(BPS_DENOMINATOR);
const NUL_BYTE = Uint8Array.of(0x00);
const PIPE_BYTE = Uint8Array.of(0x7c);

function isAsciiWhitespaceCode(code) {
  return (
    code === 0x20 || // SP ' '
    code === 0x09 || // HT '\t'
    code === 0x0a || // LF '\n'
    code === 0x0b || // VT '\v'
    code === 0x0c || // FF '\f'
    code === 0x0d    // CR '\r'
  );
}

/**
 * Trims strictly ASCII whitespace (`0x20`, `0x09`, `0x0A`, `0x0B`, `0x0C`, `0x0D`).
 * Never strips NUL (`0x00`), C0 controls (`0x01..0x08`, `0x0E..0x1F`), or non-ASCII Unicode whitespace.
 *
 * @param {string} value
 * @returns {string}
 */
export function trimAsciiWhitespace(value) {
  if (typeof value !== "string") {
    throw new TypeError("kairos-audit-sampler: value must be a string");
  }
  let start = 0;
  let end = value.length;
  while (start < end && isAsciiWhitespaceCode(value.charCodeAt(start))) {
    start += 1;
  }
  while (end > start && isAsciiWhitespaceCode(value.charCodeAt(end - 1))) {
    end -= 1;
  }
  return start === 0 && end === value.length ? value : value.slice(start, end);
}

/**
 * Validates and normalizes an identifier (`room`, `genesisId`, `jobId`, or `workerId`).
 *
 * Enforces:
 * 1. String type check.
 * 2. Pre-trim rejection of `|` (`0x7C`) and NUL (`0x00`) bytes.
 * 3. Strictly ASCII whitespace trimming (never stripping NUL, C0 controls, or Unicode whitespace).
 * 4. Non-empty trimmed result.
 * 5. UTF-8 byte length `<= MAX_ID_UTF8_BYTES` (`128`).
 *
 * @param {string} value
 * @param {string} [label="identifier"]
 * @returns {string}
 */
export function validateIdentifier(value, label = "identifier") {
  if (typeof value !== "string") {
    throw new TypeError(`kairos-audit-sampler: ${label} must be a string`);
  }
  if (value.includes("|") || value.includes("\0")) {
    throw new Error(`kairos-audit-sampler: ${label} must not contain '|' delimiter or NUL`);
  }
  const trimmed = trimAsciiWhitespace(value);
  if (trimmed.length === 0) {
    throw new Error(`kairos-audit-sampler: empty ${label}`);
  }
  if (Buffer.byteLength(trimmed, "utf8") > MAX_ID_UTF8_BYTES) {
    throw new RangeError(`kairos-audit-sampler: ${label} exceeds ${MAX_ID_UTF8_BYTES} UTF-8 bytes`);
  }
  return trimmed;
}

/**
 * Validates `epochEntropy`.
 * Allows empty string `""` and arbitrary UTF-8 byte lengths, does not trim whitespace,
 * and strictly rejects `|` (`0x7C`) and NUL (`0x00`).
 *
 * @param {string} value
 * @param {string} [label="epochEntropy"]
 * @returns {string}
 */
export function validateEpochEntropy(value, label = "epochEntropy") {
  if (typeof value !== "string") {
    throw new TypeError(`kairos-audit-sampler: ${label} must be a string`);
  }
  if (value.includes("|") || value.includes("\0")) {
    throw new Error(`kairos-audit-sampler: ${label} must not contain '|' delimiter or NUL`);
  }
  return value;
}

function validateRateBps(rateBps, label = "rateBps") {
  if (typeof rateBps !== "number" || !Number.isSafeInteger(rateBps)) {
    throw new RangeError(`kairos-audit-sampler: ${label} must be an integer in [0..${BPS_DENOMINATOR}]`);
  }
  if (rateBps < 0 || rateBps > BPS_DENOMINATOR) {
    throw new RangeError(
      `kairos-audit-sampler: ${label} must be in [0..${BPS_DENOMINATOR}] (got ${rateBps})`,
    );
  }
  return rateBps;
}

/**
 * Computes a NUL-delimited domain-separated SHA-256 lowercase hex digest:
 * `SHA-256(utf8(domain) || 0x00 || bytes(payload))`.
 *
 * @param {string} domain
 * @param {string | Uint8Array} payload
 * @returns {string}
 */
export function sha256DomainHex(domain, payload) {
  if (typeof domain !== "string") {
    throw new TypeError("kairos-audit-sampler: domain must be a string");
  }
  if (domain.length === 0 || domain.includes("\0")) {
    throw new Error("kairos-audit-sampler: domain must be non-empty and must not contain NUL bytes");
  }
  let payloadBytes;
  if (typeof payload === "string") {
    payloadBytes = Buffer.from(payload, "utf8");
  } else if (payload instanceof Uint8Array) {
    payloadBytes = payload;
  } else {
    throw new TypeError("kairos-audit-sampler: payload must be a string or Uint8Array");
  }

  const h = createHash("sha256");
  h.update(Buffer.from(domain, "utf8"));
  h.update(NUL_BYTE);
  h.update(payloadBytes);
  return h.digest("hex");
}

/**
 * Computes the deterministic SHA-256 spot-audit sampling bucket in `[0, 9999]`:
 * `u64_be(SHA-256("kairos-audit-select-v2|" + room + "|" + genesisId + "|" + jobId + "|" + workerId + "|" + epochEntropy)[0..8]) % 10000`.
 *
 * @param {string} room
 * @param {string} genesisId
 * @param {string} jobId
 * @param {string} workerId
 * @param {string} epochEntropy
 * @returns {number}
 */
export function computeAuditBucket(room, genesisId, jobId, workerId, epochEntropy) {
  const r = validateIdentifier(room, "room");
  const g = validateIdentifier(genesisId, "genesisId");
  const jid = validateIdentifier(jobId, "jobId");
  const wid = validateIdentifier(workerId, "workerId");
  const ent = validateEpochEntropy(epochEntropy, "epochEntropy");

  const h = createHash("sha256");
  h.update(AUDIT_SELECT_PREFIX, "utf8");
  h.update(PIPE_BYTE);
  h.update(r, "utf8");
  h.update(PIPE_BYTE);
  h.update(g, "utf8");
  h.update(PIPE_BYTE);
  h.update(jid, "utf8");
  h.update(PIPE_BYTE);
  h.update(wid, "utf8");
  h.update(PIPE_BYTE);
  h.update(ent, "utf8");

  const digest = h.digest();
  return Number(digest.readBigUInt64BE(0) % BIG_BPS_DENOMINATOR);
}

/**
 * Returns `true` iff the deterministic audit bucket is strictly less than `rateBps` (`[0, 10000]`).
 * Always validates all identifiers, `epochEntropy`, and `rateBps` even at `0` or `10000` bps.
 *
 * @param {string} room
 * @param {string} genesisId
 * @param {string} jobId
 * @param {string} workerId
 * @param {string} epochEntropy
 * @param {number} rateBps
 * @returns {boolean}
 */
export function shouldAudit(room, genesisId, jobId, workerId, epochEntropy, rateBps) {
  const rate = validateRateBps(rateBps, "rateBps");
  const bucket = computeAuditBucket(room, genesisId, jobId, workerId, epochEntropy);
  return bucket < rate;
}

/**
 * Creates a frozen, room- and genesis-bound deterministic spot-audit sampler.
 *
 * @param {{ room: string, genesisId: string, defaultRateBps?: number }} config
 */
export function createAuditSampler(config) {
  if (config === null || typeof config !== "object") {
    throw new TypeError("kairos-audit-sampler: config must be an object");
  }
  const room = validateIdentifier(config.room, "room");
  const genesisId = validateIdentifier(config.genesisId, "genesisId");
  const defaultRateBps =
    config.defaultRateBps === undefined
      ? undefined
      : validateRateBps(config.defaultRateBps, "defaultRateBps");

  function resolveRate(rateBps) {
    const effective = rateBps === undefined ? defaultRateBps : rateBps;
    if (effective === undefined) {
      throw new RangeError(
        "kairos-audit-sampler: rateBps is required when defaultRateBps is not configured",
      );
    }
    return validateRateBps(effective, "rateBps");
  }

  return Object.freeze({
    room,
    genesisId,
    defaultRateBps,
    bucket(jobId, workerId, epochEntropy) {
      return computeAuditBucket(room, genesisId, jobId, workerId, epochEntropy);
    },
    shouldAudit(jobId, workerId, epochEntropy, rateBps) {
      const rate = resolveRate(rateBps);
      return shouldAudit(room, genesisId, jobId, workerId, epochEntropy, rate);
    },
    evaluate(jobId, workerId, epochEntropy, rateBps) {
      const rate = resolveRate(rateBps);
      const cleanJobId = validateIdentifier(jobId, "jobId");
      const cleanWorkerId = validateIdentifier(workerId, "workerId");
      const cleanEntropy = validateEpochEntropy(epochEntropy, "epochEntropy");
      const bucket = computeAuditBucket(room, genesisId, cleanJobId, cleanWorkerId, cleanEntropy);
      return Object.freeze({
        room,
        genesisId,
        jobId: cleanJobId,
        workerId: cleanWorkerId,
        epochEntropy: cleanEntropy,
        bucket,
        rateBps: rate,
        audit: bucket < rate,
      });
    },
    domainHash(domain, payload) {
      return sha256DomainHex(domain, payload);
    },
  });
}
