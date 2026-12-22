/// <reference types="node" />
// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Kairos Audit Sampler Contributors

/** 100.00% expressed in basis points (`10000`). */
export declare const BPS_DENOMINATOR: 10000;

/** Maximum trimmed identifier length in UTF-8 bytes (`128`). */
export declare const MAX_ID_UTF8_BYTES: 128;

/** Canonical protocol version prefix (`"kairos-audit-select-v2"`). */
export declare const AUDIT_SELECT_PREFIX: "kairos-audit-select-v2";

/** Configuration for {@link createAuditSampler}. */
export interface AuditSamplerConfig {
  /** Clean room identifier (trimmed UTF-8 length `1..128`, no `|` or NUL). */
  room: string;
  /** Clean genesis identifier (trimmed UTF-8 length `1..128`, no `|` or NUL). */
  genesisId: string;
  /** Optional default spot-audit rate in basis points (`0..10000`). */
  defaultRateBps?: number;
}

/** Immutable audit sampling decision produced by {@link AuditSampler.evaluate}. */
export interface AuditDecision {
  readonly room: string;
  readonly genesisId: string;
  readonly jobId: string;
  readonly workerId: string;
  readonly epochEntropy: string;
  readonly bucket: number;
  readonly rateBps: number;
  readonly audit: boolean;
}

/** Room- and genesis-bound immutable deterministic spot-audit sampler. */
export interface AuditSampler {
  readonly room: string;
  readonly genesisId: string;
  readonly defaultRateBps: number | undefined;
  bucket(jobId: string, workerId: string, epochEntropy: string): number;
  shouldAudit(jobId: string, workerId: string, epochEntropy: string, rateBps?: number): boolean;
  evaluate(jobId: string, workerId: string, epochEntropy: string, rateBps?: number): AuditDecision;
  domainHash(domain: string, payload: string | Uint8Array): string;
}

/**
 * Trims strictly ASCII whitespace (`0x20`, `0x09`, `0x0A`, `0x0B`, `0x0C`, `0x0D`),
 * never stripping NUL (`0x00`), C0 controls (`0x01..0x08`, `0x0E..0x1F`), or Unicode whitespace.
 */
export declare function trimAsciiWhitespace(value: string): string;

/**
 * Validates and normalizes an identifier with pre-trim `|` / NUL rejection,
 * strictly ASCII whitespace trimming, non-empty check, and 128 UTF-8 byte cap.
 */
export declare function validateIdentifier(value: string, label?: string): string;

/**
 * Validates `epochEntropy`: allows `""` and arbitrary byte lengths without trimming,
 * rejecting `|` (`0x7C`) and NUL (`0x00`).
 */
export declare function validateEpochEntropy(value: string, label?: string): string;

/**
 * Computes NUL-delimited domain-separated SHA-256 lowercase hex:
 * `SHA-256(utf8(domain) || 0x00 || bytes(payload))`.
 */
export declare function sha256DomainHex(domain: string, payload: string | Uint8Array): string;

/**
 * Computes deterministic SHA-256 audit bucket in `[0, 9999]`:
 * `u64_be(SHA-256("kairos-audit-select-v2|" + room + "|" + genesisId + "|" + jobId + "|" + workerId + "|" + epochEntropy)[0..8]) % 10000`.
 */
export declare function computeAuditBucket(
  room: string,
  genesisId: string,
  jobId: string,
  workerId: string,
  epochEntropy: string,
): number;

/**
 * Returns `true` iff `computeAuditBucket(...) < rateBps` for integer `rateBps` in `[0, 10000]`.
 */
export declare function shouldAudit(
  room: string,
  genesisId: string,
  jobId: string,
  workerId: string,
  epochEntropy: string,
  rateBps: number,
): boolean;

/**
 * Creates a frozen, room- and genesis-bound deterministic spot-audit sampler.
 */
export declare function createAuditSampler(config: AuditSamplerConfig): AuditSampler;
