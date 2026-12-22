# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Kairos Audit Sampler Contributors
"""kairos-audit-sampler v1.0.0 — Zero-Dependency Python 3 Reference Implementation.

Delimiter-hardened deterministic SHA-256 spot-audit sampler and NUL-delimited
domain-separated SHA-256 hasher. Bit-for-bit identical across JavaScript/TypeScript,
Java 21, ISO C11, C++20, Go, Rust, and Python 3.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
from typing import Optional, Union

#: 100.00% expressed in basis points ([0, 10000]).
BPS_DENOMINATOR: int = 10_000

#: Maximum trimmed identifier length in UTF-8 bytes (128).
MAX_ID_UTF8_BYTES: int = 128

#: Canonical protocol version prefix.
AUDIT_SELECT_PREFIX: str = "kairos-audit-select-v2"

#: Explicit 6-byte ASCII whitespace set (SP, HT, LF, CR, FF, VT).
#: Unlike Python's str.strip(), never strips NUL, C0 controls (0x1C..0x1F), or Unicode spaces.
_ASCII_WHITESPACE: str = " \t\n\r\f\v"
_PREFIX_BYTES: bytes = AUDIT_SELECT_PREFIX.encode("utf-8")


def trim_ascii_whitespace(value: str) -> str:
    """Trims strictly ASCII whitespace (SP, HT, LF, VT, FF, CR), preserving NUL/C0/Unicode."""
    if not isinstance(value, str):
        raise TypeError("kairos-audit-sampler: value must be a str")
    return value.strip(_ASCII_WHITESPACE)


def validate_identifier(value: str, label: str = "identifier") -> str:
    """Validates and normalizes an identifier.

    Rejects `|` and NUL (`\\x00`) prior to strictly ASCII whitespace trimming,
    rejects empty trimmed values, and caps UTF-8 byte length at 128 bytes.
    """
    if not isinstance(value, str):
        raise TypeError(f"kairos-audit-sampler: {label} must be a str")
    if "|" in value or "\x00" in value:
        raise ValueError(f"kairos-audit-sampler: {label} must not contain '|' delimiter or NUL")
    trimmed = trim_ascii_whitespace(value)
    if not trimmed:
        raise ValueError(f"kairos-audit-sampler: empty {label}")
    if len(trimmed.encode("utf-8")) > MAX_ID_UTF8_BYTES:
        raise ValueError(f"kairos-audit-sampler: {label} exceeds {MAX_ID_UTF8_BYTES} UTF-8 bytes")
    return trimmed


def validate_epoch_entropy(value: str, label: str = "epochEntropy") -> str:
    """Validates `epochEntropy`: allows `""` and arbitrary lengths without trimming,
    strictly rejecting `|` and NUL (`\\x00`).
    """
    if not isinstance(value, str):
        raise TypeError(f"kairos-audit-sampler: {label} must be a str")
    if "|" in value or "\x00" in value:
        raise ValueError(f"kairos-audit-sampler: {label} must not contain '|' delimiter or NUL")
    return value


def _validate_rate_bps(rate_bps: int, label: str = "rateBps") -> int:
    if isinstance(rate_bps, bool) or not isinstance(rate_bps, int):
        raise TypeError(f"kairos-audit-sampler: {label} must be an int (got {type(rate_bps).__name__})")
    if rate_bps < 0 or rate_bps > BPS_DENOMINATOR:
        raise ValueError(f"kairos-audit-sampler: {label} must be in [0..{BPS_DENOMINATOR}] (got {rate_bps})")
    return rate_bps


def sha256_domain_hex(domain: str, payload: Union[str, bytes, bytearray, memoryview]) -> str:
    """Computes `SHA-256(utf8(domain) || 0x00 || bytes(payload))` as lowercase hex."""
    if not isinstance(domain, str):
        raise TypeError("kairos-audit-sampler: domain must be a str")
    if not domain or "\x00" in domain:
        raise ValueError("kairos-audit-sampler: domain must be non-empty and must not contain NUL bytes")
    if isinstance(payload, str):
        payload_bytes = payload.encode("utf-8")
    elif isinstance(payload, (bytes, bytearray, memoryview)):
        payload_bytes = bytes(payload)
    else:
        raise TypeError("kairos-audit-sampler: payload must be str or bytes-like")
    h = hashlib.sha256()
    h.update(domain.encode("utf-8"))
    h.update(b"\x00")
    h.update(payload_bytes)
    return h.hexdigest()


def compute_audit_bucket(
    room: str,
    genesis_id: str,
    job_id: str,
    worker_id: str,
    epoch_entropy: str,
) -> int:
    """Computes deterministic SHA-256 audit bucket in `[0, 9999]`:
    `u64_be(SHA-256("kairos-audit-select-v2|" + room + "|" + genesis_id + "|" + job_id + "|" + worker_id + "|" + epoch_entropy)[0..8]) % 10000`.
    """
    r = validate_identifier(room, "room")
    g = validate_identifier(genesis_id, "genesisId")
    j = validate_identifier(job_id, "jobId")
    w = validate_identifier(worker_id, "workerId")
    e = validate_epoch_entropy(epoch_entropy, "epochEntropy")

    h = hashlib.sha256()
    h.update(_PREFIX_BYTES)
    h.update(b"|")
    h.update(r.encode("utf-8"))
    h.update(b"|")
    h.update(g.encode("utf-8"))
    h.update(b"|")
    h.update(j.encode("utf-8"))
    h.update(b"|")
    h.update(w.encode("utf-8"))
    h.update(b"|")
    h.update(e.encode("utf-8"))

    digest = h.digest()
    sample_u64 = int.from_bytes(digest[:8], byteorder="big", signed=False)
    return sample_u64 % BPS_DENOMINATOR


def should_audit(
    room: str,
    genesis_id: str,
    job_id: str,
    worker_id: str,
    epoch_entropy: str,
    rate_bps: int,
) -> bool:
    """Returns `True` iff `compute_audit_bucket(...) < rate_bps` for `rate_bps` in `[0, 10000]`.
    Always validates all inputs even at `0` or `10000` bps.
    """
    rate = _validate_rate_bps(rate_bps, "rateBps")
    return compute_audit_bucket(room, genesis_id, job_id, worker_id, epoch_entropy) < rate


@dataclass(frozen=True)
class AuditDecision:
    """Immutable audit sampling decision record."""

    room: str
    genesis_id: str
    job_id: str
    worker_id: str
    epoch_entropy: str
    bucket: int
    rate_bps: int
    audit: bool


class AuditSampler:
    """Immutable room- and genesis-bound deterministic spot-audit sampler."""

    def __init__(
        self,
        room: str,
        genesis_id: str,
        default_rate_bps: Optional[int] = None,
    ) -> None:
        self._room: str = validate_identifier(room, "room")
        self._genesis_id: str = validate_identifier(genesis_id, "genesisId")
        self._default_rate_bps: Optional[int] = (
            None if default_rate_bps is None else _validate_rate_bps(default_rate_bps, "defaultRateBps")
        )

    @property
    def room(self) -> str:
        return self._room

    @property
    def genesis_id(self) -> str:
        return self._genesis_id

    @property
    def default_rate_bps(self) -> Optional[int]:
        return self._default_rate_bps

    def _resolve_rate(self, rate_bps: Optional[int]) -> int:
        effective = self._default_rate_bps if rate_bps is None else rate_bps
        if effective is None:
            raise ValueError(
                "kairos-audit-sampler: rateBps is required when defaultRateBps is not configured"
            )
        return _validate_rate_bps(effective, "rateBps")

    def bucket(self, job_id: str, worker_id: str, epoch_entropy: str) -> int:
        return compute_audit_bucket(self._room, self._genesis_id, job_id, worker_id, epoch_entropy)

    def should_audit(
        self,
        job_id: str,
        worker_id: str,
        epoch_entropy: str,
        rate_bps: Optional[int] = None,
    ) -> bool:
        rate = self._resolve_rate(rate_bps)
        return should_audit(self._room, self._genesis_id, job_id, worker_id, epoch_entropy, rate)

    def evaluate(
        self,
        job_id: str,
        worker_id: str,
        epoch_entropy: str,
        rate_bps: Optional[int] = None,
    ) -> AuditDecision:
        rate = self._resolve_rate(rate_bps)
        clean_job = validate_identifier(job_id, "jobId")
        clean_worker = validate_identifier(worker_id, "workerId")
        clean_entropy = validate_epoch_entropy(epoch_entropy, "epochEntropy")
        b = compute_audit_bucket(self._room, self._genesis_id, clean_job, clean_worker, clean_entropy)
        return AuditDecision(
            room=self._room,
            genesis_id=self._genesis_id,
            job_id=clean_job,
            worker_id=clean_worker,
            epoch_entropy=clean_entropy,
            bucket=b,
            rate_bps=rate,
            audit=b < rate,
        )

    def domain_hash(self, domain: str, payload: Union[str, bytes, bytearray, memoryview]) -> str:
        return sha256_domain_hex(domain, payload)


def create_audit_sampler(
    room: str,
    genesis_id: str,
    default_rate_bps: Optional[int] = None,
) -> AuditSampler:
    """Factory creating an immutable room- and genesis-bound `AuditSampler`."""
    return AuditSampler(room=room, genesis_id=genesis_id, default_rate_bps=default_rate_bps)
