# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Kairos Audit Sampler Contributors
"""Zero-dependency Python 3 unittest suite & canonical JSON conformance emitter."""

from __future__ import annotations

import hashlib
import json
import sys
import unittest
from typing import Any, Callable, Dict

from kairos_audit_sampler import (
    AUDIT_SELECT_PREFIX,
    BPS_DENOMINATOR,
    MAX_ID_UTF8_BYTES,
    compute_audit_bucket,
    create_audit_sampler,
    sha256_domain_hex,
    should_audit,
    trim_ascii_whitespace,
    validate_epoch_entropy,
    validate_identifier,
)

ROOM = "kairos-r4-mainnet"
GENESIS = "kairos-genesis-2026-v1"
JOB = "job-deterministic-001"
WORKER = "peer-alpha-01"


def _raises(fn: Callable[[], Any]) -> bool:
    try:
        fn()
        return False
    except Exception:
        return True


def run_canonical_conformance() -> Dict[str, Any]:
    sha_hex = lambda s: hashlib.sha256(s.encode("utf-8")).hexdigest()
    assert sha_hex("") == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    assert sha_hex("abc") == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    assert (
        sha_hex("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq")
        == "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
    )
    domain_empty_hex = sha256_domain_hex("domain", "")
    assert domain_empty_hex == sha256_domain_hex("domain", b"")
    assert domain_empty_hex == "9e8180f661aa5bc6db1c0baf864124f18afc6185c8c4695eb014337c03e8e747"
    assert sha256_domain_hex("a", "bc") != sha256_domain_hex("ab", "c")
    assert _raises(lambda: sha256_domain_hex("", "abc"))
    assert _raises(lambda: sha256_domain_hex("bad\x00dom", "abc"))
    sha256_kat_ok = True

    sampler = create_audit_sampler(f" {ROOM} ", f"\t{GENESIS}\n", default_rate_bps=800)
    bucket_golden = sampler.bucket(JOB, WORKER, "epoch-2026-block-26581")
    bucket_epoch42 = sampler.bucket(JOB, WORKER, "epoch-42")
    bucket_trigger = sampler.bucket(JOB, WORKER, "epoch-2026-block-2")
    bucket_ascii_trimmed = compute_audit_bucket(
        f" \t{ROOM}\r\n",
        f"\f\v{GENESIS} ",
        f" \t\r\n\f\v{JOB} \t\r\n\f\v",
        f" {WORKER}\t",
        "epoch-2026-block-26581",
    )
    bucket_empty_entropy = sampler.bucket(JOB, WORKER, "")
    bucket_c0_soh = sampler.bucket(f"\x01{JOB}", WORKER, "epoch-2026-block-26581")
    bucket_c0_us = sampler.bucket(f"\x1f{JOB}", WORKER, "epoch-2026-block-26581")
    bucket_unicode_space = sampler.bucket(f"\u3000{JOB}", WORKER, "epoch-2026-block-26581")
    emoji32 = "\U0001F600" * 32
    emoji33 = "\U0001F600" * 33
    bucket_utf8_128 = sampler.bucket(emoji32, WORKER, "epoch-utf8-128")
    bucket_streaming_4096 = sampler.bucket(JOB, WORKER, "e" * 4096)

    should_golden_800 = sampler.should_audit(JOB, WORKER, "epoch-2026-block-26581")
    should_epoch42_800 = sampler.should_audit(JOB, WORKER, "epoch-42")
    should_trigger_800 = sampler.should_audit(JOB, WORKER, "epoch-2026-block-2")
    should_boundary_eq_356 = sampler.should_audit(JOB, WORKER, "epoch-2026-block-2", 356)
    should_boundary_gt_357 = sampler.should_audit(JOB, WORKER, "epoch-2026-block-2", 357)
    should_rate_0 = sampler.should_audit(JOB, WORKER, "epoch-2026-block-2", 0)
    should_rate_10000 = sampler.should_audit(JOB, WORKER, "epoch-2026-block-26581", 10_000)

    founder_hex = sampler.domain_hash("kairos-founder-lineage-v2", f"{ROOM}|{WORKER}")
    assert founder_hex == "cea95e4972e6084acf69912e7a1c3b4f6e56085098959c6098b654bad110b07c"
    founder_prefix = founder_hex[:16]
    domain_empty_prefix = domain_empty_hex[:16]

    pipe_rejected = (
        _raises(lambda: compute_audit_bucket("r|1", GENESIS, JOB, WORKER, "ep"))
        and _raises(lambda: compute_audit_bucket(ROOM, "g|1", JOB, WORKER, "ep"))
        and _raises(lambda: compute_audit_bucket(ROOM, GENESIS, "j|1", WORKER, "ep"))
        and _raises(lambda: compute_audit_bucket(ROOM, GENESIS, JOB, "w|1", "ep"))
        and _raises(lambda: compute_audit_bucket(ROOM, GENESIS, JOB, WORKER, "e|1"))
        and _raises(lambda: validate_identifier(" | "))
        and _raises(lambda: should_audit(ROOM, GENESIS, "bad|job", WORKER, "ep", 0))
    )

    nul_rejected = (
        _raises(lambda: validate_identifier(f"\x00{JOB}"))
        and _raises(lambda: validate_identifier(f"{JOB}\x00"))
        and _raises(lambda: validate_identifier(f"\x00{JOB}\x00"))
        and _raises(lambda: validate_identifier(f"  \x00{JOB}  "))
        and _raises(lambda: validate_epoch_entropy("ep\x00inject"))
        and _raises(lambda: sha256_domain_hex("bad\x00dom", "abc"))
        and _raises(lambda: should_audit(ROOM, GENESIS, f"\x00{JOB}", WORKER, "ep", 10_000))
    )

    c0_trim_bypass_rejected = (
        trim_ascii_whitespace("\x01abc\x1f") == "\x01abc\x1f"
        and trim_ascii_whitespace("\x00abc\x00") == "\x00abc\x00"
        and trim_ascii_whitespace("\u3000abc\u00a0") == "\u3000abc\u00a0"
        and validate_identifier(f"\x01{JOB}") == f"\x01{JOB}"
        and validate_identifier(f"\x1f{JOB}") == f"\x1f{JOB}"
        and bucket_c0_soh != bucket_golden
        and bucket_c0_us != bucket_golden
        and bucket_unicode_space != bucket_golden
    )

    utf8_129_byte_rejected = (
        validate_identifier("  " + ("x" * 128) + "  ") == ("x" * 128)
        and _raises(lambda: validate_identifier("x" * 129))
        and _raises(lambda: validate_identifier(emoji33))
        and _raises(lambda: validate_identifier(" \t\r\n\f\v "))
    )

    invalid_rate_rejected = (
        _raises(lambda: should_audit(ROOM, GENESIS, JOB, WORKER, "ep", -1))
        and _raises(lambda: should_audit(ROOM, GENESIS, JOB, WORKER, "ep", 10_001))
    )

    audited_800 = 0
    bucket_sum = 0
    deciles = [0] * 10
    for i in range(10_000):
        b = sampler.bucket(f"job-{i}", WORKER, "epoch-sample-test")
        assert 0 <= b < BPS_DENOMINATOR
        if b < 800:
            audited_800 += 1
        bucket_sum += b
        deciles[b // 1000] += 1
    chi2 = sum(((c - 1000.0) ** 2) / 1000.0 for c in deciles)
    uniformity_ok = 720 <= audited_800 <= 880 and chi2 < 21.666
    assert uniformity_ok and audited_800 == 780 and bucket_sum == 50_144_436

    return {
        "spec": "kairos-audit-sampler-v1",
        "sha256_kat_ok": sha256_kat_ok,
        "bucket_golden_8147": bucket_golden,
        "bucket_epoch42_9400": bucket_epoch42,
        "bucket_trigger_356": bucket_trigger,
        "bucket_ascii_trimmed": bucket_ascii_trimmed,
        "bucket_empty_entropy": bucket_empty_entropy,
        "bucket_c0_soh_non_alias": bucket_c0_soh,
        "bucket_c0_us_non_alias": bucket_c0_us,
        "bucket_unicode_space_non_alias": bucket_unicode_space,
        "bucket_utf8_128_emoji": bucket_utf8_128,
        "bucket_streaming_4096": bucket_streaming_4096,
        "should_audit_golden_800": should_golden_800,
        "should_audit_epoch42_800": should_epoch42_800,
        "should_audit_trigger_800": should_trigger_800,
        "should_audit_boundary_eq_356": should_boundary_eq_356,
        "should_audit_boundary_gt_357": should_boundary_gt_357,
        "should_audit_rate_0": should_rate_0,
        "should_audit_rate_10000": should_rate_10000,
        "founder_lineage_prefix": founder_prefix,
        "domain_empty_prefix": domain_empty_prefix,
        "pipe_rejected": pipe_rejected,
        "nul_rejected": nul_rejected,
        "c0_trim_bypass_rejected": c0_trim_bypass_rejected,
        "utf8_129_byte_rejected": utf8_129_byte_rejected,
        "invalid_rate_rejected": invalid_rate_rejected,
        "uniformity_10k_audited_800": audited_800,
        "uniformity_10k_bucket_sum": bucket_sum,
        "uniformity_10k_ok": uniformity_ok,
    }


class TestKairosAuditSampler(unittest.TestCase):
    def test_01_constants(self) -> None:
        self.assertEqual(BPS_DENOMINATOR, 10_000)
        self.assertEqual(MAX_ID_UTF8_BYTES, 128)
        self.assertEqual(AUDIT_SELECT_PREFIX, "kairos-audit-select-v2")

    def test_02_golden_vectors_and_domain_hash(self) -> None:
        self.assertEqual(compute_audit_bucket(ROOM, GENESIS, JOB, WORKER, "epoch-2026-block-26581"), 8147)
        self.assertEqual(compute_audit_bucket(ROOM, GENESIS, JOB, WORKER, "epoch-42"), 9400)
        self.assertEqual(compute_audit_bucket(ROOM, GENESIS, JOB, WORKER, "epoch-2026-block-2"), 356)
        self.assertEqual(compute_audit_bucket(ROOM, GENESIS, JOB, WORKER, ""), 7214)
        self.assertEqual(compute_audit_bucket(ROOM, GENESIS, JOB, WORKER, "e" * 4096), 3974)
        self.assertEqual(
            sha256_domain_hex("kairos-founder-lineage-v2", f"{ROOM}|{WORKER}")[:16],
            "cea95e4972e6084a",
        )
        self.assertEqual(
            sha256_domain_hex("dom", memoryview(b"\xffabc\xee")[1:4]),
            sha256_domain_hex("dom", "abc"),
        )

    def test_03_trim_c0_nul_and_utf8_byte_cap(self) -> None:
        self.assertEqual(trim_ascii_whitespace(" \t\n\r\f\vabc \t\r\n"), "abc")
        self.assertEqual(trim_ascii_whitespace("\x00abc\x00"), "\x00abc\x00")
        self.assertEqual(trim_ascii_whitespace("\x01abc\x1f"), "\x01abc\x1f")
        self.assertEqual(trim_ascii_whitespace("\u3000abc\u00a0"), "\u3000abc\u00a0")
        self.assertEqual(compute_audit_bucket(ROOM, GENESIS, f"\x01{JOB}", WORKER, "epoch-2026-block-26581"), 6270)
        self.assertEqual(compute_audit_bucket(ROOM, GENESIS, f"\x1f{JOB}", WORKER, "epoch-2026-block-26581"), 234)
        self.assertEqual(compute_audit_bucket(ROOM, GENESIS, f"\u3000{JOB}", WORKER, "epoch-2026-block-26581"), 6047)
        self.assertEqual(compute_audit_bucket(ROOM, GENESIS, "\U0001F600" * 32, WORKER, "epoch-utf8-128"), 6978)
        with self.assertRaises(ValueError):
            compute_audit_bucket(ROOM, GENESIS, "\U0001F600" * 33, WORKER, "epoch-utf8-128")
        with self.assertRaises(ValueError):
            validate_identifier("x" * 129)
        with self.assertRaises(TypeError):
            should_audit(ROOM, GENESIS, JOB, WORKER, "ep", True)  # type: ignore[arg-type]

    def test_04_sampler_evaluate_and_factory(self) -> None:
        sampler = create_audit_sampler(f" {ROOM} ", f" {GENESIS} ", default_rate_bps=800)
        dec = sampler.evaluate(f" {JOB} ", f" {WORKER} ", "epoch-2026-block-2")
        self.assertEqual(dec.job_id, JOB)
        self.assertEqual(dec.worker_id, WORKER)
        self.assertEqual(dec.bucket, 356)
        self.assertEqual(dec.rate_bps, 800)
        self.assertTrue(dec.audit)

        no_def = create_audit_sampler(ROOM, GENESIS)
        self.assertIsNone(no_def.default_rate_bps)
        with self.assertRaises(ValueError):
            no_def.should_audit(JOB, WORKER, "ep")
        self.assertTrue(no_def.should_audit(JOB, WORKER, "epoch-2026-block-2", 800))

    def test_05_canonical_conformance_output(self) -> None:
        out = run_canonical_conformance()
        self.assertEqual(out["bucket_golden_8147"], 8147)
        self.assertEqual(out["bucket_epoch42_9400"], 9400)
        self.assertEqual(out["bucket_trigger_356"], 356)
        self.assertEqual(out["founder_lineage_prefix"], "cea95e4972e6084a")
        self.assertEqual(out["uniformity_10k_audited_800"], 780)
        self.assertEqual(out["uniformity_10k_bucket_sum"], 50_144_436)
        self.assertTrue(out["uniformity_10k_ok"])


if __name__ == "__main__":
    if "--emit" in sys.argv:
        data = run_canonical_conformance()
        sys.stderr.write(
            "[PYTHON 3] Kairos Audit Sampler Conformance PASS | golden=8147 | epoch42=9400 | trigger=356 | 10k_audited=780\n"
        )
        sys.stdout.write(json.dumps(data, separators=(",", ":")) + "\n")
    else:
        unittest.main()
