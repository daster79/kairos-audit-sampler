// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Kairos Audit Sampler Contributors

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"strings"

	sampler "github.com/daster79/kairos-audit-sampler/go"
)

func must(cond bool, msg string) {
	if !cond {
		fmt.Fprintf(os.Stderr, "ASSERTION FAILED: %s\n", msg)
		os.Exit(1)
	}
}

func shaHex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func main() {
	const (
		room    = "kairos-r4-mainnet"
		genesis = "kairos-genesis-2026-v1"
		job     = "job-deterministic-001"
		worker  = "peer-alpha-01"
	)

	// 1. FIPS 180-4 SHA-256 KATs + domain hash guards
	must(shaHex("") == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", "empty kat")
	must(shaHex("abc") == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", "abc kat")
	must(shaHex("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq") ==
		"248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1", "two-block kat")
	domainEmptyHex, err := sampler.SHA256DomainHex("domain", []byte{})
	must(err == nil && domainEmptyHex == "9e8180f661aa5bc6db1c0baf864124f18afc6185c8c4695eb014337c03e8e747", "domain empty")
	_, errEmptyDom := sampler.SHA256DomainHex("", []byte("abc"))
	_, errNulDom := sampler.SHA256DomainHex("bad\x00dom", []byte("abc"))
	must(errEmptyDom != nil && errNulDom != nil, "domain invalid rejected")
	sha256KatOk := true

	// 2. Canonical sampling vectors & edge cases
	s, err := sampler.NewAuditSampler(" "+room+" ", "\t"+genesis+"\n", 800)
	must(err == nil && s.Room() == room && s.GenesisID() == genesis, "sampler init")

	bucketGolden, err := s.Bucket(job, worker, "epoch-2026-block-26581")
	must(err == nil, "golden")
	bucketEpoch42, err := s.Bucket(job, worker, "epoch-42")
	must(err == nil, "epoch42")
	bucketTrigger, err := s.Bucket(job, worker, "epoch-2026-block-2")
	must(err == nil, "trigger")
	bucketAsciiTrimmed, err := sampler.ComputeAuditBucket(
		" \t"+room+"\r\n",
		"\f\v"+genesis+" ",
		" \t\r\n\f\v"+job+" \t\r\n\f\v",
		" "+worker+"\t",
		"epoch-2026-block-26581",
	)
	must(err == nil, "ascii trimmed")
	bucketEmptyEntropy, err := s.Bucket(job, worker, "")
	must(err == nil, "empty entropy")
	bucketC0Soh, err := s.Bucket("\x01"+job, worker, "epoch-2026-block-26581")
	must(err == nil, "c0 soh")
	bucketC0Us, err := s.Bucket("\x1f"+job, worker, "epoch-2026-block-26581")
	must(err == nil, "c0 us")
	bucketUnicodeSpace, err := s.Bucket("\u3000"+job, worker, "epoch-2026-block-26581")
	must(err == nil, "unicode space")
	emoji32 := strings.Repeat("😀", 32)
	emoji33 := strings.Repeat("😀", 33)
	bucketUtf8128, err := s.Bucket(emoji32, worker, "epoch-utf8-128")
	must(err == nil, "utf8 128")
	bucketStreaming4096, err := s.Bucket(job, worker, strings.Repeat("e", 4096))
	must(err == nil, "streaming 4096")

	// 3. shouldAudit decisions
	shouldGolden800, err := s.ShouldAuditDefault(job, worker, "epoch-2026-block-26581")
	must(err == nil, "should golden")
	shouldEpoch42800, err := s.ShouldAuditDefault(job, worker, "epoch-42")
	must(err == nil, "should epoch42")
	shouldTrigger800, err := s.ShouldAuditDefault(job, worker, "epoch-2026-block-2")
	must(err == nil, "should trigger")
	shouldBoundaryEq356, err := s.ShouldAuditWithRate(job, worker, "epoch-2026-block-2", 356)
	must(err == nil, "boundary 356")
	shouldBoundaryGt357, err := s.ShouldAuditWithRate(job, worker, "epoch-2026-block-2", 357)
	must(err == nil, "boundary 357")
	shouldRate0, err := s.ShouldAuditWithRate(job, worker, "epoch-2026-block-2", 0)
	must(err == nil, "rate 0")
	shouldRate10000, err := s.ShouldAuditWithRate(job, worker, "epoch-2026-block-26581", 10_000)
	must(err == nil, "rate 10000")

	dec, err := s.Evaluate(" "+job+" ", " "+worker+" ", "epoch-2026-block-2", 800)
	must(err == nil && dec.JobID == job && dec.Bucket == 356 && dec.Audit, "evaluate")

	// 4. Domain-separated NUL-delimited hashing
	founderHex, err := s.DomainHash("kairos-founder-lineage-v2", []byte(room+"|"+worker))
	must(err == nil && founderHex == "cea95e4972e6084acf69912e7a1c3b4f6e56085098959c6098b654bad110b07c", "founder hex")
	founderPrefix := founderHex[:16]
	domainEmptyPrefix := domainEmptyHex[:16]

	// 5. Adversarial rejections & C0 non-aliasing
	errOf := func(err error) bool { return err != nil }
	_, e1 := sampler.ComputeAuditBucket("r|1", genesis, job, worker, "ep")
	_, e2 := sampler.ComputeAuditBucket(room, "g|1", job, worker, "ep")
	_, e3 := sampler.ComputeAuditBucket(room, genesis, "j|1", worker, "ep")
	_, e4 := sampler.ComputeAuditBucket(room, genesis, job, "w|1", "ep")
	_, e5 := sampler.ComputeAuditBucket(room, genesis, job, worker, "e|1")
	_, e6 := sampler.ValidateIdentifier(" | ", "id")
	_, e7 := sampler.ShouldAudit(room, genesis, "bad|job", worker, "ep", 0)
	pipeRejected := errOf(e1) && errOf(e2) && errOf(e3) && errOf(e4) && errOf(e5) && errOf(e6) && errOf(e7)

	_, n1 := sampler.ValidateIdentifier("\x00"+job, "jobId")
	_, n2 := sampler.ValidateIdentifier(job+"\x00", "jobId")
	_, n3 := sampler.ValidateIdentifier("\x00"+job+"\x00", "jobId")
	_, n4 := sampler.ValidateIdentifier("  \x00"+job+"  ", "jobId")
	_, n5 := sampler.ValidateEpochEntropy("ep\x00inject", "epochEntropy")
	_, n6 := sampler.SHA256DomainHex("bad\x00dom", []byte("abc"))
	_, n7 := sampler.ShouldAudit(room, genesis, "\x00job", worker, "ep", 10_000)
	nulRejected := errOf(n1) && errOf(n2) && errOf(n3) && errOf(n4) && errOf(n5) && errOf(n6) && errOf(n7)

	vSoh, errSoh := sampler.ValidateIdentifier("\x01"+job, "jobId")
	vUs, errUs := sampler.ValidateIdentifier("\x1f"+job, "jobId")
	c0TrimBypassRejected :=
		sampler.TrimASCIIWhitespace("\x01abc\x1f") == "\x01abc\x1f" &&
			sampler.TrimASCIIWhitespace("\x00abc\x00") == "\x00abc\x00" &&
			sampler.TrimASCIIWhitespace("\u3000abc\u00a0") == "\u3000abc\u00a0" &&
			errSoh == nil && vSoh == "\x01"+job &&
			errUs == nil && vUs == "\x1f"+job &&
			bucketC0Soh != bucketGolden &&
			bucketC0Us != bucketGolden &&
			bucketUnicodeSpace != bucketGolden

	v128, err128 := sampler.ValidateIdentifier("  "+strings.Repeat("x", 128)+"  ", "jobId")
	_, err129 := sampler.ValidateIdentifier(strings.Repeat("x", 129), "jobId")
	_, errE33 := sampler.ValidateIdentifier(emoji33, "jobId")
	_, errWS := sampler.ValidateIdentifier(" \t\r\n\f\v ", "jobId")
	utf8129ByteRejected := err128 == nil && len(v128) == 128 && errOf(err129) && errOf(errE33) && errOf(errWS)

	_, rNeg := sampler.ShouldAudit(room, genesis, job, worker, "ep", -1)
	_, rHigh := sampler.ShouldAudit(room, genesis, job, worker, "ep", 10_001)
	invalidRateRejected := errOf(rNeg) && errOf(rHigh)

	must(pipeRejected && nulRejected && c0TrimBypassRejected && utf8129ByteRejected && invalidRateRejected,
		"all adversarial rejections")

	// 6. 10,000-job statistical uniformity check
	var audited800 uint32
	var bucketSum uint64
	var deciles [10]int
	for i := 0; i < 10_000; i++ {
		b, err := s.Bucket(fmt.Sprintf("job-%d", i), worker, "epoch-sample-test")
		must(err == nil && b < sampler.BpsDenominator, "10k bucket")
		if b < 800 {
			audited800++
		}
		bucketSum += uint64(b)
		deciles[b/1000]++
	}
	var chi2 float64
	for _, c := range deciles {
		diff := float64(c) - 1000.0
		chi2 += (diff * diff) / 1000.0
	}
	uniformityOk := audited800 >= 720 && audited800 <= 880 && chi2 < 21.666
	must(uniformityOk && audited800 == 780 && bucketSum == 50_144_436, "10k uniformity stats")

	fmt.Fprintf(os.Stderr, "[GO] Kairos Audit Sampler Conformance PASS | golden=%d | epoch42=%d | trigger=%d | 10k_audited=%d\n",
		bucketGolden, bucketEpoch42, bucketTrigger, audited800)

	fmt.Printf(
		"{\"spec\":\"kairos-audit-sampler-v1\",\"sha256_kat_ok\":%t,\"bucket_golden_8147\":%d,\"bucket_epoch42_9400\":%d,\"bucket_trigger_356\":%d,\"bucket_ascii_trimmed\":%d,\"bucket_empty_entropy\":%d,\"bucket_c0_soh_non_alias\":%d,\"bucket_c0_us_non_alias\":%d,\"bucket_unicode_space_non_alias\":%d,\"bucket_utf8_128_emoji\":%d,\"bucket_streaming_4096\":%d,\"should_audit_golden_800\":%t,\"should_audit_epoch42_800\":%t,\"should_audit_trigger_800\":%t,\"should_audit_boundary_eq_356\":%t,\"should_audit_boundary_gt_357\":%t,\"should_audit_rate_0\":%t,\"should_audit_rate_10000\":%t,\"founder_lineage_prefix\":\"%s\",\"domain_empty_prefix\":\"%s\",\"pipe_rejected\":%t,\"nul_rejected\":%t,\"c0_trim_bypass_rejected\":%t,\"utf8_129_byte_rejected\":%t,\"invalid_rate_rejected\":%t,\"uniformity_10k_audited_800\":%d,\"uniformity_10k_bucket_sum\":%d,\"uniformity_10k_ok\":%t}\n",
		sha256KatOk, bucketGolden, bucketEpoch42, bucketTrigger,
		bucketAsciiTrimmed, bucketEmptyEntropy,
		bucketC0Soh, bucketC0Us, bucketUnicodeSpace,
		bucketUtf8128, bucketStreaming4096,
		shouldGolden800, shouldEpoch42800, shouldTrigger800,
		shouldBoundaryEq356, shouldBoundaryGt357,
		shouldRate0, shouldRate10000,
		founderPrefix, domainEmptyPrefix,
		pipeRejected, nulRejected, c0TrimBypassRejected,
		utf8129ByteRejected, invalidRateRejected,
		audited800, bucketSum, uniformityOk,
	)
}
