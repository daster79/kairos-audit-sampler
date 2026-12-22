// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Kairos Audit Sampler Contributors

package sampler

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"sync"
	"testing"
)

const (
	testRoom    = "kairos-r4-mainnet"
	testGenesis = "kairos-genesis-2026-v1"
	testJob     = "job-deterministic-001"
	testWorker  = "peer-alpha-01"
)

func TestGoldenVectorsAndDomainHashing(t *testing.T) {
	shaHex := func(s string) string {
		sum := sha256.Sum256([]byte(s))
		return hex.EncodeToString(sum[:])
	}
	if shaHex("") != "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" {
		t.Fatal("empty SHA-256 KAT mismatch")
	}
	if shaHex("abc") != "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" {
		t.Fatal("abc SHA-256 KAT mismatch")
	}
	if shaHex("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq") !=
		"248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1" {
		t.Fatal("two-block SHA-256 KAT mismatch")
	}

	founder, err := SHA256DomainHex("kairos-founder-lineage-v2", []byte(testRoom+"|"+testWorker))
	if err != nil || founder != "cea95e4972e6084acf69912e7a1c3b4f6e56085098959c6098b654bad110b07c" {
		t.Fatalf("unexpected founder lineage: %q, err=%v", founder, err)
	}
	if founder[:16] != "cea95e4972e6084a" {
		t.Fatalf("unexpected founder prefix: %q", founder[:16])
	}
	emptyDom, err := SHA256DomainHex("domain", nil)
	if err != nil || emptyDom != "9e8180f661aa5bc6db1c0baf864124f18afc6185c8c4695eb014337c03e8e747" {
		t.Fatalf("unexpected empty domain hash: %q, err=%v", emptyDom, err)
	}
	if _, err := SHA256DomainHex("", []byte("abc")); err == nil {
		t.Fatal("expected empty domain error")
	}
	if _, err := SHA256DomainHex("bad\x00dom", []byte("abc")); err == nil {
		t.Fatal("expected NUL domain error")
	}

	cases := []struct {
		entropy string
		bucket  uint32
		audit   bool
	}{
		{"epoch-2026-block-26581", 8147, false},
		{"epoch-42", 9400, false},
		{"epoch-2026-block-2", 356, true},
		{"", 7214, false},
		{strings.Repeat("e", 4096), 3974, false},
	}
	s, err := NewAuditSampler(" "+testRoom+" ", "\t"+testGenesis+"\n", 800)
	if err != nil {
		t.Fatalf("NewAuditSampler: %v", err)
	}
	for _, tc := range cases {
		b, err := s.Bucket(testJob, testWorker, tc.entropy)
		if err != nil {
			t.Fatalf("Bucket(%q): %v", tc.entropy, err)
		}
		if b != tc.bucket {
			t.Fatalf("Bucket(%q) = %d, want %d", tc.entropy, b, tc.bucket)
		}
		a, err := s.ShouldAuditDefault(testJob, testWorker, tc.entropy)
		if err != nil {
			t.Fatalf("ShouldAuditDefault: %v", err)
		}
		if a != tc.audit {
			t.Fatalf("ShouldAuditDefault(%q) = %v, want %v", tc.entropy, a, tc.audit)
		}
	}
}

func TestEdgeGuardsAndC0NonAliasing(t *testing.T) {
	if TrimASCIIWhitespace(" \t\n\r\f\vabc \t\r\n") != "abc" {
		t.Fatal("ASCII trim failed")
	}
	if TrimASCIIWhitespace("\x00abc\x00") != "\x00abc\x00" {
		t.Fatal("NUL must not be stripped")
	}
	if TrimASCIIWhitespace("\x01abc\x1f") != "\x01abc\x1f" {
		t.Fatal("C0 must not be stripped")
	}
	if TrimASCIIWhitespace("\u3000abc\u00a0") != "\u3000abc\u00a0" {
		t.Fatal("Unicode whitespace must not be stripped")
	}

	bSoh, err := ComputeAuditBucket(testRoom, testGenesis, "\x01"+testJob, testWorker, "epoch-2026-block-26581")
	if err != nil || bSoh != 6270 {
		t.Fatalf("C0 SOH bucket = %d, err=%v", bSoh, err)
	}
	bUs, err := ComputeAuditBucket(testRoom, testGenesis, "\x1f"+testJob, testWorker, "epoch-2026-block-26581")
	if err != nil || bUs != 234 {
		t.Fatalf("C0 US bucket = %d, err=%v", bUs, err)
	}
	bUni, err := ComputeAuditBucket(testRoom, testGenesis, "\u3000"+testJob, testWorker, "epoch-2026-block-26581")
	if err != nil || bUni != 6047 {
		t.Fatalf("Unicode space bucket = %d, err=%v", bUni, err)
	}

	emoji32 := strings.Repeat("😀", 32)
	emoji33 := strings.Repeat("😀", 33)
	b128, err := ComputeAuditBucket(testRoom, testGenesis, emoji32, testWorker, "epoch-utf8-128")
	if err != nil || b128 != 6978 {
		t.Fatalf("emoji32 bucket = %d, err=%v", b128, err)
	}
	if _, err := ComputeAuditBucket(testRoom, testGenesis, emoji33, testWorker, "epoch-utf8-128"); err == nil {
		t.Fatal("expected emoji33 > 128 UTF-8 bytes rejection")
	}
	if _, err := ValidateIdentifier(strings.Repeat("x", 129), "jobId"); err == nil {
		t.Fatal("expected 129-byte ASCII rejection")
	}
	for _, bad := range []string{"bad|id", " | ", "\x00job", "job\x00", "  \x00job  ", "", " \t\r\n\f\v "} {
		if _, err := ValidateIdentifier(bad, "jobId"); err == nil {
			t.Fatalf("expected ValidateIdentifier(%q) rejection", bad)
		}
	}
	if _, err := ShouldAudit(testRoom, testGenesis, testJob, testWorker, "ep", -1); err == nil {
		t.Fatal("expected negative rate rejection")
	}
	if _, err := ShouldAudit(testRoom, testGenesis, testJob, testWorker, "ep", 10_001); err == nil {
		t.Fatal("expected >10000 rate rejection")
	}
}

func TestConcurrentUniformity10K(t *testing.T) {
	s, err := NewAuditSampler(testRoom, testGenesis, 800)
	if err != nil {
		t.Fatalf("NewAuditSampler: %v", err)
	}
	// Run concurrently across goroutines to exercise -race safety on shared AuditSampler.
	const workers = 4
	const perWorker = 2500
	var wg sync.WaitGroup
	auditedCounts := make([]int, workers)
	bucketSums := make([]uint64, workers)
	for g := 0; g < workers; g++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			start := idx * perWorker
			end := start + perWorker
			var localAudited int
			var localSum uint64
			for i := start; i < end; i++ {
				b, err := s.Bucket(fmt.Sprintf("job-%d", i), testWorker, "epoch-sample-test")
				if err != nil {
					t.Errorf("Bucket failed: %v", err)
					return
				}
				if b < 800 {
					localAudited++
				}
				localSum += uint64(b)
			}
			auditedCounts[idx] = localAudited
			bucketSums[idx] = localSum
		}(g)
	}
	wg.Wait()
	totalAudited := 0
	var totalSum uint64
	for g := 0; g < workers; g++ {
		totalAudited += auditedCounts[g]
		totalSum += bucketSums[g]
	}
	if totalAudited != 780 || totalSum != 50_144_436 {
		t.Fatalf("unexpected 10k stats: audited=%d sum=%d", totalAudited, totalSum)
	}
}
