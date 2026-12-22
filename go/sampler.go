// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Kairos Audit Sampler Contributors

// Package sampler provides the zero-dependency Go reference implementation of
// kairos-audit-sampler v1.0.0: delimiter-hardened deterministic SHA-256 spot-audit
// sampling and NUL-delimited domain-separated SHA-256 hashing.
package sampler

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

const (
	// BpsDenominator is 100.00% expressed in basis points ([0, 10000]).
	BpsDenominator = 10_000
	// MaxIDUTF8Bytes is the maximum trimmed identifier length in UTF-8 bytes (128).
	MaxIDUTF8Bytes = 128
	// AuditSelectPrefix is the canonical protocol version prefix.
	AuditSelectPrefix = "kairos-audit-select-v2"
)

var (
	pipeByte = []byte{'|'}
	nulByte  = []byte{0x00}
)

func isASCIIWhitespace(b byte) bool {
	return b == 0x20 || b == 0x09 || b == 0x0a || b == 0x0b || b == 0x0c || b == 0x0d
}

// TrimASCIIWhitespace trims strictly ASCII whitespace (SP, HT, LF, VT, FF, CR).
// Never strips NUL (0x00), C0 controls (0x01..0x08 / 0x0E..0x1F), or Unicode whitespace.
func TrimASCIIWhitespace(value string) string {
	start := 0
	end := len(value)
	for start < end && isASCIIWhitespace(value[start]) {
		start++
	}
	for end > start && isASCIIWhitespace(value[end-1]) {
		end--
	}
	return value[start:end]
}

// ValidateIdentifier rejects '|' and NUL prior to strictly ASCII whitespace trimming,
// rejects empty trimmed values, and caps UTF-8 byte length at MaxIDUTF8Bytes (128).
func ValidateIdentifier(value, label string) (string, error) {
	if label == "" {
		label = "identifier"
	}
	if strings.ContainsAny(value, "|\x00") {
		return "", fmt.Errorf("kairos-audit-sampler: %s must not contain '|' delimiter or NUL", label)
	}
	trimmed := TrimASCIIWhitespace(value)
	if len(trimmed) == 0 {
		return "", fmt.Errorf("kairos-audit-sampler: empty %s", label)
	}
	if len(trimmed) > MaxIDUTF8Bytes {
		return "", fmt.Errorf("kairos-audit-sampler: %s exceeds %d UTF-8 bytes", label, MaxIDUTF8Bytes)
	}
	return trimmed, nil
}

// ValidateEpochEntropy validates epochEntropy: allows "" and arbitrary lengths without trimming,
// while strictly rejecting '|' and NUL bytes.
func ValidateEpochEntropy(value, label string) (string, error) {
	if label == "" {
		label = "epochEntropy"
	}
	if strings.ContainsAny(value, "|\x00") {
		return "", fmt.Errorf("kairos-audit-sampler: %s must not contain '|' delimiter or NUL", label)
	}
	return value, nil
}

func validateRateBps(rateBps int, label string) error {
	if rateBps < 0 || rateBps > BpsDenominator {
		return fmt.Errorf("kairos-audit-sampler: %s must be in [0..%d] (got %d)", label, BpsDenominator, rateBps)
	}
	return nil
}

// SHA256DomainHex computes SHA-256(utf8(domain) || 0x00 || payload) as lowercase hex.
func SHA256DomainHex(domain string, payload []byte) (string, error) {
	if domain == "" || strings.IndexByte(domain, 0x00) >= 0 {
		return "", errors.New("kairos-audit-sampler: domain must be non-empty and must not contain NUL bytes")
	}
	h := sha256.New()
	h.Write([]byte(domain))
	h.Write(nulByte)
	h.Write(payload)
	return hex.EncodeToString(h.Sum(nil)), nil
}

// ComputeAuditBucket computes the deterministic audit sampling bucket in [0, 9999]:
// u64_be(SHA-256("kairos-audit-select-v2|" + room + "|" + genesisID + "|" + jobID + "|" + workerID + "|" + epochEntropy)[0..8]) % 10000.
func ComputeAuditBucket(room, genesisID, jobID, workerID, epochEntropy string) (uint32, error) {
	r, err := ValidateIdentifier(room, "room")
	if err != nil {
		return 0, err
	}
	g, err := ValidateIdentifier(genesisID, "genesisId")
	if err != nil {
		return 0, err
	}
	j, err := ValidateIdentifier(jobID, "jobId")
	if err != nil {
		return 0, err
	}
	w, err := ValidateIdentifier(workerID, "workerId")
	if err != nil {
		return 0, err
	}
	e, err := ValidateEpochEntropy(epochEntropy, "epochEntropy")
	if err != nil {
		return 0, err
	}

	h := sha256.New()
	h.Write([]byte(AuditSelectPrefix))
	h.Write(pipeByte)
	h.Write([]byte(r))
	h.Write(pipeByte)
	h.Write([]byte(g))
	h.Write(pipeByte)
	h.Write([]byte(j))
	h.Write(pipeByte)
	h.Write([]byte(w))
	h.Write(pipeByte)
	h.Write([]byte(e))

	var digest [sha256.Size]byte
	h.Sum(digest[:0])
	sample := binary.BigEndian.Uint64(digest[:8])
	return uint32(sample % BpsDenominator), nil
}

// ShouldAudit returns true iff ComputeAuditBucket(...) < rateBps for rateBps in [0, 10000].
// Always validates all inputs even at 0 or 10000 bps.
func ShouldAudit(room, genesisID, jobID, workerID, epochEntropy string, rateBps int) (bool, error) {
	if err := validateRateBps(rateBps, "rateBps"); err != nil {
		return false, err
	}
	bucket, err := ComputeAuditBucket(room, genesisID, jobID, workerID, epochEntropy)
	if err != nil {
		return false, err
	}
	return bucket < uint32(rateBps), nil
}

// AuditDecision holds the normalized inputs, computed bucket, and audit verdict.
type AuditDecision struct {
	Room         string
	GenesisID    string
	JobID        string
	WorkerID     string
	EpochEntropy string
	Bucket       uint32
	RateBps      int
	Audit        bool
}

// AuditSampler is an immutable room- and genesis-bound deterministic spot-audit sampler.
type AuditSampler struct {
	room           string
	genesisID      string
	defaultRateBps int
	hasDefaultRate bool
}

// NewAuditSampler creates an immutable sampler bound to room and genesisID.
// Pass a negative defaultRateBps only when using NewAuditSamplerWithoutDefaultRate.
func NewAuditSampler(room, genesisID string, defaultRateBps int) (*AuditSampler, error) {
	r, err := ValidateIdentifier(room, "room")
	if err != nil {
		return nil, err
	}
	g, err := ValidateIdentifier(genesisID, "genesisId")
	if err != nil {
		return nil, err
	}
	if err := validateRateBps(defaultRateBps, "defaultRateBps"); err != nil {
		return nil, err
	}
	return &AuditSampler{
		room:           r,
		genesisID:      g,
		defaultRateBps: defaultRateBps,
		hasDefaultRate: true,
	}, nil
}

// NewAuditSamplerWithoutDefaultRate creates a bound sampler requiring explicit rateBps on decisions.
func NewAuditSamplerWithoutDefaultRate(room, genesisID string) (*AuditSampler, error) {
	r, err := ValidateIdentifier(room, "room")
	if err != nil {
		return nil, err
	}
	g, err := ValidateIdentifier(genesisID, "genesisId")
	if err != nil {
		return nil, err
	}
	return &AuditSampler{
		room:           r,
		genesisID:      g,
		hasDefaultRate: false,
	}, nil
}

func (s *AuditSampler) Room() string      { return s.room }
func (s *AuditSampler) GenesisID() string { return s.genesisID }

func (s *AuditSampler) Bucket(jobID, workerID, epochEntropy string) (uint32, error) {
	return ComputeAuditBucket(s.room, s.genesisID, jobID, workerID, epochEntropy)
}

func (s *AuditSampler) ShouldAuditDefault(jobID, workerID, epochEntropy string) (bool, error) {
	if !s.hasDefaultRate {
		return false, errors.New("kairos-audit-sampler: rateBps is required when defaultRateBps is not configured")
	}
	return ShouldAudit(s.room, s.genesisID, jobID, workerID, epochEntropy, s.defaultRateBps)
}

func (s *AuditSampler) ShouldAuditWithRate(jobID, workerID, epochEntropy string, rateBps int) (bool, error) {
	return ShouldAudit(s.room, s.genesisID, jobID, workerID, epochEntropy, rateBps)
}

func (s *AuditSampler) Evaluate(jobID, workerID, epochEntropy string, rateBps int) (AuditDecision, error) {
	if err := validateRateBps(rateBps, "rateBps"); err != nil {
		return AuditDecision{}, err
	}
	j, err := ValidateIdentifier(jobID, "jobId")
	if err != nil {
		return AuditDecision{}, err
	}
	w, err := ValidateIdentifier(workerID, "workerId")
	if err != nil {
		return AuditDecision{}, err
	}
	e, err := ValidateEpochEntropy(epochEntropy, "epochEntropy")
	if err != nil {
		return AuditDecision{}, err
	}
	b, err := ComputeAuditBucket(s.room, s.genesisID, j, w, e)
	if err != nil {
		return AuditDecision{}, err
	}
	return AuditDecision{
		Room:         s.room,
		GenesisID:    s.genesisID,
		JobID:        j,
		WorkerID:     w,
		EpochEntropy: e,
		Bucket:       b,
		RateBps:      rateBps,
		Audit:        b < uint32(rateBps),
	}, nil
}

func (s *AuditSampler) DomainHash(domain string, payload []byte) (string, error) {
	return SHA256DomainHex(domain, payload)
}
