//! SPDX-License-Identifier: MIT
//! Copyright (c) 2026 Kairos Audit Sampler Contributors
//!
//! kairos_audit_sampler.rs — Standalone Zero-Dependency Rust Delimiter-Hardened
//! Deterministic SHA-256 Spot-Audit Sampler & Conformance Suite (0 external crates).
//!
//! Compile & test:
//!   rustc --test -D warnings kairos_audit_sampler.rs -o kairos_audit_sampler_rs_test && ./kairos_audit_sampler_rs_test
//!   rustc -O -D warnings kairos_audit_sampler.rs -o kairos_audit_sampler_rs && ./kairos_audit_sampler_rs

pub const BPS_DENOMINATOR: u32 = 10_000;
pub const MAX_ID_UTF8_BYTES: usize = 128;
pub const AUDIT_SELECT_PREFIX: &str = "kairos-audit-select-v2";

// ----------------------------------------------------------------------------
// Zero-Dependency Streaming FIPS 180-4 SHA-256
// ----------------------------------------------------------------------------
const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

#[derive(Clone)]
pub struct Sha256 {
    state: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_len: u64,
}

impl Sha256 {
    pub fn new() -> Self {
        Self {
            state: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
            ],
            buf: [0u8; 64],
            buf_len: 0,
            total_len: 0,
        }
    }

    fn compress(state: &mut [u32; 8], block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            let off = i * 4;
            w[i] = u32::from_be_bytes([block[off], block[off + 1], block[off + 2], block[off + 3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
        state[4] = state[4].wrapping_add(e);
        state[5] = state[5].wrapping_add(f);
        state[6] = state[6].wrapping_add(g);
        state[7] = state[7].wrapping_add(h);
    }

    pub fn update(&mut self, mut data: &[u8]) {
        self.total_len = self.total_len.wrapping_add(data.len() as u64);
        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                let block = self.buf;
                Self::compress(&mut self.state, &block);
                self.buf_len = 0;
            }
        }
        while data.len() >= 64 {
            let mut block = [0u8; 64];
            block.copy_from_slice(&data[..64]);
            Self::compress(&mut self.state, &block);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    pub fn finalize(mut self) -> [u8; 32] {
        let bit_len = self.total_len.wrapping_mul(8);
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;
        if self.buf_len > 56 {
            for b in &mut self.buf[self.buf_len..64] {
                *b = 0;
            }
            let block = self.buf;
            Self::compress(&mut self.state, &block);
            self.buf_len = 0;
        }
        for b in &mut self.buf[self.buf_len..56] {
            *b = 0;
        }
        self.buf[56..64].copy_from_slice(&bit_len.to_be_bytes());
        let block = self.buf;
        Self::compress(&mut self.state, &block);

        let mut out = [0u8; 32];
        for (i, word) in self.state.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }

    pub fn digest(data: &[u8]) -> [u8; 32] {
        let mut h = Self::new();
        h.update(data);
        h.finalize()
    }
}

pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

#[inline]
fn is_ascii_whitespace(b: u8) -> bool {
    matches!(b, 0x20 | 0x09 | 0x0a | 0x0b | 0x0c | 0x0d)
}

/// Trims strictly ASCII whitespace (`0x20`, `0x09`, `0x0A`, `0x0B`, `0x0C`, `0x0D`).
/// Note: Rust's built-in `u8::is_ascii_whitespace` omits VT (`0x0B`); this helper matches
/// the exact 6-byte cross-language specification and never strips NUL, C0 controls, or Unicode spaces.
pub fn trim_ascii_whitespace(value: &str) -> &str {
    let bytes = value.as_bytes();
    let mut start = 0usize;
    let mut end = bytes.len();
    while start < end && is_ascii_whitespace(bytes[start]) {
        start += 1;
    }
    while end > start && is_ascii_whitespace(bytes[end - 1]) {
        end -= 1;
    }
    &value[start..end]
}

pub fn validate_identifier<'a>(value: &'a str, label: &str) -> Result<&'a str, String> {
    if value.as_bytes().iter().any(|&b| b == b'|' || b == 0x00) {
        return Err(format!(
            "kairos-audit-sampler: {label} must not contain '|' delimiter or NUL"
        ));
    }
    let trimmed = trim_ascii_whitespace(value);
    if trimmed.is_empty() {
        return Err(format!("kairos-audit-sampler: empty {label}"));
    }
    if trimmed.len() > MAX_ID_UTF8_BYTES {
        return Err(format!(
            "kairos-audit-sampler: {label} exceeds {MAX_ID_UTF8_BYTES} UTF-8 bytes"
        ));
    }
    Ok(trimmed)
}

pub fn validate_epoch_entropy<'a>(value: &'a str, label: &str) -> Result<&'a str, String> {
    if value.as_bytes().iter().any(|&b| b == b'|' || b == 0x00) {
        return Err(format!(
            "kairos-audit-sampler: {label} must not contain '|' delimiter or NUL"
        ));
    }
    Ok(value)
}

fn validate_rate_bps(rate_bps: i32, label: &str) -> Result<u32, String> {
    if !(0..=(BPS_DENOMINATOR as i32)).contains(&rate_bps) {
        return Err(format!(
            "kairos-audit-sampler: {label} must be in [0..{BPS_DENOMINATOR}] (got {rate_bps})"
        ));
    }
    Ok(rate_bps as u32)
}

pub fn sha256_domain_hex(domain: &str, payload: &[u8]) -> Result<String, String> {
    if domain.is_empty() || domain.as_bytes().contains(&0x00) {
        return Err(
            "kairos-audit-sampler: domain must be non-empty and must not contain NUL bytes"
                .to_string(),
        );
    }
    let mut h = Sha256::new();
    h.update(domain.as_bytes());
    h.update(&[0x00]);
    h.update(payload);
    Ok(hex_encode(&h.finalize()))
}

pub fn compute_audit_bucket(
    room: &str,
    genesis_id: &str,
    job_id: &str,
    worker_id: &str,
    epoch_entropy: &str,
) -> Result<u32, String> {
    let r = validate_identifier(room, "room")?;
    let g = validate_identifier(genesis_id, "genesisId")?;
    let j = validate_identifier(job_id, "jobId")?;
    let w = validate_identifier(worker_id, "workerId")?;
    let e = validate_epoch_entropy(epoch_entropy, "epochEntropy")?;

    let mut h = Sha256::new();
    h.update(AUDIT_SELECT_PREFIX.as_bytes());
    h.update(b"|");
    h.update(r.as_bytes());
    h.update(b"|");
    h.update(g.as_bytes());
    h.update(b"|");
    h.update(j.as_bytes());
    h.update(b"|");
    h.update(w.as_bytes());
    h.update(b"|");
    h.update(e.as_bytes());

    let digest = h.finalize();
    let sample = u64::from_be_bytes([
        digest[0], digest[1], digest[2], digest[3], digest[4], digest[5], digest[6], digest[7],
    ]);
    Ok((sample % (BPS_DENOMINATOR as u64)) as u32)
}

pub fn should_audit(
    room: &str,
    genesis_id: &str,
    job_id: &str,
    worker_id: &str,
    epoch_entropy: &str,
    rate_bps: i32,
) -> Result<bool, String> {
    let rate = validate_rate_bps(rate_bps, "rateBps")?;
    let bucket = compute_audit_bucket(room, genesis_id, job_id, worker_id, epoch_entropy)?;
    Ok(bucket < rate)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditDecision {
    pub room: String,
    pub genesis_id: String,
    pub job_id: String,
    pub worker_id: String,
    pub epoch_entropy: String,
    pub bucket: u32,
    pub rate_bps: u32,
    pub audit: bool,
}

#[derive(Debug, Clone)]
pub struct AuditSampler {
    room: String,
    genesis_id: String,
    default_rate_bps: Option<u32>,
}

impl AuditSampler {
    pub fn new(
        room: &str,
        genesis_id: &str,
        default_rate_bps: Option<i32>,
    ) -> Result<Self, String> {
        let r = validate_identifier(room, "room")?.to_string();
        let g = validate_identifier(genesis_id, "genesisId")?.to_string();
        let rate = match default_rate_bps {
            Some(v) => Some(validate_rate_bps(v, "defaultRateBps")?),
            None => None,
        };
        Ok(Self {
            room: r,
            genesis_id: g,
            default_rate_bps: rate,
        })
    }

    pub fn room(&self) -> &str {
        &self.room
    }

    pub fn genesis_id(&self) -> &str {
        &self.genesis_id
    }

    pub fn bucket(
        &self,
        job_id: &str,
        worker_id: &str,
        epoch_entropy: &str,
    ) -> Result<u32, String> {
        compute_audit_bucket(&self.room, &self.genesis_id, job_id, worker_id, epoch_entropy)
    }

    pub fn should_audit(
        &self,
        job_id: &str,
        worker_id: &str,
        epoch_entropy: &str,
        rate_bps: Option<i32>,
    ) -> Result<bool, String> {
        let rate = self.resolve_rate(rate_bps)?;
        should_audit(
            &self.room,
            &self.genesis_id,
            job_id,
            worker_id,
            epoch_entropy,
            rate as i32,
        )
    }

    pub fn evaluate(
        &self,
        job_id: &str,
        worker_id: &str,
        epoch_entropy: &str,
        rate_bps: Option<i32>,
    ) -> Result<AuditDecision, String> {
        let rate = self.resolve_rate(rate_bps)?;
        let j = validate_identifier(job_id, "jobId")?.to_string();
        let w = validate_identifier(worker_id, "workerId")?.to_string();
        let e = validate_epoch_entropy(epoch_entropy, "epochEntropy")?.to_string();
        let b = compute_audit_bucket(&self.room, &self.genesis_id, &j, &w, &e)?;
        Ok(AuditDecision {
            room: self.room.clone(),
            genesis_id: self.genesis_id.clone(),
            job_id: j,
            worker_id: w,
            epoch_entropy: e,
            bucket: b,
            rate_bps: rate,
            audit: b < rate,
        })
    }

    pub fn domain_hash(&self, domain: &str, payload: &[u8]) -> Result<String, String> {
        sha256_domain_hex(domain, payload)
    }

    fn resolve_rate(&self, rate_bps: Option<i32>) -> Result<u32, String> {
        match rate_bps {
            Some(v) => validate_rate_bps(v, "rateBps"),
            None => self.default_rate_bps.ok_or_else(|| {
                "kairos-audit-sampler: rateBps is required when defaultRateBps is not configured"
                    .to_string()
            }),
        }
    }
}

fn run_conformance_suite() -> String {
    const ROOM: &str = "kairos-r4-mainnet";
    const GENESIS: &str = "kairos-genesis-2026-v1";
    const JOB: &str = "job-deterministic-001";
    const WORKER: &str = "peer-alpha-01";

    // 1. FIPS 180-4 SHA-256 KATs + domain hash checks
    assert_eq!(
        hex_encode(&Sha256::digest(b"")),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        hex_encode(&Sha256::digest(b"abc")),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(
        hex_encode(&Sha256::digest(
            b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
        )),
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
    );
    let domain_empty_hex = sha256_domain_hex("domain", b"").expect("domain empty");
    assert_eq!(
        domain_empty_hex,
        "9e8180f661aa5bc6db1c0baf864124f18afc6185c8c4695eb014337c03e8e747"
    );
    assert_ne!(
        sha256_domain_hex("a", b"bc").unwrap(),
        sha256_domain_hex("ab", b"c").unwrap()
    );
    assert!(sha256_domain_hex("", b"abc").is_err());
    assert!(sha256_domain_hex("bad\0dom", b"abc").is_err());
    let sha256_kat_ok = true;

    // 2. Canonical sampling vectors & edge cases
    let sampler = AuditSampler::new(&format!(" {ROOM} "), &format!("\t{GENESIS}\n"), Some(800))
        .expect("sampler");
    assert_eq!(sampler.room(), ROOM);
    assert_eq!(sampler.genesis_id(), GENESIS);

    let bucket_golden = sampler
        .bucket(JOB, WORKER, "epoch-2026-block-26581")
        .unwrap();
    let bucket_epoch42 = sampler.bucket(JOB, WORKER, "epoch-42").unwrap();
    let bucket_trigger = sampler.bucket(JOB, WORKER, "epoch-2026-block-2").unwrap();
    let bucket_ascii_trimmed = compute_audit_bucket(
        &format!(" \t{ROOM}\r\n"),
        &format!("\x0c\x0b{GENESIS} "),
        &format!(" \t\r\n\x0c\x0b{JOB} \t\r\n\x0c\x0b"),
        &format!(" {WORKER}\t"),
        "epoch-2026-block-26581",
    )
    .unwrap();
    let bucket_empty_entropy = sampler.bucket(JOB, WORKER, "").unwrap();
    let c0_soh_job = format!("\x01{JOB}");
    let c0_us_job = format!("\x1f{JOB}");
    let uni_space_job = format!("\u{3000}{JOB}");
    let bucket_c0_soh = sampler
        .bucket(&c0_soh_job, WORKER, "epoch-2026-block-26581")
        .unwrap();
    let bucket_c0_us = sampler
        .bucket(&c0_us_job, WORKER, "epoch-2026-block-26581")
        .unwrap();
    let bucket_unicode_space = sampler
        .bucket(&uni_space_job, WORKER, "epoch-2026-block-26581")
        .unwrap();
    let emoji32 = "😀".repeat(32);
    let emoji33 = "😀".repeat(33);
    assert_eq!(emoji32.len(), 128);
    assert_eq!(emoji33.len(), 132);
    let bucket_utf8_128 = sampler.bucket(&emoji32, WORKER, "epoch-utf8-128").unwrap();
    let bucket_streaming_4096 = sampler.bucket(JOB, WORKER, &"e".repeat(4096)).unwrap();

    assert_eq!(bucket_golden, 8147);
    assert_eq!(bucket_epoch42, 9400);
    assert_eq!(bucket_trigger, 356);
    assert_eq!(bucket_ascii_trimmed, 8147);
    assert_eq!(bucket_empty_entropy, 7214);
    assert_eq!(bucket_c0_soh, 6270);
    assert_eq!(bucket_c0_us, 234);
    assert_eq!(bucket_unicode_space, 6047);
    assert_eq!(bucket_utf8_128, 6978);
    assert_eq!(bucket_streaming_4096, 3974);

    // 3. should_audit & evaluate decisions
    let should_golden_800 = sampler
        .should_audit(JOB, WORKER, "epoch-2026-block-26581", None)
        .unwrap();
    let should_epoch42_800 = sampler.should_audit(JOB, WORKER, "epoch-42", None).unwrap();
    let should_trigger_800 = sampler
        .should_audit(JOB, WORKER, "epoch-2026-block-2", None)
        .unwrap();
    let should_boundary_eq_356 = sampler
        .should_audit(JOB, WORKER, "epoch-2026-block-2", Some(356))
        .unwrap();
    let should_boundary_gt_357 = sampler
        .should_audit(JOB, WORKER, "epoch-2026-block-2", Some(357))
        .unwrap();
    let should_rate_0 = sampler
        .should_audit(JOB, WORKER, "epoch-2026-block-2", Some(0))
        .unwrap();
    let should_rate_10000 = sampler
        .should_audit(JOB, WORKER, "epoch-2026-block-26581", Some(10_000))
        .unwrap();

    let dec = sampler
        .evaluate(&format!(" {JOB} "), &format!(" {WORKER} "), "epoch-2026-block-2", None)
        .unwrap();
    assert_eq!(dec.room, ROOM);
    assert_eq!(dec.genesis_id, GENESIS);
    assert_eq!(dec.job_id, JOB);
    assert_eq!(dec.worker_id, WORKER);
    assert_eq!(dec.epoch_entropy, "epoch-2026-block-2");
    assert_eq!(dec.bucket, 356);
    assert_eq!(dec.rate_bps, 800);
    assert!(dec.audit);

    // 4. Domain-separated NUL-delimited hashing
    let founder_hex = sampler
        .domain_hash("kairos-founder-lineage-v2", format!("{ROOM}|{WORKER}").as_bytes())
        .unwrap();
    assert_eq!(
        founder_hex,
        "cea95e4972e6084acf69912e7a1c3b4f6e56085098959c6098b654bad110b07c"
    );
    let founder_prefix = &founder_hex[..16];
    let domain_empty_prefix = &domain_empty_hex[..16];

    // 5. Adversarial rejections & C0 non-aliasing
    let pipe_rejected = compute_audit_bucket("r|1", GENESIS, JOB, WORKER, "ep").is_err()
        && compute_audit_bucket(ROOM, "g|1", JOB, WORKER, "ep").is_err()
        && compute_audit_bucket(ROOM, GENESIS, "j|1", WORKER, "ep").is_err()
        && compute_audit_bucket(ROOM, GENESIS, JOB, "w|1", "ep").is_err()
        && compute_audit_bucket(ROOM, GENESIS, JOB, WORKER, "e|1").is_err()
        && validate_identifier(" | ", "id").is_err()
        && should_audit(ROOM, GENESIS, "bad|job", WORKER, "ep", 0).is_err();

    let nul_rejected = validate_identifier(&format!("\0{JOB}"), "jobId").is_err()
        && validate_identifier(&format!("{JOB}\0"), "jobId").is_err()
        && validate_identifier(&format!("\0{JOB}\0"), "jobId").is_err()
        && validate_identifier(&format!("  \0{JOB}  "), "jobId").is_err()
        && validate_epoch_entropy("ep\0inject", "epochEntropy").is_err()
        && sha256_domain_hex("bad\0dom", b"abc").is_err()
        && should_audit(ROOM, GENESIS, &format!("\0{JOB}"), WORKER, "ep", 10_000).is_err();

    let c0_trim_bypass_rejected = trim_ascii_whitespace("\x01abc\x1f") == "\x01abc\x1f"
        && trim_ascii_whitespace("\0abc\0") == "\0abc\0"
        && trim_ascii_whitespace("\u{3000}abc\u{00a0}") == "\u{3000}abc\u{00a0}"
        && validate_identifier(&c0_soh_job, "jobId").as_deref() == Ok(c0_soh_job.as_str())
        && validate_identifier(&c0_us_job, "jobId").as_deref() == Ok(c0_us_job.as_str())
        && bucket_c0_soh != bucket_golden
        && bucket_c0_us != bucket_golden
        && bucket_unicode_space != bucket_golden;

    let padded128 = format!("  {}  ", "x".repeat(128));
    let utf8_129_byte_rejected = validate_identifier(&padded128, "jobId")
        .map(|s| s.len() == 128)
        .unwrap_or(false)
        && validate_identifier(&"x".repeat(129), "jobId").is_err()
        && validate_identifier(&emoji33, "jobId").is_err()
        && validate_identifier(" \t\r\n\x0c\x0b ", "jobId").is_err();

    let invalid_rate_rejected = should_audit(ROOM, GENESIS, JOB, WORKER, "ep", -1).is_err()
        && should_audit(ROOM, GENESIS, JOB, WORKER, "ep", 10_001).is_err();

    assert!(
        pipe_rejected
            && nul_rejected
            && c0_trim_bypass_rejected
            && utf8_129_byte_rejected
            && invalid_rate_rejected
    );

    // 6. 10,000-job statistical uniformity check
    let mut audited_800: u32 = 0;
    let mut bucket_sum: u64 = 0;
    let mut deciles = [0u32; 10];
    for i in 0..10_000u32 {
        let b = sampler
            .bucket(&format!("job-{i}"), WORKER, "epoch-sample-test")
            .unwrap();
        assert!(b < BPS_DENOMINATOR);
        if b < 800 {
            audited_800 += 1;
        }
        bucket_sum += b as u64;
        deciles[(b / 1000) as usize] += 1;
    }
    let mut chi2 = 0.0_f64;
    for &c in &deciles {
        let diff = (c as f64) - 1000.0;
        chi2 += (diff * diff) / 1000.0;
    }
    let uniformity_ok = (720..=880).contains(&audited_800) && chi2 < 21.666;
    assert!(uniformity_ok && audited_800 == 780 && bucket_sum == 50_144_436);

    format!(
        "{{\"spec\":\"kairos-audit-sampler-v1\",\"sha256_kat_ok\":{sha256_kat_ok},\"bucket_golden_8147\":{bucket_golden},\"bucket_epoch42_9400\":{bucket_epoch42},\"bucket_trigger_356\":{bucket_trigger},\"bucket_ascii_trimmed\":{bucket_ascii_trimmed},\"bucket_empty_entropy\":{bucket_empty_entropy},\"bucket_c0_soh_non_alias\":{bucket_c0_soh},\"bucket_c0_us_non_alias\":{bucket_c0_us},\"bucket_unicode_space_non_alias\":{bucket_unicode_space},\"bucket_utf8_128_emoji\":{bucket_utf8_128},\"bucket_streaming_4096\":{bucket_streaming_4096},\"should_audit_golden_800\":{should_golden_800},\"should_audit_epoch42_800\":{should_epoch42_800},\"should_audit_trigger_800\":{should_trigger_800},\"should_audit_boundary_eq_356\":{should_boundary_eq_356},\"should_audit_boundary_gt_357\":{should_boundary_gt_357},\"should_audit_rate_0\":{should_rate_0},\"should_audit_rate_10000\":{should_rate_10000},\"founder_lineage_prefix\":\"{founder_prefix}\",\"domain_empty_prefix\":\"{domain_empty_prefix}\",\"pipe_rejected\":{pipe_rejected},\"nul_rejected\":{nul_rejected},\"c0_trim_bypass_rejected\":{c0_trim_bypass_rejected},\"utf8_129_byte_rejected\":{utf8_129_byte_rejected},\"invalid_rate_rejected\":{invalid_rate_rejected},\"uniformity_10k_audited_800\":{audited_800},\"uniformity_10k_bucket_sum\":{bucket_sum},\"uniformity_10k_ok\":{uniformity_ok}}}"
    )
}

fn main() {
    let out = run_conformance_suite();
    eprintln!("[RUST] Kairos Audit Sampler Conformance PASS | golden=8147 | epoch42=9400 | trigger=356 | 10k_audited=780");
    println!("{out}");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_conformance_passes() {
        let json = run_conformance_suite();
        assert!(json.contains("\"bucket_golden_8147\":8147"));
        assert!(json.contains("\"founder_lineage_prefix\":\"cea95e4972e6084a\""));
        assert!(json.contains("\"uniformity_10k_audited_800\":780"));
    }

    #[test]
    fn sampler_without_default_rate_requires_explicit_rate() {
        let s = AuditSampler::new("kairos-r4-mainnet", "kairos-genesis-2026-v1", None).unwrap();
        assert!(s.should_audit("job-deterministic-001", "peer-alpha-01", "ep", None).is_err());
        assert!(s
            .should_audit("job-deterministic-001", "peer-alpha-01", "epoch-2026-block-2", Some(800))
            .unwrap());
    }
}
