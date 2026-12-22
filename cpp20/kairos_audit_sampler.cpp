// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Kairos Audit Sampler Contributors
//
// kairos_audit_sampler.cpp — Standalone Zero-Dependency C++20 Delimiter-Hardened
// Deterministic SHA-256 Spot-Audit Sampler & Conformance Suite.
//
// Compile & run:
//   c++ -std=c++20 -O2 -Wall -Wextra -Werror -fsanitize=address,undefined kairos_audit_sampler.cpp -o kairos_audit_sampler_cpp && ./kairos_audit_sampler_cpp

#include <algorithm>
#include <array>
#include <bit>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>

namespace kairos::sampler {

constexpr int32_t kBpsDenominator = 10'000;
constexpr std::size_t kMaxIdUtf8Bytes = 128;
constexpr std::string_view kAuditSelectPrefix = "kairos-audit-select-v2";

// ----------------------------------------------------------------------------
// Zero-Dependency Streaming FIPS 180-4 SHA-256
// ----------------------------------------------------------------------------
constexpr std::array<uint32_t, 64> kSha256K = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u,
};

class Sha256 {
public:
    Sha256() = default;

    void update(const uint8_t* data, std::size_t len) {
        if (len == 0 || data == nullptr) {
            return;
        }
        total_len_ += static_cast<uint64_t>(len);
        std::size_t offset = 0;

        if (buf_len_ > 0) {
            const std::size_t take = std::min<std::size_t>(64 - buf_len_, len);
            std::memcpy(buf_.data() + buf_len_, data, take);
            buf_len_ += take;
            offset += take;
            if (buf_len_ == 64) {
                compress(buf_.data());
                buf_len_ = 0;
            }
        }
        while (len - offset >= 64) {
            compress(data + offset);
            offset += 64;
        }
        if (offset < len) {
            const std::size_t rem = len - offset;
            std::memcpy(buf_.data(), data + offset, rem);
            buf_len_ = rem;
        }
    }

    void update(std::string_view sv) {
        if (sv.empty() || sv.data() == nullptr) {
            return;
        }
        update(reinterpret_cast<const uint8_t*>(sv.data()), sv.size());
    }

    void update_byte(uint8_t b) {
        update(&b, 1);
    }

    std::array<uint8_t, 32> finalize() {
        const uint64_t bit_len = total_len_ * 8ULL;
        buf_[buf_len_++] = 0x80u;
        if (buf_len_ > 56) {
            std::memset(buf_.data() + buf_len_, 0, 64 - buf_len_);
            compress(buf_.data());
            buf_len_ = 0;
        }
        std::memset(buf_.data() + buf_len_, 0, 56 - buf_len_);
        for (int i = 0; i < 8; ++i) {
            buf_[56 + static_cast<std::size_t>(i)] =
                static_cast<uint8_t>((bit_len >> (56 - 8 * i)) & 0xffu);
        }
        compress(buf_.data());

        std::array<uint8_t, 32> out{};
        for (std::size_t i = 0; i < 8; ++i) {
            out[i * 4 + 0] = static_cast<uint8_t>((state_[i] >> 24) & 0xffu);
            out[i * 4 + 1] = static_cast<uint8_t>((state_[i] >> 16) & 0xffu);
            out[i * 4 + 2] = static_cast<uint8_t>((state_[i] >> 8) & 0xffu);
            out[i * 4 + 3] = static_cast<uint8_t>(state_[i] & 0xffu);
        }
        return out;
    }

    static std::array<uint8_t, 32> digest(std::string_view sv) {
        Sha256 h;
        h.update(sv);
        return h.finalize();
    }

private:
    void compress(const uint8_t* block) {
        std::array<uint32_t, 64> w{};
        for (std::size_t i = 0; i < 16; ++i) {
            const std::size_t off = i * 4;
            w[i] = (static_cast<uint32_t>(block[off + 0]) << 24) |
                   (static_cast<uint32_t>(block[off + 1]) << 16) |
                   (static_cast<uint32_t>(block[off + 2]) << 8) |
                   (static_cast<uint32_t>(block[off + 3]));
        }
        for (std::size_t i = 16; i < 64; ++i) {
            const uint32_t s0 = std::rotr(w[i - 15], 7) ^ std::rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
            const uint32_t s1 = std::rotr(w[i - 2], 17) ^ std::rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }
        uint32_t a = state_[0], b = state_[1], c = state_[2], d = state_[3];
        uint32_t e = state_[4], f = state_[5], g = state_[6], h = state_[7];
        for (std::size_t i = 0; i < 64; ++i) {
            const uint32_t s1 = std::rotr(e, 6) ^ std::rotr(e, 11) ^ std::rotr(e, 25);
            const uint32_t ch = (e & f) ^ ((~e) & g);
            const uint32_t temp1 = h + s1 + ch + kSha256K[i] + w[i];
            const uint32_t s0 = std::rotr(a, 2) ^ std::rotr(a, 13) ^ std::rotr(a, 22);
            const uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            const uint32_t temp2 = s0 + maj;
            h = g; g = f; f = e; e = d + temp1;
            d = c; c = b; b = a; a = temp1 + temp2;
        }
        state_[0] += a; state_[1] += b; state_[2] += c; state_[3] += d;
        state_[4] += e; state_[5] += f; state_[6] += g; state_[7] += h;
    }

    std::array<uint32_t, 8> state_ = {
        0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
        0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u,
    };
    std::array<uint8_t, 64> buf_{};
    std::size_t buf_len_ = 0;
    uint64_t total_len_ = 0;
};

inline std::string hex_encode(const std::array<uint8_t, 32>& bytes) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(64);
    for (uint8_t b : bytes) {
        out.push_back(kHex[(b >> 4) & 0x0fu]);
        out.push_back(kHex[b & 0x0fu]);
    }
    return out;
}

inline constexpr bool is_ascii_whitespace(unsigned char c) {
    return c == 0x20u || c == 0x09u || c == 0x0au || c == 0x0bu || c == 0x0cu || c == 0x0du;
}

inline std::string_view trim_ascii_whitespace(std::string_view sv) {
    while (!sv.empty() && is_ascii_whitespace(static_cast<unsigned char>(sv.front()))) {
        sv.remove_prefix(1);
    }
    while (!sv.empty() && is_ascii_whitespace(static_cast<unsigned char>(sv.back()))) {
        sv.remove_suffix(1);
    }
    return sv;
}

inline std::string validate_identifier(std::string_view value, std::string_view label = "identifier") {
    if (value.find('|') != std::string_view::npos || value.find('\0') != std::string_view::npos) {
        throw std::invalid_argument(
            "kairos-audit-sampler: " + std::string(label) + " must not contain '|' delimiter or NUL");
    }
    const std::string_view trimmed = trim_ascii_whitespace(value);
    if (trimmed.empty()) {
        throw std::invalid_argument("kairos-audit-sampler: empty " + std::string(label));
    }
    if (trimmed.size() > kMaxIdUtf8Bytes) {
        throw std::invalid_argument(
            "kairos-audit-sampler: " + std::string(label) + " exceeds 128 UTF-8 bytes");
    }
    return std::string(trimmed);
}

inline std::string_view validate_epoch_entropy(
    std::string_view value,
    std::string_view label = "epochEntropy"
) {
    if (value.find('|') != std::string_view::npos || value.find('\0') != std::string_view::npos) {
        throw std::invalid_argument(
            "kairos-audit-sampler: " + std::string(label) + " must not contain '|' delimiter or NUL");
    }
    return value;
}

inline void validate_rate_bps(int32_t rate_bps, std::string_view label = "rateBps") {
    if (rate_bps < 0 || rate_bps > kBpsDenominator) {
        throw std::out_of_range(
            "kairos-audit-sampler: " + std::string(label) + " must be in [0..10000]");
    }
}

inline std::string sha256_domain_hex(std::string_view domain, std::string_view payload) {
    if (domain.empty() || domain.find('\0') != std::string_view::npos) {
        throw std::invalid_argument(
            "kairos-audit-sampler: domain must be non-empty and must not contain NUL bytes");
    }
    Sha256 h;
    h.update(domain);
    h.update_byte(0x00u);
    h.update(payload);
    return hex_encode(h.finalize());
}

inline uint32_t compute_audit_bucket(
    std::string_view room,
    std::string_view genesis_id,
    std::string_view job_id,
    std::string_view worker_id,
    std::string_view epoch_entropy
) {
    const std::string r = validate_identifier(room, "room");
    const std::string g = validate_identifier(genesis_id, "genesisId");
    const std::string j = validate_identifier(job_id, "jobId");
    const std::string w = validate_identifier(worker_id, "workerId");
    const std::string_view e = validate_epoch_entropy(epoch_entropy, "epochEntropy");

    Sha256 h;
    h.update(kAuditSelectPrefix);
    h.update_byte(static_cast<uint8_t>('|'));
    h.update(r);
    h.update_byte(static_cast<uint8_t>('|'));
    h.update(g);
    h.update_byte(static_cast<uint8_t>('|'));
    h.update(j);
    h.update_byte(static_cast<uint8_t>('|'));
    h.update(w);
    h.update_byte(static_cast<uint8_t>('|'));
    h.update(e);

    const auto digest = h.finalize();
    uint64_t sample = 0;
    for (std::size_t i = 0; i < 8; ++i) {
        sample = (sample << 8) | static_cast<uint64_t>(digest[i]);
    }
    return static_cast<uint32_t>(sample % static_cast<uint64_t>(kBpsDenominator));
}

inline bool should_audit(
    std::string_view room,
    std::string_view genesis_id,
    std::string_view job_id,
    std::string_view worker_id,
    std::string_view epoch_entropy,
    int32_t rate_bps
) {
    validate_rate_bps(rate_bps, "rateBps");
    return compute_audit_bucket(room, genesis_id, job_id, worker_id, epoch_entropy) <
           static_cast<uint32_t>(rate_bps);
}

struct AuditDecision {
    std::string room;
    std::string genesis_id;
    std::string job_id;
    std::string worker_id;
    std::string epoch_entropy;
    uint32_t bucket = 0;
    int32_t rate_bps = 0;
    bool audit = false;
};

class AuditSampler {
public:
    AuditSampler(
        std::string_view room,
        std::string_view genesis_id,
        std::optional<int32_t> default_rate_bps = std::nullopt
    )
        : room_(validate_identifier(room, "room")),
          genesis_id_(validate_identifier(genesis_id, "genesisId")),
          default_rate_bps_(default_rate_bps) {
        if (default_rate_bps_.has_value()) {
            validate_rate_bps(*default_rate_bps_, "defaultRateBps");
        }
    }

    const std::string& room() const noexcept { return room_; }
    const std::string& genesis_id() const noexcept { return genesis_id_; }
    std::optional<int32_t> default_rate_bps() const noexcept { return default_rate_bps_; }

    uint32_t bucket(
        std::string_view job_id,
        std::string_view worker_id,
        std::string_view epoch_entropy
    ) const {
        return compute_audit_bucket(room_, genesis_id_, job_id, worker_id, epoch_entropy);
    }

    bool should_audit(
        std::string_view job_id,
        std::string_view worker_id,
        std::string_view epoch_entropy,
        std::optional<int32_t> rate_bps = std::nullopt
    ) const {
        const int32_t rate = resolve_rate(rate_bps);
        return kairos::sampler::should_audit(room_, genesis_id_, job_id, worker_id, epoch_entropy, rate);
    }

    AuditDecision evaluate(
        std::string_view job_id,
        std::string_view worker_id,
        std::string_view epoch_entropy,
        std::optional<int32_t> rate_bps = std::nullopt
    ) const {
        const int32_t rate = resolve_rate(rate_bps);
        const std::string j = validate_identifier(job_id, "jobId");
        const std::string w = validate_identifier(worker_id, "workerId");
        const std::string_view e = validate_epoch_entropy(epoch_entropy, "epochEntropy");
        const uint32_t b = compute_audit_bucket(room_, genesis_id_, j, w, e);
        return AuditDecision{room_, genesis_id_, j, w, std::string(e), b, rate, b < static_cast<uint32_t>(rate)};
    }

    std::string domain_hash(std::string_view domain, std::string_view payload) const {
        return sha256_domain_hex(domain, payload);
    }

private:
    int32_t resolve_rate(std::optional<int32_t> rate_bps) const {
        const auto effective = rate_bps.has_value() ? rate_bps : default_rate_bps_;
        if (!effective.has_value()) {
            throw std::out_of_range(
                "kairos-audit-sampler: rateBps is required when defaultRateBps is not configured");
        }
        validate_rate_bps(*effective, "rateBps");
        return *effective;
    }

    std::string room_;
    std::string genesis_id_;
    std::optional<int32_t> default_rate_bps_;
};

} // namespace kairos::sampler

namespace {

inline void must(bool cond, const char* msg) {
    if (!cond) {
        std::cerr << "ASSERTION FAILED: " << msg << "\n";
        std::abort();
    }
}

template <typename Fn>
inline bool throws_exception(Fn&& fn) {
    try {
        fn();
        return false;
    } catch (const std::exception&) {
        return true;
    }
}

} // namespace

int main() {
    using namespace kairos::sampler;

    constexpr std::string_view kRoom = "kairos-r4-mainnet";
    constexpr std::string_view kGenesis = "kairos-genesis-2026-v1";
    constexpr std::string_view kJob = "job-deterministic-001";
    constexpr std::string_view kWorker = "peer-alpha-01";

    // 1. FIPS 180-4 SHA-256 KATs + nullptr/0-len UBSan guard + domain hash checks
    Sha256 null_guard;
    null_guard.update(nullptr, 0);
    null_guard.update(nullptr, 16);
    must(hex_encode(null_guard.finalize()) ==
             "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
         "nullptr/0-len guard produces empty SHA-256");
    must(hex_encode(Sha256::digest("")) ==
             "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
         "sha256 empty KAT");
    must(hex_encode(Sha256::digest("abc")) ==
             "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
         "sha256 abc KAT");
    must(hex_encode(Sha256::digest("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq")) ==
             "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
         "sha256 two-block KAT");

    const std::string domain_empty_hex = sha256_domain_hex("domain", "");
    must(domain_empty_hex == "9e8180f661aa5bc6db1c0baf864124f18afc6185c8c4695eb014337c03e8e747",
         "domain empty hex vector");
    must(sha256_domain_hex("a", "bc") != sha256_domain_hex("ab", "c"),
         "NUL domain boundary separation");
    must(throws_exception([] { (void)sha256_domain_hex("", "abc"); }), "empty domain rejected");
    must(throws_exception([] { (void)sha256_domain_hex(std::string_view("bad\0dom", 7), "abc"); }),
         "NUL domain rejected");
    const bool sha256_kat_ok = true;

    // 2. Canonical sampling vectors & edge cases
    const AuditSampler sampler(" kairos-r4-mainnet ", "\tkairos-genesis-2026-v1\n", 800);
    const uint32_t bucket_golden = sampler.bucket(kJob, kWorker, "epoch-2026-block-26581");
    const uint32_t bucket_epoch42 = sampler.bucket(kJob, kWorker, "epoch-42");
    const uint32_t bucket_trigger = sampler.bucket(kJob, kWorker, "epoch-2026-block-2");
    const uint32_t bucket_ascii_trimmed = compute_audit_bucket(
        " \tkairos-r4-mainnet\r\n",
        "\f\vkairos-genesis-2026-v1 ",
        " \t\r\n\f\vjob-deterministic-001 \t\r\n\f\v",
        " peer-alpha-01\t",
        "epoch-2026-block-26581");
    const uint32_t bucket_empty_entropy = sampler.bucket(kJob, kWorker, "");
    const std::string c0_soh_job = std::string(1, '\x01') + std::string(kJob);
    const std::string c0_us_job = std::string(1, '\x1f') + std::string(kJob);
    const std::string uni_space_job = std::string("\xe3\x80\x80", 3) + std::string(kJob);
    const uint32_t bucket_c0_soh = sampler.bucket(c0_soh_job, kWorker, "epoch-2026-block-26581");
    const uint32_t bucket_c0_us = sampler.bucket(c0_us_job, kWorker, "epoch-2026-block-26581");
    const uint32_t bucket_unicode_space = sampler.bucket(uni_space_job, kWorker, "epoch-2026-block-26581");

    std::string emoji32;
    emoji32.reserve(128);
    for (int i = 0; i < 32; ++i) emoji32.append("\xf0\x9f\x98\x80", 4);
    const std::string emoji33 = emoji32 + std::string("\xf0\x9f\x98\x80", 4);
    const uint32_t bucket_utf8_128 = sampler.bucket(emoji32, kWorker, "epoch-utf8-128");
    const uint32_t bucket_streaming_4096 = sampler.bucket(kJob, kWorker, std::string(4096, 'e'));

    must(bucket_golden == 8147u, "golden 8147");
    must(bucket_epoch42 == 9400u, "epoch42 9400");
    must(bucket_trigger == 356u, "trigger 356");
    must(bucket_ascii_trimmed == 8147u, "ascii trimmed 8147");
    must(bucket_empty_entropy == 7214u, "empty entropy 7214");
    must(bucket_c0_soh == 6270u, "c0 soh 6270");
    must(bucket_c0_us == 234u, "c0 us 234");
    must(bucket_unicode_space == 6047u, "unicode space 6047");
    must(bucket_utf8_128 == 6978u, "utf8 128 emoji 6978");
    must(bucket_streaming_4096 == 3974u, "streaming 4096 3974");

    // 3. should_audit & evaluate decisions
    const bool should_golden_800 = sampler.should_audit(kJob, kWorker, "epoch-2026-block-26581");
    const bool should_epoch42_800 = sampler.should_audit(kJob, kWorker, "epoch-42");
    const bool should_trigger_800 = sampler.should_audit(kJob, kWorker, "epoch-2026-block-2");
    const bool should_boundary_eq_356 = sampler.should_audit(kJob, kWorker, "epoch-2026-block-2", 356);
    const bool should_boundary_gt_357 = sampler.should_audit(kJob, kWorker, "epoch-2026-block-2", 357);
    const bool should_rate_0 = sampler.should_audit(kJob, kWorker, "epoch-2026-block-2", 0);
    const bool should_rate_10000 = sampler.should_audit(kJob, kWorker, "epoch-2026-block-26581", 10'000);

    const AuditDecision dec = sampler.evaluate(" job-deterministic-001 ", " peer-alpha-01 ", "epoch-2026-block-2");
    must(dec.job_id == kJob && dec.worker_id == kWorker && dec.bucket == 356u && dec.audit, "evaluate");

    // 4. Domain-separated NUL-delimited hashing
    const std::string founder_hex =
        sha256_domain_hex("kairos-founder-lineage-v2", "kairos-r4-mainnet|peer-alpha-01");
    must(founder_hex == "cea95e4972e6084acf69912e7a1c3b4f6e56085098959c6098b654bad110b07c",
         "founder lineage exact hex");
    const std::string founder_prefix = founder_hex.substr(0, 16);
    const std::string domain_empty_prefix = domain_empty_hex.substr(0, 16);

    // 5. Adversarial rejections & C0 non-aliasing
    const bool pipe_rejected =
        throws_exception([&] { (void)compute_audit_bucket("r|1", kGenesis, kJob, kWorker, "ep"); }) &&
        throws_exception([&] { (void)compute_audit_bucket(kRoom, "g|1", kJob, kWorker, "ep"); }) &&
        throws_exception([&] { (void)compute_audit_bucket(kRoom, kGenesis, "j|1", kWorker, "ep"); }) &&
        throws_exception([&] { (void)compute_audit_bucket(kRoom, kGenesis, kJob, "w|1", "ep"); }) &&
        throws_exception([&] { (void)compute_audit_bucket(kRoom, kGenesis, kJob, kWorker, "e|1"); }) &&
        throws_exception([] { (void)validate_identifier(" | "); }) &&
        throws_exception([&] { (void)should_audit(kRoom, kGenesis, "bad|job", kWorker, "ep", 0); });

    const std::string lead_nul = std::string(1, '\0') + std::string(kJob);
    const std::string trail_nul = std::string(kJob) + std::string(1, '\0');
    const std::string wrap_nul = std::string(1, '\0') + std::string(kJob) + std::string(1, '\0');
    const std::string space_nul = "  " + lead_nul + "  ";
    const std::string ent_nul("ep\0inject", 9);

    const bool nul_rejected =
        throws_exception([&] { (void)validate_identifier(lead_nul); }) &&
        throws_exception([&] { (void)validate_identifier(trail_nul); }) &&
        throws_exception([&] { (void)validate_identifier(wrap_nul); }) &&
        throws_exception([&] { (void)validate_identifier(space_nul); }) &&
        throws_exception([&] { (void)validate_epoch_entropy(ent_nul); }) &&
        throws_exception([] { (void)sha256_domain_hex(std::string_view("bad\0dom", 7), "abc"); }) &&
        throws_exception([&] { (void)should_audit(kRoom, kGenesis, lead_nul, kWorker, "ep", 10'000); });

    const bool c0_trim_bypass_rejected =
        trim_ascii_whitespace(std::string_view("\x01""abc\x1f", 5)) == std::string_view("\x01""abc\x1f", 5) &&
        trim_ascii_whitespace(std::string_view("\0abc\0", 5)) == std::string_view("\0abc\0", 5) &&
        trim_ascii_whitespace(std::string_view("\xe3\x80\x80""abc\xc2\xa0", 8)) ==
            std::string_view("\xe3\x80\x80""abc\xc2\xa0", 8) &&
        validate_identifier(c0_soh_job) == c0_soh_job &&
        validate_identifier(c0_us_job) == c0_us_job &&
        bucket_c0_soh != bucket_golden &&
        bucket_c0_us != bucket_golden &&
        bucket_unicode_space != bucket_golden;

    const bool utf8_129_byte_rejected =
        validate_identifier("  " + std::string(128, 'x') + "  ") == std::string(128, 'x') &&
        throws_exception([] { (void)validate_identifier(std::string(129, 'x')); }) &&
        throws_exception([&] { (void)validate_identifier(emoji33); }) &&
        throws_exception([] { (void)validate_identifier(" \t\r\n\f\v "); });

    const bool invalid_rate_rejected =
        throws_exception([&] { (void)should_audit(kRoom, kGenesis, kJob, kWorker, "ep", -1); }) &&
        throws_exception([&] { (void)should_audit(kRoom, kGenesis, kJob, kWorker, "ep", 10'001); });

    must(pipe_rejected && nul_rejected && c0_trim_bypass_rejected && utf8_129_byte_rejected &&
             invalid_rate_rejected,
         "all adversarial rejections");

    // 6. 10,000-job statistical uniformity check
    uint32_t audited_800 = 0;
    uint64_t bucket_sum = 0;
    std::array<uint32_t, 10> deciles{};
    for (int i = 0; i < 10'000; ++i) {
        const uint32_t b = sampler.bucket("job-" + std::to_string(i), kWorker, "epoch-sample-test");
        must(b < static_cast<uint32_t>(kBpsDenominator), "bucket < 10000");
        if (b < 800u) audited_800++;
        bucket_sum += b;
        deciles[b / 1000u]++;
    }
    double chi2 = 0.0;
    for (uint32_t c : deciles) {
        const double diff = static_cast<double>(c) - 1000.0;
        chi2 += (diff * diff) / 1000.0;
    }
    const bool uniformity_ok = audited_800 >= 720u && audited_800 <= 880u && chi2 < 21.666;
    must(uniformity_ok && audited_800 == 780u && bucket_sum == 50'144'436ULL, "10k uniformity stats");

    std::cerr << "[C++20] Kairos Audit Sampler Conformance PASS | golden=" << bucket_golden
              << " | epoch42=" << bucket_epoch42 << " | trigger=" << bucket_trigger
              << " | 10k_audited=" << audited_800 << "\n";

    auto bstr = [](bool v) { return v ? "true" : "false"; };
    std::cout << "{"
              << "\"spec\":\"kairos-audit-sampler-v1\","
              << "\"sha256_kat_ok\":" << bstr(sha256_kat_ok) << ","
              << "\"bucket_golden_8147\":" << bucket_golden << ","
              << "\"bucket_epoch42_9400\":" << bucket_epoch42 << ","
              << "\"bucket_trigger_356\":" << bucket_trigger << ","
              << "\"bucket_ascii_trimmed\":" << bucket_ascii_trimmed << ","
              << "\"bucket_empty_entropy\":" << bucket_empty_entropy << ","
              << "\"bucket_c0_soh_non_alias\":" << bucket_c0_soh << ","
              << "\"bucket_c0_us_non_alias\":" << bucket_c0_us << ","
              << "\"bucket_unicode_space_non_alias\":" << bucket_unicode_space << ","
              << "\"bucket_utf8_128_emoji\":" << bucket_utf8_128 << ","
              << "\"bucket_streaming_4096\":" << bucket_streaming_4096 << ","
              << "\"should_audit_golden_800\":" << bstr(should_golden_800) << ","
              << "\"should_audit_epoch42_800\":" << bstr(should_epoch42_800) << ","
              << "\"should_audit_trigger_800\":" << bstr(should_trigger_800) << ","
              << "\"should_audit_boundary_eq_356\":" << bstr(should_boundary_eq_356) << ","
              << "\"should_audit_boundary_gt_357\":" << bstr(should_boundary_gt_357) << ","
              << "\"should_audit_rate_0\":" << bstr(should_rate_0) << ","
              << "\"should_audit_rate_10000\":" << bstr(should_rate_10000) << ","
              << "\"founder_lineage_prefix\":\"" << founder_prefix << "\","
              << "\"domain_empty_prefix\":\"" << domain_empty_prefix << "\","
              << "\"pipe_rejected\":" << bstr(pipe_rejected) << ","
              << "\"nul_rejected\":" << bstr(nul_rejected) << ","
              << "\"c0_trim_bypass_rejected\":" << bstr(c0_trim_bypass_rejected) << ","
              << "\"utf8_129_byte_rejected\":" << bstr(utf8_129_byte_rejected) << ","
              << "\"invalid_rate_rejected\":" << bstr(invalid_rate_rejected) << ","
              << "\"uniformity_10k_audited_800\":" << audited_800 << ","
              << "\"uniformity_10k_bucket_sum\":" << bucket_sum << ","
              << "\"uniformity_10k_ok\":" << bstr(uniformity_ok)
              << "}\n";
    return 0;
}
