/**
 * derive_indices.cpp — Implementation of CLF.DeriveIndices (VF_Print §3.4).
 *
 * For each k ∈ [0, K):
 *   seed_k = HMAC_SHA256(key=Y,
 *                        msg = uint64_be(PK_i) || uint16_be(t_attr)
 *                               || uint8(k) || "INDEX")
 *   l_k    = uint32_be(seed_k[0..4)) mod L
 *
 * Encoding rationale:
 *   - Fixed-width big-endian for PK_i (8B) and t_attr (2B) matches M3's
 *     `derive_raw_seed` and the existing FP `crypto::make_seed`, so the three
 *     derivations share a consistent message layout.
 *   - `k` is one byte, since K ≤ 255 (validated). 1-indexed vs. 0-indexed is
 *     a label-only choice — VF_Print §3.4 writes `k in 0..K`; the original
 *     FP `Algorithm 1` used `k in [1, K]` for LSB numbering. CLF adopts the
 *     0-indexed convention so {l_k} parallels the per-bit VBE proofs in M6
 *     (one VBE proof per k, indexed 0..K-1).
 *   - The "INDEX" tag is a trailing suffix (not prefix) so it cannot collide
 *     with the fixed-width prefix encoding — distinct from M3 "ORRC_SEED"
 *     and M7 "SHAT". HMAC-SHA256 with a fixed key and domain-separated
 *     suffixes is a standard PRF construction (VF_Print §6 Theorem 3 PRF
 *     argument: `HMAC(Y, ·)` is indistinguishable from a random oracle to
 *     any party without Y).
 *
 * The first 4 bytes of seed_k are interpreted big-endian to match the FP
 * `U3 = int.from_bytes(stream[8:12], 'big')` convention (algorithm_analysis
 * §Line 7); this gives a uniform uint32 in [0, 2^32) whose reduction mod L
 * is near-uniform on [0, L) for L | 2^32 or close to it (bias < 2^-32 for
 * L = 128, negligible).
 */

#include "derive_indices.h"

#include <openssl/evp.h>          // EVP_sha256
#include <openssl/hmac.h>         // HMAC

#include <array>
#include <cstdint>
#include <stdexcept>
#include <vector>

namespace clf {

namespace {

/// 32-byte buffer (HMAC-SHA256 output). Mirrors `Bytes32` in commit_entry.h
/// to keep M5 self-contained (no M3 cross-include needed).
using Bytes32 = std::array<uint8_t, 32>;

/// Write a uint64_t in big-endian order into dst[0..7].
inline void write_be64(uint8_t* dst, uint64_t v) {
    for (int i = 7; i >= 0; --i) {
        dst[i] = static_cast<uint8_t>(v & 0xFF);
        v >>= 8;
    }
}

/// Write a uint16_t in big-endian order into dst[0..1].
inline void write_be16(uint8_t* dst, uint16_t v) {
    dst[0] = static_cast<uint8_t>((v >> 8) & 0xFF);
    dst[1] = static_cast<uint8_t>(v & 0xFF);
}

/// Compute HMAC-SHA256(key, msg) → 32 bytes. Throws on failure.
Bytes32 hmac_sha256_raw(const std::vector<uint8_t>& key,
                        const uint8_t* msg, std::size_t msg_len) {
    Bytes32 out{};
    unsigned int out_len = 0;
    uint8_t* ret = HMAC(EVP_sha256(),
                        key.data(),  static_cast<int>(key.size()),
                        msg,         static_cast<int>(msg_len),
                        out.data(),  &out_len);
    if (ret == nullptr || out_len != 32) {
        throw std::runtime_error("clf::derive_indices: HMAC-SHA256 failed");
    }
    return out;
}

/// Read 4 bytes from `buf` as a big-endian uint32_t.
inline uint32_t read_u32_be(const uint8_t* buf) {
    return (static_cast<uint32_t>(buf[0]) << 24) |
           (static_cast<uint32_t>(buf[1]) << 16) |
           (static_cast<uint32_t>(buf[2]) <<  8) |
           (static_cast<uint32_t>(buf[3])      );
}

/// Domain-separation tag (distinct from M3 "ORRC_SEED" and M7 "SHAT").
constexpr char INDEX_TAG[] = "INDEX";

}  // namespace

// ===========================================================================
// derive_indices: K deterministic fingerprint bit-indices from (Y, PK, t).
// ===========================================================================

std::vector<int> derive_indices(const std::vector<uint8_t>& Y,
                                  uint64_t pk_i, uint16_t t_attr,
                                  int K, int L) {
    if (Y.empty()) {
        throw std::invalid_argument(
            "clf::derive_indices: Y must be non-empty");
    }
    if (K < 1) {
        throw std::invalid_argument(
            "clf::derive_indices: K must be >= 1");
    }
    if (L < 1) {
        throw std::invalid_argument(
            "clf::derive_indices: L must be >= 1");
    }
    if (K > 255) {
        // k is encoded as a single byte; values K > 255 would silently wrap
        // and break determinism. K is bounded by ⌈log₂(Δ)⌉+1 in practice,
        // so this guard is defensive only.
        throw std::invalid_argument(
            "clf::derive_indices: K must be <= 255 (single-byte k encoding)");
    }

    constexpr std::size_t TAG_LEN = sizeof(INDEX_TAG) - 1;  // exclude '\0'
    // message = uint64_be(pk_i) || uint16_be(t_attr) || uint8(k) || "INDEX"
    constexpr std::size_t MSG_FIXED = sizeof(uint64_t) + sizeof(uint16_t) + 1;
    std::vector<uint8_t> msg;
    msg.reserve(MSG_FIXED + TAG_LEN);
    msg.resize(MSG_FIXED);
    write_be64(msg.data() + 0, pk_i);
    write_be16(msg.data() + 8, t_attr);
    // msg[10] = k (filled per-iteration below)
    msg.insert(msg.end(), INDEX_TAG, INDEX_TAG + TAG_LEN);

    std::vector<int> indices;
    indices.reserve(static_cast<std::size_t>(K));
    for (int k = 0; k < K; ++k) {
        msg[10] = static_cast<uint8_t>(k);
        Bytes32 seed_k = hmac_sha256_raw(Y, msg.data(), msg.size());
        uint32_t u3 = read_u32_be(seed_k.data());
        int l_k = static_cast<int>(u3 % static_cast<uint32_t>(L));
        indices.push_back(l_k);
    }
    return indices;
}

}  // namespace clf
