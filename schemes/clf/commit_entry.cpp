/**
 * commit_entry.cpp — Implementation of CLF.CommitEntry (VF_Print §3.2).
 *
 * 1. raw_seed = HMAC_SHA256(key=Y, msg = uint64_be(pk_i)
 *                                || uint16_be(t_attr) || "ORRC_SEED")
 * 2. θ = (s, t_mask) by splitting raw_seed's first ℓ₁+ℓ₂ bits (LSB-first
 *    within each byte, matching orrc::rand_bitstring's bit ordering).
 *
 * The Owner then commits via orrc::commit and signs the commitment, producing
 * a non-repudiable EntryCommitment (Theorem 7). The owner-private `key` (ORRC's
 * random x) is kept so CLF.OpenFP (M7) can call orrc::openldp without re-
 * running commit. OpenSSL is used for HMAC-SHA256 (already a project dep).
 */

#include "commit_entry.h"

#include "orrc/commitscheme.hpp"   // orrc::commit, ver_commit, sign, ver
#include "orrc/scalar.hpp"
#include "orrc/point.hpp"

#include <openssl/evp.h>          // EVP_sha256
#include <openssl/hmac.h>         // HMAC

#include <cstdint>
#include <stdexcept>
#include <string>

namespace clf {

namespace {

/// Write a uint64_t in big-endian order into dst[0..7].
void write_be64(uint8_t* dst, uint64_t v) {
    for (int i = 7; i >= 0; --i) {
        dst[i] = static_cast<uint8_t>(v & 0xFF);
        v >>= 8;
    }
}

/// Write a uint16_t in big-endian order into dst[0..1].
void write_be16(uint8_t* dst, uint16_t v) {
    dst[0] = static_cast<uint8_t>((v >> 8) & 0xFF);
    dst[1] = static_cast<uint8_t>(v & 0xFF);
}

/// Compute HMAC-SHA256(key, msg[0..msg_len)) → 32 bytes. Throws on failure.
Bytes32 hmac_sha256_raw(const std::vector<uint8_t>& key,
                        const uint8_t* msg, std::size_t msg_len) {
    Bytes32 out{};
    unsigned int out_len = 0;
    uint8_t* ret = HMAC(EVP_sha256(),
                        key.data(),  static_cast<int>(key.size()),
                        msg,         static_cast<int>(msg_len),
                        out.data(),  &out_len);
    if (ret == nullptr || out_len != 32) {
        throw std::runtime_error("clf::derive_raw_seed: HMAC-SHA256 failed");
    }
    return out;
}

/// Extract bit `idx` from `buf`, LSB-first within each byte (mirrors
/// orrc::rand_bitstring's ordering in crypto.cpp:62–78).
inline uint8_t bit_lsb_first(const uint8_t* buf, std::size_t idx) {
    return static_cast<uint8_t>((buf[idx / 8] >> (idx % 8)) & 1);
}

/// Domain-separation tag (distinct from "INDEX" in M5 and "SHAT" in M7).
constexpr char ORRC_SEED_TAG[] = "ORRC_SEED";

}  // namespace

// ===========================================================================
// derive_raw_seed: HMAC-SHA256(Y, pk_i || t_attr || "ORRC_SEED")
// ===========================================================================

Bytes32 derive_raw_seed(const std::vector<uint8_t>& Y,
                          uint64_t pk_i, uint16_t t_attr) {
    if (Y.empty()) {
        throw std::invalid_argument("clf::derive_raw_seed: Y must be non-empty");
    }
    // message = uint64_be(pk_i) || uint16_be(t_attr) || "ORRC_SEED"
    constexpr std::size_t TAG_LEN = sizeof(ORRC_SEED_TAG) - 1;  // exclude '\0'
    std::vector<uint8_t> msg;
    msg.reserve(sizeof(uint64_t) + sizeof(uint16_t) + TAG_LEN);
    msg.resize(sizeof(uint64_t) + sizeof(uint16_t));
    write_be64(msg.data() + 0, pk_i);
    write_be16(msg.data() + 8, t_attr);
    msg.insert(msg.end(), ORRC_SEED_TAG, ORRC_SEED_TAG + TAG_LEN);

    return hmac_sha256_raw(Y, msg.data(), msg.size());
}

// ===========================================================================
// derive_theta: split raw_seed into (s, t_mask) of lengths ℓ₁ and ℓ₂
// ===========================================================================

std::pair<std::vector<uint8_t>, std::vector<uint8_t>>
derive_theta(const CLFParams& params,
             const std::vector<uint8_t>& Y,
             uint64_t pk_i, uint16_t t_attr) {
    if (Y.empty()) {
        throw std::invalid_argument("clf::derive_theta: Y must be non-empty");
    }
    const std::size_t ell1 = params.ell1;
    const std::size_t ell2 = params.ell2;
    if (ell1 + ell2 > 32u * 8u) {
        throw std::invalid_argument(
            "clf::derive_theta: ell1 + ell2 exceeds 256-bit HMAC output");
    }

    Bytes32 raw = derive_raw_seed(Y, pk_i, t_attr);

    std::vector<uint8_t> s;
    s.reserve(ell1);
    for (std::size_t i = 0; i < ell1; ++i) {
        s.push_back(bit_lsb_first(raw.data(), i));
    }
    std::vector<uint8_t> t_mask;
    t_mask.reserve(ell2);
    for (std::size_t j = 0; j < ell2; ++j) {
        t_mask.push_back(bit_lsb_first(raw.data(), ell1 + j));
    }
    return {std::move(s), std::move(t_mask)};
}

// ===========================================================================
// commit_entry: deterministic θ → orrc::commit → orrc::sign → EntryCommitment
// ===========================================================================

EntryCommitment commit_entry(const CLFPublicSetup& pp,
                              const std::vector<uint8_t>& Y,
                              const orrc::Scalar& sk_O, const orrc::Point& pk_O,
                              uint64_t pk_i, uint16_t t_attr,
                              const std::vector<uint8_t>& m) {
    if (Y.empty()) {
        throw std::invalid_argument("clf::commit_entry: Y must be non-empty");
    }
    if (m.size() != pp.params.ell2) {
        throw std::invalid_argument(
            "clf::commit_entry: m.size() must equal params.ell2");
    }

    // Step 1: deterministic θ = (s, t_mask) from (Y, PK_i, t_attr).
    auto theta_pair = derive_theta(pp.params, Y, pk_i, t_attr);
    const std::vector<uint8_t>& s      = theta_pair.first;
    const std::vector<uint8_t>& t_mask = theta_pair.second;

    // orrc::commit takes theta = vector<vector<uint8_t>>{s, t}.
    std::vector<std::vector<uint8_t>> theta;
    theta.reserve(2);
    theta.push_back(s);
    theta.push_back(t_mask);

    // Step 2: ORRC.commit → (key, c, π*). `key` is random per call, so c is
    // NOT deterministic across calls — only θ is. The Owner keeps `key` so
    // M7 (OpenFP) can call orrc::openldp without re-running commit.
    orrc::CommitResult cr = orrc::commit(pp.orrc_set, m, theta);
    while (cr.k.is_zero()) cr = orrc::commit(pp.orrc_set, m, theta);

    // Step 3: Schnorr-sign the commitment with the Owner's signing key.
    // The signature makes c non-repudiable (VF_Print Theorem 7).
    orrc::Signature sig = orrc::sign(cr.c, pp.orrc_set.gen, pk_O, sk_O);

    // Step 4: assemble EntryCommitment. s, t_mask are kept owner-private;
    // revealed during Extract (M9) to recover the fingerprint without the
    // original database.
    EntryCommitment ec;
    ec.c       = cr.c;
    ec.pi_star = cr.proof;
    ec.sig     = sig;
    ec.key     = cr.k;
    ec.s       = s;
    ec.t_mask  = t_mask;
    return ec;
}

// ===========================================================================
// verify_entry: any third party can verify (c, π*) and the Schnorr signature.
// ===========================================================================

bool verify_entry(const CLFPublicSetup& pp, const orrc::Point& pk_O,
                  const EntryCommitment& ec) {
    // Check 1: ORRC.VerCommit — well-formed commitment (proves knowledge of x
    // s.t. c.pk = x*gen, a1[i] = x*g[s[i]][i], etc., without revealing θ).
    if (!orrc::ver_commit(pp.orrc_set, ec.c, ec.pi_star)) {
        return false;
    }
    // Check 2: Schnorr.Ver — the commitment was signed by the Owner of pk_O.
    // Non-repudiation layer (Theorem 7): Owner cannot later deny having
    // produced this commitment.
    if (!orrc::ver(ec.c, pp.orrc_set.gen, pk_O, ec.sig)) {
        return false;
    }
    return true;
}

}  // namespace clf
