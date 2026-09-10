/**
 * setup.cpp — Implementation of CLF.Setup (VF_Print §3.1).
 *
 * Two entry points:
 *   - setup(params):         CSPRNG-backed, non-deterministic.
 *   - setup_from_seed(...):  reproducible, SHAKE128-driven.
 *
 * Reproducibility strategy (setup_from_seed): the ORRC `Set` and the L
 * fingerprint Pedersen generators are ALL derived from `seed` via
 *   Point p = Point::from_hash(SHAKE128(seed || label || indices || counter))
 * with rejection sampling (skip identity and the base point). Because the
 * counter starts at 0 and increments deterministically, two calls with the
 * same (params, seed) yield byte-for-byte equal CLFPublicSetup.
 *
 * SHAKE128 is provided by OpenSSL 3.x via EVP_shake128() + EVP_DigestFinalXOF.
 */

#include "setup.h"

#include "orrc/commitscheme.hpp"   // orrc::setup, orrc::Set
#include "orrc/crypto.hpp"          // orrc::rand_element
#include "orrc/point.hpp"           // orrc::Point

#include <openssl/evp.h>            // EVP_shake128, EVP_DigestFinalXOF

#include <array>
#include <cstddef>
#include <cstdint>
#include <stdexcept>
#include <string>
#include <vector>

namespace clf {

namespace {

// ---------------------------------------------------------------------------
// SHAKE128 XOF helper (OpenSSL 3.x).
// ---------------------------------------------------------------------------

/// Compute SHAKE128(data) and squeeze `out_len` bytes. `out_len` MUST be ≤ 256
/// to stay within a single SHAKE128 rate block; we only ever use 64 bytes
/// (the input size for orrc::Point::from_hash).
void shake128(const uint8_t* data, std::size_t len,
              uint8_t* out, std::size_t out_len) {
    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    if (ctx == nullptr) {
        throw std::runtime_error("clf::setup: EVP_MD_CTX_new failed");
    }
    if (EVP_DigestInit_ex(ctx, EVP_shake128(), nullptr) != 1) {
        EVP_MD_CTX_free(ctx);
        throw std::runtime_error("clf::setup: EVP_DigestInit_ex(SHAKE128) failed");
    }
    if (EVP_DigestUpdate(ctx, data, len) != 1) {
        EVP_MD_CTX_free(ctx);
        throw std::runtime_error("clf::setup: EVP_DigestUpdate(SHAKE128) failed");
    }
    size_t final_len = out_len;  // OpenSSL 3 EVP_DigestFinalXOF(ctx, out, outlen)
    if (EVP_DigestFinalXOF(ctx, out, out_len) != 1) {
        EVP_MD_CTX_free(ctx);
        throw std::runtime_error("clf::setup: EVP_DigestFinalXOF(SHAKE128) failed");
    }
    (void)final_len;
    EVP_MD_CTX_free(ctx);
}

/// Append a uint64_t in little-endian order to `buf`.
void append_u64_le(std::vector<uint8_t>& buf, uint64_t v) {
    for (std::size_t i = 0; i < sizeof(uint64_t); ++i) {
        buf.push_back(static_cast<uint8_t>((v >> (8 * i)) & 0xFF));
    }
}

/// Append a std::string label to `buf` (used as a domain-separation tag).
void append_label(std::vector<uint8_t>& buf, const std::string& label) {
    buf.insert(buf.end(), label.begin(), label.end());
}

/// Deterministically derive a non-degenerate Ristretto255 point from
/// (seed, label, sub, index). `sub` is a small sub-domain id (e.g., 0/1 for
/// the two rows of g_/f_/h_). Rejection-samples via an incrementing counter
/// to skip identity and the base point (so each Pedersen generator is
/// independent of `set.gen`).
orrc::Point deterministic_point(uint64_t seed,
                                  const std::string& label,
                                  uint64_t sub,
                                  uint64_t index) {
    uint64_t counter = 0;
    while (true) {
        std::vector<uint8_t> buf;
        buf.reserve(sizeof(seed) + label.size() + 2 * sizeof(uint64_t) + sizeof(counter));
        append_u64_le(buf, seed);
        append_label(buf, label);
        append_u64_le(buf, sub);
        append_u64_le(buf, index);
        append_u64_le(buf, counter);

        std::array<uint8_t, 64> h{};
        shake128(buf.data(), buf.size(), h.data(), h.size());
        orrc::Point p = orrc::Point::from_hash(h);
        // Reject identity and the base point: pedersen generators must be
        // independent of `set.gen` (which is always Point::base()).
        if (!p.is_identity() && p != orrc::Point::base()) {
            return p;
        }
        ++counter;
    }
}

/// Build the entire orrc::Set deterministically from (seed, ell1, ell2).
/// Mirrors orrc::setup but replaces rand_element() with deterministic_point().
orrc::Set build_set_from_seed(uint64_t seed,
                                std::size_t ell1, std::size_t ell2) {
    orrc::Set set;
    set.gen = orrc::Point::base();   // matches orrc::setup
    set.l1  = ell1;
    set.l2  = ell2;
    set.g_.assign(2, {});
    set.f_.assign(2, {});
    set.h_.assign(2, {});
    for (std::size_t i = 0; i < ell1; ++i) {
        set.g_[0].push_back(deterministic_point(seed, "CLF_ORRC_G", 0, i));
        set.g_[1].push_back(deterministic_point(seed, "CLF_ORRC_G", 1, i));
    }
    for (std::size_t i = 0; i < ell2; ++i) {
        set.f_[0].push_back(deterministic_point(seed, "CLF_ORRC_F", 0, i));
        set.f_[1].push_back(deterministic_point(seed, "CLF_ORRC_F", 1, i));
        set.h_[0].push_back(deterministic_point(seed, "CLF_ORRC_H", 0, i));
        set.h_[1].push_back(deterministic_point(seed, "CLF_ORRC_H", 1, i));
    }
    return set;
}

}  // namespace

// ===========================================================================
// setup: non-deterministic (CSPRNG) path
// ===========================================================================

CLFPublicSetup setup(const CLFParams& params) {
    if (params.L < 1) {
        throw std::invalid_argument("clf::setup: params.L must be >= 1");
    }
    if (params.ell1 < 1 || params.ell2 < 1) {
        throw std::invalid_argument("clf::setup: ell1/ell2 must be >= 1");
    }

    CLFPublicSetup pp;
    pp.orrc_set = orrc::setup(params.ell1, params.ell2);
    pp.params   = params;

    pp.h_fp.reserve(static_cast<std::size_t>(params.L));
    const orrc::Point& gen = pp.orrc_set.gen;
    while (pp.h_fp.size() < static_cast<std::size_t>(params.L)) {
        orrc::Point h = orrc::rand_element();
        // Reject identity and the base point: a degenerate Pedersen generator
        // would break hiding/binding (VF_Print §4.2 VBE soundness).
        if (!h.is_identity() && !(h == gen)) {
            pp.h_fp.push_back(h);
        }
    }
    return pp;
}

// ===========================================================================
// setup_from_seed: reproducible (SHAKE128) path
// ===========================================================================

CLFPublicSetup setup_from_seed(const CLFParams& params, uint64_t seed) {
    if (params.L < 1) {
        throw std::invalid_argument("clf::setup_from_seed: params.L must be >= 1");
    }
    if (params.ell1 < 1 || params.ell2 < 1) {
        throw std::invalid_argument("clf::setup_from_seed: ell1/ell2 must be >= 1");
    }

    CLFPublicSetup pp;
    pp.orrc_set = build_set_from_seed(seed, params.ell1, params.ell2);
    pp.params   = params;

    pp.h_fp.reserve(static_cast<std::size_t>(params.L));
    for (int l = 0; l < params.L; ++l) {
        // Label "CLF_FP_H" keeps h_fp independent from ORRC's h_ matrix.
        pp.h_fp.push_back(
            deterministic_point(seed, "CLF_FP_H", 0, static_cast<uint64_t>(l)));
    }
    return pp;
}

}  // namespace clf
