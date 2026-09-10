#pragma once
/**
 * commit_entry.h — CLF.CommitEntry (VF_Print §3.2): deterministic ORRC θ
 * derivation + non-repudiable per-entry commitment.
 *
 *   raw_seed := HMAC_SHA256(Y, uint64_be(PK_i) || uint16_be(t_attr) || "ORRC_SEED")
 *   θ        := (s = raw_seed[0:ℓ₁], t_mask = raw_seed[ℓ₁:ℓ₁+ℓ₂])
 *   (key, c, π*) := ORRC.Commit(pp.orrc_set, m, θ)
 *   sig      := ORRC.Sign(c, gen, pk_O, sk_O)
 *
 * Key innovation vs. plain ORRC: θ is derived from (Y, PK_i, t_attr) rather
 * than randomly sampled, so `c` is SP-independent and can be published once.
 * The Owner's Schnorr signature (Theorem 7) makes `c` non-repudiable. The
 * owner-private `key` (ORRC's random x) is retained so M7 OpenFP can call
 * orrc::openldp without re-running commit (which would draw a fresh x).
 *
 * M3 scope: derive_raw_seed / derive_theta / commit_entry / verify_entry.
 * Depends on M0 (orrc::commit/ver_commit/sign/ver), M1, M2. No M4+ usage.
 */

#include "types.h"   // CLFParams, CLFPublicSetup, EntryCommitment

#include <array>
#include <cstdint>
#include <utility>   // std::pair
#include <vector>

namespace clf {

/// 32-byte buffer (HMAC-SHA256 output).
using Bytes32 = std::array<uint8_t, 32>;

/// Derive raw 32-byte ORRC seed: `HMAC_SHA256(Y, pk_i_be64 || t_attr_be16 || "ORRC_SEED")`.
/// The "ORRC_SEED" tag keeps this derivation distinct from M5 ("INDEX") and
/// M7 ("SHAT"). Throws std::invalid_argument if Y is empty.
Bytes32 derive_raw_seed(const std::vector<uint8_t>& Y,
                          uint64_t pk_i, uint16_t t_attr);

/// Split raw_seed into θ = (s, t_mask) of lengths ℓ₁ and ℓ₂.
/// Bit ordering is LSB-first within each byte (matches orrc::rand_bitstring
/// so the deterministic θ is marginally indistinguishable from a random θ).
/// Throws std::invalid_argument if Y is empty or ℓ₁+ℓ₂ > 256.
std::pair<std::vector<uint8_t>, std::vector<uint8_t>>
derive_theta(const CLFParams& params,
             const std::vector<uint8_t>& Y,
             uint64_t pk_i, uint16_t t_attr);

/// Commit to a single entry (PK_i, t_attr, m):
/// derive θ → orrc::commit → orrc::sign → EntryCommitment{c, π*, sig, key,
/// s, t_mask}. The owner-private `key` lets M7 OpenFP call orrc::openldp.
/// Throws std::invalid_argument if Y is empty or m.size() != params.ell2.
EntryCommitment commit_entry(const CLFPublicSetup& pp,
                              const std::vector<uint8_t>& Y,
                              const orrc::Scalar& sk_O, const orrc::Point& pk_O,
                              uint64_t pk_i, uint16_t t_attr,
                              const std::vector<uint8_t>& m);

/// Public verification (any third party): returns true iff
///   orrc::ver_commit(pp.orrc_set, ec.c, ec.pi_star)
///   && orrc::ver(ec.c, pp.orrc_set.gen, pk_O, ec.sig)
/// both pass. Does NOT require Y, sk_O, m, or θ̂.
bool verify_entry(const CLFPublicSetup& pp, const orrc::Point& pk_O,
                  const EntryCommitment& ec);

}  // namespace clf
