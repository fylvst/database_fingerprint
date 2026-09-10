#pragma once
/**
 * params.h — Pure parameter derivation functions for the CLF protocol.
 *
 * All functions are stateless and side-effect-free. They consolidate the
 * formulas from:
 *   - NDSS 2023 (Privacy-Preserving Database Fingerprinting) Theorem 1
 *   - ORRC (Cryptographic Commitments on Anonymizable Data) §2.2
 *   - VF_Print_Protocol_Design.md §3.1 and §9.4
 *
 * M1 scope: parameter formulas only. The CLFParams / CLFPublicSetup structs
 * themselves are declared in types.h.
 */

#include "types.h"

#include <cstddef>
#include <cstdint>

namespace clf {

/// Compute the number of LSBs to fingerprint per entry.
/// Formula (NDSS 2023 Theorem 1): K = ⌈log₂(Δ)⌉ + 1
/// Matches FingerprintParams::from_epsilon in schemes/ndss/fingerprint/types.cpp so
/// CLF and FP agree on K for the same Δ:
///   Δ=1 → K=1, Δ=4 → K=3, Δ=15 → K=5
int compute_K_from_delta(int32_t delta);

/// Compute the flip probability p.
/// Formula (NDSS 2023 Theorem 1): p = 1 / (exp(ε/K) + 1)
/// p ∈ (0, 0.5) for any ε > 0. Smaller ε → larger p (stronger privacy).
double compute_p_from_epsilon_K(double epsilon, int K);

/// Compute the ORRC prefix-segment length ℓ₁ from (ε, ℓ₂).
/// Formula (ORRC §2.2): ℓ₁ = ⌈log₂((2^ℓ₂ + e^ε − 1) / (e^ε − 1))⌉
/// Minimum ℓ₁ such that generalized randomized response with (n1=2^ℓ₁,
/// n2=2^ℓ₂) satisfies ε-LDP.
/// Examples: ε=ln 3, ℓ₂=1 → ℓ₁=1 (Warner RR); ε=ln 3, ℓ₂=5 → ℓ₁=5
std::size_t compute_ell1_from_eps_l2(double epsilon, std::size_t ell2);

/// One-stop construction of CLFParams from the paper's inputs.
/// Derives K from Δ, p from (ε, K), ℓ₂ from K (or override), ℓ₁ from (ε, ℓ₂),
/// and D from (L, C). Throws std::invalid_argument on invalid inputs.
///
/// Per VF_Print §9.4, ℓ₂ = K (per-attribute packing) is the default. Callers
/// wanting the per-bit PoC mode (VF_Print §10.1) should pass ell2_override=1.
///
/// @param epsilon        ε > 0
/// @param delta          Δ ≥ 1
/// @param C              Number of SPs (used to derive D)
/// @param L              Fingerprint length in bits (default 128, MD5)
/// @param ell2_override  If non-zero, use this value for ℓ₂ instead of K
CLFParams clf_params_from_paper(double epsilon,
                                  int32_t delta,
                                  int C,
                                  int L = Fingerprint::LENGTH_BITS,
                                  std::size_t ell2_override = 0);

/// Compute the bit-match detection threshold D.
/// Same algorithm as FingerprintParams::compute_detection_threshold
/// (NDSS 2023 Appendix C): minimum D such that the binomial tail
///   Σ_{d=D}^{L} C(L,d) · 0.5^L  <  1/C
/// (false-accusation probability below 1/C). Delegates to the existing FP
/// implementation to guarantee identical outputs.
int compute_detection_threshold(int L, int C);

}  // namespace clf
