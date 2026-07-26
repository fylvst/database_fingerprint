#pragma once
/**
 * setup.h — CLF.Setup: produce public parameters for the CLF protocol.
 *
 * Implements VF_Print_Protocol_Design.md §3.1:
 *   CLF.Setup(λ, ε, Δ, K, L):
 *     ℓ₂ := K
 *     ℓ₁ := ⌈log₂((2^K + e^ε - 1) / (e^ε - 1))⌉
 *     pp_orrc := ORRC.Setup(λ, ℓ₁, ℓ₂)        // reused in full
 *     h[0..L-1] := [rand_element() for _ in 0..L]   // Pedersen generators
 *     pp := (pp_orrc, {h[l]}, K, L)
 *
 * The L Pedersen generators `h_fp` are DISTINCT from the ORRC `h_` matrix
 * (VF_Print §5.1, M1 types.h): `h_fp` commits to the L-bit fingerprint f_c;
 * `h_` commits to the K-bit perturbation mask t. They MUST NOT be shared.
 *
 * M2 scope: produce CLFPublicSetup. Parameter derivation comes from M1
 * (params.h); CLFParams is assumed already validated by clf_params_from_paper.
 */

#include "types.h"   // CLFParams, CLFPublicSetup

#include <cstdint>

namespace clf {

/// Produce fresh public parameters via orrc::setup + rand_element.
/// `h_fp[l]` are sampled uniformly from the Ristretto255 group, rejecting
/// the identity and `orrc_set.gen` so each Pedersen generator is non-degenerate.
///
/// This call is NON-deterministic (CSPRNG-backed); use setup_from_seed for
/// reproducible public parameters (e.g., tests, benchmarks, audit replays).
CLFPublicSetup setup(const CLFParams& params);

/// Reproducible variant of setup: derives the entire CLFPublicSetup from
/// `seed` using SHAKE128 as the expandable output function. Both the ORRC
/// Set (gen, g_, f_, h_) and the L Pedersen generators `h_fp` are produced
/// deterministically via `orrc::Point::from_hash(SHAKE128(seed, label, index))`,
/// with rejection sampling to avoid identity and the base point.
///
/// Two calls with the same (params, seed) return equal CLFPublicSetup
/// (operator==), enabling byte-for-byte reproducibility.
CLFPublicSetup setup_from_seed(const CLFParams& params, uint64_t seed);

}  // namespace clf
