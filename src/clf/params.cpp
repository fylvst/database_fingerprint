/**
 * params.cpp — Implementation of CLF parameter derivation functions.
 *
 * Conventions (matches src/fingerprint/types.cpp so CLF and FP share the
 * same K/p for the same (ε, Δ)):
 *   K = ⌈log₂(Δ)⌉ + 1
 *   p = 1 / (exp(ε/K) + 1)
 *   ℓ₁ = ⌈log₂((2^ℓ₂ + e^ε − 1) / (e^ε − 1))⌉   (ORRC §2.2)
 */

#include "params.h"

#include "../fingerprint/types.h"  // FingerprintParams (for compute_detection_threshold parity)

#include <cmath>
#include <stdexcept>

namespace clf {

int compute_K_from_delta(int32_t delta) {
    if (delta < 1) {
        throw std::invalid_argument("compute_K_from_delta: delta must be >= 1");
    }
    // NDSS 2023 Theorem 1: K = ⌈log₂(Δ)⌉ + 1
    int K = static_cast<int>(std::ceil(std::log2(static_cast<double>(delta)))) + 1;
    if (K < 1) K = 1;  // safety guard (Δ = 1 → log2 = 0 → K = 1)
    return K;
}

double compute_p_from_epsilon_K(double epsilon, int K) {
    if (epsilon <= 0.0) {
        throw std::invalid_argument("compute_p_from_epsilon_K: epsilon must be > 0");
    }
    if (K < 1) {
        throw std::invalid_argument("compute_p_from_epsilon_K: K must be >= 1");
    }
    // NDSS 2023 Theorem 1: p = 1 / (exp(ε/K) + 1)
    return 1.0 / (std::exp(epsilon / static_cast<double>(K)) + 1.0);
}

std::size_t compute_ell1_from_eps_l2(double epsilon, std::size_t ell2) {
    if (epsilon <= 0.0) {
        throw std::invalid_argument("compute_ell1_from_eps_l2: epsilon must be > 0");
    }
    if (ell2 < 1) {
        throw std::invalid_argument("compute_ell1_from_eps_l2: ell2 must be >= 1");
    }
    // ORRC §2.2: ℓ₁ = ⌈log₂((2^ℓ₂ + e^ε − 1) / (e^ε − 1))⌉
    const double e_eps       = std::exp(epsilon);
    const double n2_pow      = std::pow(2.0, static_cast<double>(ell2));
    const double numerator   = n2_pow + e_eps - 1.0;
    const double denominator = e_eps - 1.0;
    if (denominator <= 0.0) {
        throw std::invalid_argument(
            "compute_ell1_from_eps_l2: epsilon too small (e^eps - 1 <= 0)");
    }
    const double ratio      = numerator / denominator;
    if (ratio <= 0.0) {
        throw std::invalid_argument(
            "compute_ell1_from_eps_l2: non-positive ratio (numerical issue)");
    }
    long long ell1 = static_cast<long long>(std::ceil(std::log2(ratio)));
    if (ell1 < 1) ell1 = 1;
    return static_cast<std::size_t>(ell1);
}

CLFParams clf_params_from_paper(double epsilon,
                                  int32_t delta,
                                  int C,
                                  int L,
                                  std::size_t ell2_override) {
    if (epsilon <= 0.0) throw std::invalid_argument("clf_params_from_paper: epsilon must be > 0");
    if (delta < 1)      throw std::invalid_argument("clf_params_from_paper: delta must be >= 1");
    if (C < 1)          throw std::invalid_argument("clf_params_from_paper: C must be >= 1");
    if (L < 1)          throw std::invalid_argument("clf_params_from_paper: L must be >= 1");

    CLFParams p{};
    p.epsilon     = epsilon;
    p.sensitivity = delta;
    p.L           = L;
    p.C           = C;
    p.K           = compute_K_from_delta(delta);

    // p < 0.5 required by NDSS 2023 proof (matches FingerprintParams::from_epsilon)
    p.p = compute_p_from_epsilon_K(epsilon, p.K);
    if (p.p >= 0.5) {
        throw std::runtime_error(
            "clf_params_from_paper: p >= 0.5 (epsilon too small for given K)");
    }

    // ℓ₂ default = K (per-attribute packing, VF_Print §9.4); caller can override
    p.ell2 = (ell2_override == 0) ? static_cast<std::size_t>(p.K) : ell2_override;
    p.ell1 = compute_ell1_from_eps_l2(epsilon, p.ell2);
    p.D    = compute_detection_threshold(L, C);
    return p;
}

int compute_detection_threshold(int L, int C) {
    if (L < 1) throw std::invalid_argument("compute_detection_threshold: L must be >= 1");
    if (C < 1) throw std::invalid_argument("compute_detection_threshold: C must be >= 1");
    // Delegate to the existing FP implementation: single source of truth,
    // avoids drift between CLF and FP thresholds (would break M9/M10 traitor ID).
    return FingerprintParams::compute_detection_threshold(L, C);
}

}  // namespace clf
