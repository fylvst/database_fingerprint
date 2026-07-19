/**
 * types.cpp
 *
 * Implementations of RelationalDatabase and FingerprintParams methods.
 */

#include "types.h"

#include <cmath>
#include <stdexcept>
#include <utility>   // std::pair

// ============================================================================
// RelationalDatabase
// ============================================================================

int RelationalDatabase::get_bit(size_t record_idx,
                                 size_t attr_idx,
                                 int k) const {
    if (record_idx >= records.size()) throw std::out_of_range("get_bit: record_idx");
    if (attr_idx >= domains.size())   throw std::out_of_range("get_bit: attr_idx");
    if (k < 1) throw std::invalid_argument("get_bit: k must be >= 1");

    int32_t val = records[record_idx].attributes[attr_idx];
    // k=1 → bit 0 (LSB), k=2 → bit 1, etc.
    return (val >> (k - 1)) & 1;
}

void RelationalDatabase::set_bit(size_t record_idx,
                                  size_t attr_idx,
                                  int k,
                                  int bit_val) {
    if (record_idx >= records.size()) throw std::out_of_range("set_bit: record_idx");
    if (attr_idx >= domains.size())   throw std::out_of_range("set_bit: attr_idx");
    if (k < 1) throw std::invalid_argument("set_bit: k must be >= 1");

    int32_t& val = records[record_idx].attributes[attr_idx];
    int shift = k - 1;
    if (bit_val) {
        val |= (1 << shift);
    } else {
        val &= ~(1 << shift);
    }
}

double RelationalDatabase::fingerprint_density(
    const RelationalDatabase& original) const {

    if (records.size() != original.records.size()) {
        throw std::invalid_argument("fingerprint_density: size mismatch");
    }
    if (domains.size() != original.domains.size()) {
        throw std::invalid_argument("fingerprint_density: attribute count mismatch");
    }

    double total = 0.0;
    for (size_t i = 0; i < records.size(); ++i) {
        for (size_t t = 0; t < domains.size(); ++t) {
            double diff = std::abs(static_cast<double>(records[i].attributes[t]) -
                                   static_cast<double>(original.records[i].attributes[t]));
            total += diff;
        }
    }
    return total;
}

void RelationalDatabase::clip_to_domain() {
    for (auto& rec : records) {
        for (size_t t = 0; t < domains.size(); ++t) {
            int32_t& val = rec.attributes[t];
            if (val < domains[t].min_val) val = domains[t].min_val;
            if (val > domains[t].max_val) val = domains[t].max_val;
        }
    }
}

// ============================================================================
// FingerprintParams
// ============================================================================

FingerprintParams FingerprintParams::from_epsilon(double epsilon,
                                                   int32_t sensitivity,
                                                   int C) {
    if (epsilon <= 0.0) throw std::invalid_argument("epsilon must be > 0");
    if (sensitivity < 1) throw std::invalid_argument("sensitivity must be >= 1");
    if (C < 1) throw std::invalid_argument("C must be >= 1");

    FingerprintParams p{};
    p.epsilon     = epsilon;
    p.sensitivity = sensitivity;
    p.L           = Fingerprint::LENGTH_BITS;  // 128
    p.C           = C;

    // Theorem 1: K = ceil(log2(Δ)) + 1
    p.K = static_cast<int>(std::ceil(std::log2(static_cast<double>(sensitivity)))) + 1;
    if (p.K < 1) p.K = 1;

    // Theorem 1: p = 1 / (e^(ε/K) + 1)
    p.p = 1.0 / (std::exp(epsilon / static_cast<double>(p.K)) + 1.0);

    // Sanity check: p must be < 0.5 (required by proof, p < 1/2)
    if (p.p >= 0.5) {
        throw std::runtime_error("p >= 0.5: epsilon is too small for given sensitivity");
    }

    // Compute detection threshold D
    p.D = compute_detection_threshold(p.L, C);

    // SVT fields are left at their defaults (0.0 / 100). Callers using
    // Algorithm 3/4 should call from_cumulative_budget() instead, or set
    // these fields explicitly.
    p.max_trials = 100;

    return p;
}

FingerprintParams FingerprintParams::from_cumulative_budget(double target_epsilon0,
                                                            double target_delta0,
                                                            double per_share_eps,
                                                            int32_t delta,
                                                            int num_sps,
                                                            size_t num_records,
                                                            int trial_cap) {
    if (target_epsilon0 <= 0.0) throw std::invalid_argument("epsilon0 must be > 0");
    if (target_delta0 <= 0.0 || target_delta0 >= 1.0)
        throw std::invalid_argument("delta0 must be in (0, 1)");
    if (per_share_eps <= 0.0) throw std::invalid_argument("epsilon must be > 0");
    if (delta < 1) throw std::invalid_argument("sensitivity must be >= 1");
    if (num_sps < 1) throw std::invalid_argument("C must be >= 1");
    if (trial_cap < 1) throw std::invalid_argument("max_trials must be >= 1");

    // δ' = δ₀ / 2
    const double dp = target_delta0 / 2.0;

    // Solve for ε* = ε₂ + ε₃
    const double eps23 = solve_epsilon23(num_sps, dp, target_epsilon0, per_share_eps);
    if (eps23 <= 0.0) {
        throw std::invalid_argument(
            "from_cumulative_budget: no feasible ε₂+ε₃ for the requested ε₀, ε, C, δ'");
    }
    auto [e2, e3] = allocate_epsilon23(eps23);

    // First build base params via from_epsilon, then overlay SVT fields.
    FingerprintParams base = from_epsilon(per_share_eps, delta, num_sps);

    base.epsilon2     = e2;
    base.epsilon3     = e3;
    base.Gamma        = compute_Gamma(delta, base.p, num_records, base.K);
    base.max_trials   = trial_cap;
    base.epsilon0     = target_epsilon0;
    base.delta0       = target_delta0;
    base.delta_prime  = dp;

    return base;
}

double FingerprintParams::compute_Gamma(int32_t delta, double flip_p,
                                          size_t num_records, int k_bits) {
    // Paper Section VII-C:  Γ = (1/2 + 1/√12) · Δ · p · N · K
    // ≈ 0.788675... · Δ · p · N · K
    static const double inv_sqrt12 = 1.0 / std::sqrt(12.0);
    return (0.5 + inv_sqrt12) * static_cast<double>(delta) * flip_p
         * static_cast<double>(num_records) * static_cast<double>(k_bits);
}

std::pair<double, double>
FingerprintParams::compute_cumulative_budget(int num_sps, double dp,
                                              double eps, double eps23) {
    // Theorem 4 (paper p.22):
    //   ε₀ = √(2C·ln(1/δ')) · (ε + ε₂+ε₃) + C·ε·(e^ε − 1)
    //        + C·(ε₂+ε₃)·(e^(ε₂+ε₃) − 1)
    //   δ₀ = 2δ'
    //
    // The √(2C·ln(1/δ')) factor is the standard advanced composition theorem
    // coefficient (Dwork & Roth 2014, Theorem 3.3); the paper applies it to
    // both the C rounds of Algorithm 3 (budget ε₂+ε₃) and the C rounds of
    // Algorithm 1 (budget ε), then sums them via simple composition.
    if (num_sps < 1) throw std::invalid_argument("C must be >= 1");
    if (dp <= 0.0 || dp >= 1.0)
        throw std::invalid_argument("delta_prime must be in (0, 1)");
    if (eps <= 0.0) throw std::invalid_argument("epsilon must be > 0");
    if (eps23 < 0.0) throw std::invalid_argument("epsilon23 must be >= 0");

    const double ln_inv_delta = std::log(1.0 / dp);
    const double sqrt_term    = std::sqrt(2.0 * static_cast<double>(num_sps)
                                          * ln_inv_delta);
    const double exp_eps      = std::exp(eps) - 1.0;
    const double exp_eps23    = std::exp(eps23) - 1.0;

    const double cum_eps = sqrt_term * (eps + eps23)
                          + static_cast<double>(num_sps) * eps * exp_eps
                          + static_cast<double>(num_sps) * eps23 * exp_eps23;
    const double cum_delta = 2.0 * dp;
    return {cum_eps, cum_delta};
}

double FingerprintParams::solve_epsilon23(int num_sps, double dp,
                                           double target_eps0, double eps) {
    // We need ε* such that
    //   √(2C·ln(1/δ'))·(ε + ε*) + C·ε·(e^ε − 1) + C·ε*·(e^ε* − 1) = ε₀
    //
    // Rearranging:
    //   √(2C·ln(1/δ'))·ε* + C·ε*·(e^ε* − 1)
    //       = ε₀ − √(2C·ln(1/δ'))·ε − C·ε·(e^ε − 1)
    //
    // The LHS is strictly monotonically increasing in ε* (for ε* > 0), since
    // its derivative w.r.t. ε* is
    //   √(2C·ln(1/δ')) + C·(e^ε* − 1 + ε*·e^ε*) > 0.
    // Hence bisection is safe.
    if (num_sps < 1) throw std::invalid_argument("solve_epsilon23: C must be >= 1");
    if (dp <= 0.0 || dp >= 1.0)
        throw std::invalid_argument("solve_epsilon23: delta_prime must be in (0, 1)");
    if (eps <= 0.0) throw std::invalid_argument("solve_epsilon23: epsilon must be > 0");
    if (target_eps0 <= 0.0) throw std::invalid_argument("solve_epsilon23: epsilon0 must be > 0");

    const double ln_inv_delta = std::log(1.0 / dp);
    const double sqrt_term    = std::sqrt(2.0 * static_cast<double>(num_sps)
                                          * ln_inv_delta);
    const double rhs = target_eps0
                     - sqrt_term * eps
                     - static_cast<double>(num_sps) * eps * (std::exp(eps) - 1.0);
    if (rhs <= 0.0) {
        // The requested ε₀ is too small to even cover the C rounds of Algorithm 1
        // alone; no positive ε* exists.
        return -1.0;
    }

    // LHS(ε*) = √(2C·ln(1/δ'))·ε* + C·ε*·(e^ε* − 1)
    auto lhs = [num_sps, sqrt_term](double x) {
        return sqrt_term * x
             + static_cast<double>(num_sps) * x * (std::exp(x) - 1.0);
    };

    // Bisection on [0, X_max]. We pick X_max generously; if lhs(X_max) < rhs,
    // we keep doubling until we bracket the root (or hit a safety cap).
    double lo = 0.0;
    double hi = 1.0;
    int    safeguard = 0;
    while (lhs(hi) < rhs && safeguard < 60) {
        hi *= 2.0;
        ++safeguard;
    }
    if (lhs(hi) < rhs) {
        // Could not bracket — return -1.0 to signal infeasibility.
        return -1.0;
    }

    // Bisection to a tight tolerance. lhs is monotone increasing, so the root
    // is unique in [lo, hi].
    for (int iter = 0; iter < 200; ++iter) {
        double mid = 0.5 * (lo + hi);
        double v   = lhs(mid);
        if (v < rhs)      lo = mid;
        else if (v > rhs) hi = mid;
        else              return mid;
        if (hi - lo < 1e-12) break;
    }
    return 0.5 * (lo + hi);
}

std::pair<double, double>
FingerprintParams::allocate_epsilon23(double epsilon_star) {
    if (epsilon_star <= 0.0) {
        throw std::invalid_argument("allocate_epsilon23: epsilon_star must be > 0");
    }
    // Paper Section VI-B: ε₂ = ε₃ = ε*/2 minimises Var(ρ_i − μ_i).
    const double half = epsilon_star / 2.0;
    return {half, half};
}

int FingerprintParams::compute_detection_threshold(int L, int C) {
    // Paper Appendix C:
    // Find minimum D such that P(random L-bit string matches target in >= D positions) < 1/C
    // i.e., sum_{d=D}^{L} C(L,d) * (1/2)^L >= 1/C  (probability of false accusation)
    // We want this probability to be small enough that we can uniquely identify the traitor.
    //
    // ASSUMPTION: We set D as the minimum integer such that the binomial tail
    //   sum_{d=D}^{L} C(L,d) * 0.5^L  <  1/C
    // is satisfied. This follows the paper's Appendix C criterion.

    // Use log-space computation to avoid overflow
    // Compute log of each C(L,d) * 0.5^L using Stirling / log-gamma
    auto log_binom_prob = [&](int d) -> double {
        // log( C(L,d) * 0.5^L )
        double log_comb = 0.0;
        for (int i = 0; i < d; ++i) {
            log_comb += std::log(static_cast<double>(L - i)) - std::log(static_cast<double>(i + 1));
        }
        return log_comb - static_cast<double>(L) * std::log(2.0);
    };

    double threshold_log = std::log(1.0 / static_cast<double>(C));
    // Accumulate tail probability from L down to L/2
    // log_sum_exp trick
    std::vector<double> log_terms(L + 1);
    for (int d = 0; d <= L; ++d) {
        log_terms[d] = log_binom_prob(d);
    }

    // Find D: largest D such that log(sum_{d=D}^{L} ...) >= threshold_log
    for (int D = L / 2; D <= L; ++D) {
        // Compute log(sum_{d=D}^{L} p(d)) using log-sum-exp
        double max_log = log_terms[D];
        for (int d = D + 1; d <= L; ++d) max_log = std::max(max_log, log_terms[d]);

        double sum = 0.0;
        for (int d = D; d <= L; ++d) sum += std::exp(log_terms[d] - max_log);
        double log_prob = max_log + std::log(sum);

        if (log_prob < threshold_log) {
            // D is too high — use D-1 as threshold
            return (D > L / 2) ? D : D + 1;
        }
    }
    return L / 2 + 1;  // fallback: slightly above half
}
