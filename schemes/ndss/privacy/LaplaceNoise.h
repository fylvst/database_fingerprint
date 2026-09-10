#pragma once
/**
 * LaplaceNoise.h
 *
 * Laplace noise sampler for the Sparse Vector Technique (SVT) used in
 * Algorithms 3 and 4 of the paper.
 *
 * Paper: Ji et al., NDSS 2023, Section VI
 *   Algorithm 3 line 5:  μ_i ~ Lap(Δ / ε₂),  ρ_i ~ Lap(Δ / ε₃)
 *
 * The Laplace distribution Lap(b) has PDF  f(x) = (1 / (2b)) · exp(-|x| / b)
 * and variance 2b². In the DP context the scale parameter is b = sensitivity / ε
 * so that a query with L1-sensitivity Δ is ε-DP.
 *
 * Sampling uses the inverse-CDF method:
 *   U  ~ Uniform(0, 1)
 *   X  =  b · sign(U - 0.5) · ln(1 - 2|U - 0.5|)
 * equivalently
 *   X  =  b · ln(2U)        if U < 0.5
 *   X  = -b · ln(2(1-U))    otherwise
 *
 * Thread-safety: the internal RNG is NOT thread-safe; each thread should
 * construct its own LaplaceNoise instance (e.g., with a distinct seed).
 */

#include <cstdint>
#include <random>

namespace privacy {

class LaplaceNoise {
public:
    /**
     * Construct a Laplace noise sampler with a 64-bit seed.
     *
     * Using a deterministic seed makes SVT reproducible, which is essential
     * for the privacy proof (Algorithm 3 must be re-runnable with the same
     * noise distribution parameters). Different seeds are used across
     * independent noise draws to avoid correlation between μ and ρ.
     *
     * @param seed  64-bit seed for the underlying mt19937_64 RNG
     */
    explicit LaplaceNoise(uint64_t seed);

    /**
     * Draw a single sample from Lap(scale) where scale = sensitivity / epsilon.
     *
     * Paper: "μ_i ~ Lap(Δ/ε₂)" and "ρ_i ~ Lap(Δ/ε₃)"
     *
     * @param sensitivity  Δ — L1 sensitivity of the query
     * @param epsilon       Privacy budget controlling the noise magnitude
     * @return              A sample x with E[x]=0, Var[x] = 2·(Δ/ε)²
     *
     * @throws std::invalid_argument if epsilon <= 0 or sensitivity < 0
     */
    double sample(double sensitivity, double epsilon);

    /**
     * Re-seed the underlying RNG. Useful when the same PrivacyBudgetManager
     * needs to draw independent μ and ρ streams from the same base seed
     * (we derive distinct sub-seeds via splitmix64).
     */
    void reseed(uint64_t seed);

    /**
     * Access the underlying engine (e.g., for deriving sub-streams).
     */
    std::mt19937_64& engine() { return rng_; }
    const std::mt19937_64& engine() const { return rng_; }

private:
    std::mt19937_64 rng_;
};

}  // namespace privacy
