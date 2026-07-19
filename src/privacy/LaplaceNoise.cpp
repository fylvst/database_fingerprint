/**
 * LaplaceNoise.cpp
 *
 * Implementation of Laplace noise sampling via inverse-CDF transform.
 */

#include "LaplaceNoise.h"

#include <cmath>
#include <stdexcept>

namespace privacy {

LaplaceNoise::LaplaceNoise(uint64_t seed) : rng_(seed) {}

void LaplaceNoise::reseed(uint64_t seed) {
    rng_.seed(seed);
}

double LaplaceNoise::sample(double sensitivity, double epsilon) {
    if (epsilon <= 0.0) {
        throw std::invalid_argument("LaplaceNoise::sample: epsilon must be > 0");
    }
    if (sensitivity < 0.0) {
        throw std::invalid_argument("LaplaceNoise::sample: sensitivity must be >= 0");
    }

    // Scale b = Δ / ε
    const double scale = sensitivity / epsilon;
    if (scale == 0.0) return 0.0;

    // U ~ Uniform(0, 1). We avoid the exact endpoints 0 and 1 because
    // ln(0) and ln(2·0) would diverge; mt19937_64 → uniform_real_distribution
    // already excludes 1.0 but may return 0.0. We resample if U==0.
    std::uniform_real_distribution<double> uniform(0.0, 1.0);
    double u;
    do {
        u = uniform(rng_);
    } while (u <= 0.0 || u >= 1.0);

    // Inverse-CDF of the Laplace distribution:
    //   X = b · sign(U - 0.5) · ln(1 - 2|U - 0.5|)
    // which is equivalent to:
    //   if U < 0.5: X =  b · ln(2U)        (negative side)
    //   else      : X = -b · ln(2(1 - U))  (positive side)
    if (u < 0.5) {
        return  scale * std::log(2.0 * u);
    } else {
        return -scale * std::log(2.0 * (1.0 - u));
    }
}

}  // namespace privacy
