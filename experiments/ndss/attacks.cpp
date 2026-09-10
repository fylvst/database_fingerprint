/**
 * attacks.cpp
 */
#include "attacks.h"

#include <random>

namespace bench {

RelationalDatabase attack_bitflip(const RelationalDatabase& db,
                                    double ratio,
                                    uint64_t rng_seed) {
    RelationalDatabase out = db;   // copy
    if (ratio <= 0.0) return out;

    std::mt19937_64 rng(rng_seed);
    std::bernoulli_distribution flip(ratio);

    for (size_t i = 0; i < out.records.size(); ++i) {
        for (size_t t = 0; t < out.domains.size(); ++t) {
            if (!out.domains[t].fingerprint) continue;
            // Flip up to K_t LSBs
            int Kt = out.domains[t].num_bits();
            for (int k = 1; k <= Kt; ++k) {
                if (flip(rng)) {
                    int old = out.get_bit(i, t, k);
                    out.set_bit(i, t, k, old ^ 1);
                }
            }
        }
    }
    return out;
}

RelationalDatabase attack_subset(const RelationalDatabase& db,
                                   double keep_frac,
                                   uint64_t rng_seed) {
    RelationalDatabase out;
    out.domains = db.domains;

    std::mt19937_64 rng(rng_seed);
    std::bernoulli_distribution keep(keep_frac);
    for (const auto& r : db.records) {
        if (keep(rng)) out.records.push_back(r);
    }
    if (out.records.empty()) out.records.push_back(db.records.front());
    return out;
}

RelationalDatabase attack_combined(const RelationalDatabase& db,
                                     double keep_frac,
                                     double flip_ratio,
                                     uint64_t rng_seed) {
    auto sub = attack_subset(db, keep_frac, rng_seed);
    return attack_bitflip(sub, flip_ratio, rng_seed + 1);
}

}  // namespace bench
