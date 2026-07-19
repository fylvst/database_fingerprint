#pragma once
/**
 * attacks.h — Attack simulators for robustness experiments (E5).
 *
 * Each attack returns a *mutated copy* of the input database, simulating
 * what a malicious SP might do before leaking the database.
 */
#include "../src/fingerprint/types.h"

#include <cstddef>
#include <cstdint>
#include <vector>

namespace bench {

/// Bit-flipping attack: flip each fingerprintable bit with probability `ratio`.
/// @param ratio    in [0,1]
/// @param rng_seed PRNG seed
RelationalDatabase attack_bitflip(const RelationalDatabase& db,
                                    double ratio,
                                    uint64_t rng_seed = 7);

/// Subset attack: keep only `keep_frac` of records (drop the rest).
/// @param keep_frac in (0,1]
RelationalDatabase attack_subset(const RelationalDatabase& db,
                                   double keep_frac,
                                   uint64_t rng_seed = 7);

/// Combined attack: subset + bitflip.
RelationalDatabase attack_combined(const RelationalDatabase& db,
                                     double keep_frac,
                                     double flip_ratio,
                                     uint64_t rng_seed = 7);

}  // namespace bench
