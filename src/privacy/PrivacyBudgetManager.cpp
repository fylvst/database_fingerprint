/**
 * PrivacyBudgetManager.cpp
 *
 * Implementation of Algorithms 3 and 4 (SVT-based multi-SP database sharing).
 *
 * Paper: Ji et al., NDSS 2023, Section VI (p.18-22), Theorems 3 & 4.
 */

#include "PrivacyBudgetManager.h"

#include <algorithm>
#include <cmath>
#include <stdexcept>

namespace privacy {

// splitmix64 — used to derive independent 64-bit sub-seeds from the base seed
// and a (id_external, trial, which) triple. This is the standard splitmix64
// algorithm by Sebastiano Vigna; public domain.
static uint64_t splitmix64(uint64_t x) {
    uint64_t z = (x += 0x9E3779B97F4A7C15ULL);
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31);
}

PrivacyBudgetManager::PrivacyBudgetManager(const FingerprintParams& params,
                                           const std::vector<uint8_t>& owner_secret,
                                           uint64_t base_seed)
    : params_(params),
      owner_secret_(owner_secret),
      generator_(owner_secret),
      inserter_(params, owner_secret),
      laplace_(base_seed),
      base_seed_(base_seed) {

    if (owner_secret.empty()) {
        throw std::invalid_argument("PrivacyBudgetManager: owner_secret must not be empty");
    }
    // SVT fields must be populated; we accept zero ε₂/ε₃/Γ only as a
    // convenience for unit tests that want to exercise the SVT loop with
    // no privacy budget — but warn via an exception if the user tries to
    // run Algorithm 3/4 with a degenerate configuration.
    if (params_.epsilon2 <= 0.0 || params_.epsilon3 <= 0.0) {
        throw std::invalid_argument(
            "PrivacyBudgetManager: epsilon2 and epsilon3 must be > 0 "
            "(use FingerprintParams::from_cumulative_budget)");
    }
    if (params_.Gamma <= 0.0) {
        throw std::invalid_argument(
            "PrivacyBudgetManager: Gamma must be > 0");
    }
}

uint64_t
PrivacyBudgetManager::derive_subseed(uint64_t id_external, int trial, int which) const {
    // Mix base_seed, id_external, trial, which into a single 64-bit value.
    // splitmix64 then yields an independent 64-bit sub-seed.
    uint64_t mix = base_seed_
                 ^ (id_external * 0x9E3779B97F4A7C15ULL)
                 ^ (static_cast<uint64_t>(trial) * 0x6A09E667F3BCC909ULL)
                 ^ (static_cast<uint64_t>(which) * 0xBB67AE8584CAA73BULL);
    return splitmix64(mix);
}

double PrivacyBudgetManager::sample_mu(uint64_t id_external, int trial) const {
    // μ ~ Lap(Δ / ε₂)
    laplace_.reseed(derive_subseed(id_external, trial, /*which=*/0));
    return laplace_.sample(static_cast<double>(params_.sensitivity),
                           params_.epsilon2);
}

double PrivacyBudgetManager::sample_rho(uint64_t id_external, int trial) const {
    // ρ ~ Lap(Δ / ε₃)
    laplace_.reseed(derive_subseed(id_external, trial, /*which=*/1));
    return laplace_.sample(static_cast<double>(params_.sensitivity),
                           params_.epsilon3);
}

bool PrivacyBudgetManager::noisy_comparison(double density,
                                              uint64_t id_external,
                                              int trial) const {
    // Paper Algorithm 3 Line 6:  if (density + μ) > (Γ + ρ): accept
    const double mu  = sample_mu(id_external, trial);
    const double rho = sample_rho(id_external, trial);
    return (density + mu) > (params_.Gamma + rho);
}

std::optional<SPRecord>
PrivacyBudgetManager::determine_internal_id(const RelationalDatabase& db,
                                              uint64_t id_external,
                                              int max_trials) const {
    // Effective trial cap: caller override > params.max_trials > hardcoded 100
    int cap = (max_trials > 0) ? max_trials : params_.max_trials;
    if (cap < 1) cap = 100;

    // Algorithm 3 Line 1: derive K_c from the SP's external id
    auto sp_key = generator_.derive_sp_key(id_external);

    // Algorithm 3 Lines 2-7: retry loop
    for (int i = 1; i <= cap; ++i) {
        // Line 2: ID_internal_c = Hash(K_c, i)
        std::string id_internal = generator_.generate_internal_id(sp_key, i);

        // Line 3: M^i_c(R) = Algorithm1(R, Y, ID_internal_c, ε, Δ)
        //                       — privacy cost NOT charged (only density check)
        Fingerprint fp = generator_.generate(id_internal);

        // Line 4: density = ‖M^i_c(R) − R‖_{1,1}
        double density = inserter_.compute_density(db, fp);

        // Lines 5-6: noisy comparison with Laplace noise
        if (noisy_comparison(density, id_external, i)) {
            // ⊤: accept this ID_internal
            return SPRecord{
                id_external,
                id_internal,
                fp,
                i,
                density
            };
        }
        // ⊥: i ← i + 1 and continue
    }

    // Paper notes this should be rare in practice (typically 1–2 trials).
    return std::nullopt;
}

std::vector<std::pair<SPRecord, RelationalDatabase>>
PrivacyBudgetManager::share_with_multiple(const RelationalDatabase& db,
                                           const std::vector<uint64_t>& sp_externals) {
    // Algorithm 4 Line 1: for c = 1 to C:
    std::vector<std::pair<SPRecord, RelationalDatabase>> result;
    result.reserve(sp_externals.size());

    for (uint64_t id_external : sp_externals) {
        // Line 2: [INTERMEDIATE STEP] run Algorithm 3
        auto maybe_record = determine_internal_id(db, id_external);
        if (!maybe_record) {
            // SVT loop exhausted max_trials — re-throw so callers can decide
            // how to handle this (the paper notes this is exceedingly rare).
            throw std::runtime_error(
                "PrivacyBudgetManager::share_with_multiple: "
                "SVT exhausted max_trials for SP " +
                std::to_string(id_external));
        }
        SPRecord record = *maybe_record;

        // Line 3: [KEY DIFFERENCE] M_c(R) = Algorithm1(...) — privacy budget
        //         ε is now CHARGED because the database is SHARED.
        //         We also apply post-processing (paper §VII-A).
        RelationalDatabase fingerprinted =
            inserter_.insert_with_postprocess(db, record.fingerprint, record.id_internal);

        // Line 4: store (c, ID_internal_c, f_c) — we return it to the caller.
        result.emplace_back(record, std::move(fingerprinted));
    }

    return result;
}

}  // namespace privacy
