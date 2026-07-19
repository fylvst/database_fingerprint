#pragma once
/**
 * PrivacyBudgetManager.h
 *
 * Implements Algorithms 3 and 4 of the paper:
 *
 *   Algorithm 3 — DetermineInternalIDforOneSP (SVT intermediate step)
 *     For a single SP c, generate candidate internal IDs ID_internal_c = Hash(K_c, i)
 *     for i = 1, 2, … and accept the first one whose fingerprinted database
 *     passes the noisy density comparison
 *         ‖M^i_c(R) − R‖_{1,1} + μ_i  >  Γ + ρ_i,
 *     where μ_i ~ Lap(Δ/ε₂) and ρ_i ~ Lap(Δ/ε₃).
 *     Achieves (ε₂ + ε₃)-entry-level DP (Theorem 3).
 *
 *   Algorithm 4 — ReleaseMultipleFingerprintedDatabases
 *     Compose Algorithm 3 across C SPs, actually SHARE each accepted
 *     fingerprinted database (with post-processing), and account for the
 *     cumulative privacy loss per Theorem 4:
 *         ε₀ = 2C·ln(1/δ')·(ε + ε₂ + ε₃) + C·ε·(e^ε − 1)
 *              + C·(ε₂+ε₃)·(e^(ε₂+ε₃) − 1),    δ₀ = 2δ'.
 *
 * Paper: Ji et al., NDSS 2023, Section VI (p.18-22).
 *
 * Design notes:
 *  - Each `PrivacyBudgetManager` instance owns one `LaplaceNoise` RNG. The
 *    per-call seeding scheme (splitmix64 of the base seed combined with the
 *    SP id and trial number) guarantees that:
 *      (a) re-running `determine_internal_id` with the same inputs yields the
 *          same accepted ID (essential for traitor identification), and
 *      (b) μ_i and ρ_i are drawn from independent streams.
 *  - The fingerprinted database returned by `share_with_multiple` is
 *    post-processed via `RelationalDatabase::clip_to_domain` (paper §VII-A).
 *  - All SP records (id_internal, fingerprint, trial_count, achieved_density)
 *    are returned to the caller for persistent storage by the database owner.
 */

#include "../fingerprint/fingerprint_generator.h"
#include "../fingerprint/fingerprint_inserter.h"
#include "../fingerprint/types.h"
#include "LaplaceNoise.h"

#include <cstdint>
#include <optional>
#include <utility>
#include <vector>

namespace privacy {

class PrivacyBudgetManager {
public:
    /**
     * Construct a PrivacyBudgetManager.
     *
     * @param params        Must have ε₂, ε₃, Γ, max_trials populated (use
     *                     `FingerprintParams::from_cumulative_budget()`).
     * @param owner_secret  Owner's secret key Y (passed to inserter/generator)
     * @param base_seed     Base RNG seed for Laplace noise streams. Distinct
     *                     seeds yield statistically independent noise draws
     *                     while remaining reproducible.
     */
    PrivacyBudgetManager(const FingerprintParams& params,
                         const std::vector<uint8_t>& owner_secret,
                         uint64_t base_seed = 0x565654485344505ULL);

    // =========================================================================
    // Algorithm 3 — Determine Internal ID for One SP (SVT intermediate step)
    // =========================================================================

    /**
     * Algorithm 3: find an internal ID for a single SP such that the resulting
     * fingerprinted database has density ‖M(R)−R‖_{1,1} > Γ (under SVT noise).
     *
     * Paper Section VI-A:
     *   for i = 1, 2, …:
     *     ID_internal_c = Hash(K_c, i)
     *     M^i_c(R)      = Algorithm1(R, Y, ID_internal_c, ε, Δ)
     *     if ‖M^i_c(R) − R‖_{1,1} + μ_i  >  Γ + ρ_i,  μ_i ~ Lap(Δ/ε₂),
     *                                                       ρ_i ~ Lap(Δ/ε₃):
     *       return ⊤ and accept ID_internal_c
     *     else:
     *       i ← i+1 and continue
     *
     * @param db           Original database R
     * @param id_external  Public SP identifier (input to K_c = HMAC_Y("SP_KEY_"||id))
     * @param max_trials   Safety cap on the trial counter (default = params.max_trials)
     * @return              SPRecord with id_internal, fingerprint, trial_count,
     *                      achieved_density; std::nullopt if max_trials exhausted
     *                      (the paper notes this is exceedingly rare in practice,
     *                       typically 1–2 trials suffice).
     */
    std::optional<SPRecord>
    determine_internal_id(const RelationalDatabase& db,
                          uint64_t id_external,
                          int max_trials = -1) const;

    // =========================================================================
    // Algorithm 4 — Release Multiple Fingerprinted Databases
    // =========================================================================

    /**
     * Algorithm 4: share fingerprinted copies of `db` with each of the C SPs
     * in `sp_externals`, returning the SP records together with the shared
     * (post-processed) databases.
     *
     * Paper Section VI-B:
     *   for c = 1 to C:
     *     [INTERMEDIATE STEP] ID_internal_c = Algorithm 3(db, sp_c)
     *     [KEY DIFFERENCE]     M_c(R) = Algorithm 1(R, Y, ID_internal_c, ε, Δ)
     *                          share M_c(R) with SP_c  →  ε is charged
     *     store (c, ID_internal_c, f_c) in owner's secure records
     *
     * The returned `M_c(R)` copies are post-processed via `clip_to_domain`
     * (paper §VII-A) so no out-of-domain entries are released.
     *
     * @param db            Original database R
     * @param sp_externals  Vector of C external SP identifiers
     * @return              Vector of (SPRecord, fingerprinted_database) pairs,
     *                      in the same order as `sp_externals`. If any SP's
     *                      SVT loop exhausts max_trials, that entry's SPRecord
     *                      is std::nullopt and its database is unmodified.
     */
    std::vector<std::pair<SPRecord, RelationalDatabase>>
    share_with_multiple(const RelationalDatabase& db,
                        const std::vector<uint64_t>& sp_externals);

    // =========================================================================
    // SVT core primitive
    // =========================================================================

    /**
     * Noisy density comparison (Algorithm 3, Line 6):
     *     return (density + μ) > (Γ + ρ)
     *
     * `mu` and `rho` are sampled from Lap(Δ/ε₂) and Lap(Δ/ε₃) respectively,
     * using independent streams seeded from (base_seed, id_external, trial).
     *
     * Exposed publicly so callers can audit / replay individual decisions.
     *
     * @param density      ‖M^i_c(R) − R‖_{1,1}
     * @param id_external  SP identifier (for stream derivation)
     * @param trial        Trial index i (for stream derivation)
     * @return             true (⊤) if the noisy comparison accepts
     */
    bool noisy_comparison(double density,
                          uint64_t id_external,
                          int trial) const;

    // =========================================================================
    // Accessors
    // =========================================================================

    const FingerprintParams&   params()    const { return params_; }
    const FingerprintGenerator& generator() const { return generator_; }
    const FingerprintInserter&  inserter()  const { return inserter_; }

private:
    FingerprintParams          params_;
    std::vector<uint8_t>      owner_secret_;
    FingerprintGenerator      generator_;
    FingerprintInserter       inserter_;
    mutable LaplaceNoise      laplace_;
    uint64_t                  base_seed_;

    /**
     * Derive a 64-bit sub-seed for the (id_external, trial, which) triple,
     * where `which` distinguishes the μ-stream from the ρ-stream.
     *
     * Uses splitmix64 so that distinct (id, trial, which) yield independent
     * 64-bit streams, and the same triple is reproducible.
     */
    uint64_t derive_subseed(uint64_t id_external, int trial, int which) const;

    /**
     * Draw μ ~ Lap(Δ/ε₂) from the stream keyed by (id_external, trial).
     */
    double sample_mu(uint64_t id_external, int trial) const;

    /**
     * Draw ρ ~ Lap(Δ/ε₃) from the stream keyed by (id_external, trial).
     */
    double sample_rho(uint64_t id_external, int trial) const;
};

}  // namespace privacy
