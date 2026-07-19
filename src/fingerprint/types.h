#pragma once
/**
 * types.h
 *
 * Core data types shared across all fingerprinting modules.
 *
 * Paper: Ji et al., NDSS 2023 — Section III (Definitions) and Section IV
 */

#include <array>
#include <cmath>
#include <cstddef>   // size_t
#include <cstdint>
#include <string>
#include <vector>
#include <stdexcept>
#include <utility>   // std::pair

// ============================================================================
// Fingerprint bit-string
// ============================================================================

/**
 * A 128-bit fingerprint bit-string.
 *
 * Paper: "We use MD5 to generate a 128-bits fingerprint string" (footnote 2)
 * f = HMAC_Y(ID_internal)
 *
 * Bit indexing: l ∈ [0, 127]
 *   Byte layout: bit l is at byte (l/8), bit position (7 - l%8) within that byte
 *   (MSB-first within each byte)
 */
struct Fingerprint {
    static constexpr int LENGTH_BITS = 128;
    static constexpr int LENGTH_BYTES = 16;

    std::array<uint8_t, 16> data{};

    /// Get bit at index l ∈ [0, 127]. Returns 0 or 1.
    int get_bit(int l) const {
        if (l < 0 || l >= LENGTH_BITS) throw std::out_of_range("Fingerprint::get_bit");
        return (data[l / 8] >> (7 - l % 8)) & 1;
    }

    /// Set bit at index l to val (0 or 1).
    void set_bit(int l, int val) {
        if (l < 0 || l >= LENGTH_BITS) throw std::out_of_range("Fingerprint::set_bit");
        if (val) {
            data[l / 8] |= static_cast<uint8_t>(1 << (7 - l % 8));
        } else {
            data[l / 8] &= static_cast<uint8_t>(~(1 << (7 - l % 8)));
        }
    }

    /// Count matching bits between two fingerprints.
    int bit_matches(const Fingerprint& other) const {
        int count = 0;
        for (int i = 0; i < LENGTH_BYTES; ++i) {
            uint8_t xor_val = data[i] ^ other.data[i];
            // Count zeros (matches) = 8 - popcount(xor)
            count += 8 - __builtin_popcount(xor_val);
        }
        return count;
    }

    bool operator==(const Fingerprint& o) const { return data == o.data; }
    bool operator!=(const Fingerprint& o) const { return data != o.data; }
};

// ============================================================================
// AttributeDomain: metadata for one column
// ============================================================================

/**
 * Describes the integer domain of one database attribute.
 *
 * Paper: The mechanism operates on integer-encoded attributes.
 * "We assume that the k-th to the last bit of an entry is its k-th insignificant bit."
 * (Section IV-A)
 *
 * K_t = number of bits used to encode this attribute
 * Paper: min(K, K_t) bits per attribute are in the fingerprintable set P
 */
struct AttributeDomain {
    std::string name;       ///< Human-readable column name
    int32_t     min_val;    ///< Minimum integer value in domain
    int32_t     max_val;    ///< Maximum integer value in domain

    /// K_t: bits needed to encode max_val - min_val
    /// ASSUMPTION: K_t = ceil(log2(max_val - min_val + 1)), minimum 1.
    int num_bits() const {
        int range = max_val - min_val;
        if (range <= 0) return 1;
        return static_cast<int>(std::ceil(std::log2(range + 1)));
    }

    bool fingerprint;   ///< Whether this attribute participates in fingerprinting.
                        ///< ASSUMPTION: Label/target columns are excluded by caller.
                        ///< Primary key column is always excluded.

    // ----------------------------------------------------------------------
    // NULL / missing data handling (algorithm_analysis.md Gap 5)
    // ----------------------------------------------------------------------
    //
    // The paper assumes integer-encoded categorical attributes. Real datasets
    // (e.g., UCI Census) contain missing values. We support an optional NULL
    // marker: when `has_null` is true, any attribute value equal to
    // `null_marker` is treated as "missing" and is excluded from the
    // fingerprintable set P (Algorithm 1) and from P̄ (Algorithm 2). This is
    // a conservative choice — NULL entries are not fingerprinted, which
    // preserves privacy (no information is inserted) at the cost of slightly
    // reduced fingerprint density.
    bool     has_null = false;   ///< Whether this column may contain NULLs
    int32_t  null_marker = 0;    ///< Integer value used to encode NULL (e.g. -1)

    /// Returns true if `value` is the NULL marker for this domain.
    bool is_null(int32_t value) const {
        return has_null && value == null_marker;
    }
};

// ============================================================================
// Record: a single database row
// ============================================================================

/**
 * One data record in the relational database.
 *
 * Paper: "Each data record is also associated with a primary key, which is used
 * to uniquely identify that record." (Definition 1)
 * "The primary keys should not be changed if a database is fingerprinted." (Section III)
 *
 * attributes[t] is the integer-encoded value of the t-th non-PK attribute (0-indexed).
 */
struct Record {
    uint64_t             primary_key;   ///< r_i.PrimaryKey — immutable, not fingerprinted
    std::vector<int32_t> attributes;    ///< T integer-encoded attribute values (0-indexed)
};

// ============================================================================
// RelationalDatabase
// ============================================================================

/**
 * A relational database with N records and T fingerprintable attributes.
 *
 * Paper Definition 1: "A relational database denoted as R is a collection of
 * T-tuples. Each tuple represents a data record containing T ordered attributes."
 *
 * Note: T here refers to the number of NON-primary-key attributes.
 */
struct RelationalDatabase {
    std::vector<Record>          records;   ///< N records
    std::vector<AttributeDomain> domains;   ///< T attribute domains (parallel to attributes)

    size_t num_records()    const { return records.size(); }
    size_t num_attributes() const { return domains.size(); }

    /**
     * Get the k-th least significant bit (k is 1-indexed) of attribute t of record i.
     *
     * Paper: r^i_{t,k} = k-th insignificant bit of attribute t of record r^i
     * "the k-th to the last bit of an entry is its k-th insignificant bit"
     *
     * k=1 → LSB (bit 0), k=2 → bit 1, etc.
     *
     * @return 0 or 1
     */
    int get_bit(size_t record_idx, size_t attr_idx, int k) const;

    /**
     * Set the k-th least significant bit of attribute t of record i.
     * k=1 → LSB.
     */
    void set_bit(size_t record_idx, size_t attr_idx, int k, int bit_val);

    /**
     * Compute the L1,1 fingerprint density against the original database.
     *
     * Paper Corollary 1: ‖M(R) - R‖_{1,1} = sum of absolute differences
     */
    double fingerprint_density(const RelationalDatabase& original) const;

    /**
     * Post-process: clip all attribute values to their valid domain range.
     *
     * Paper Section VII-A: "post-process the resulting database M(R) to eliminate
     * entries that are not in the original domain."
     * This is valid due to DP post-processing immunity.
     */
    void clip_to_domain();
};

// ============================================================================
// FingerprintParams: all algorithm parameters
// ============================================================================

/**
 * All tunable parameters for the fingerprinting mechanism.
 *
 * Derived from epsilon and sensitivity per Theorem 1:
 *   K = ceil(log2(Δ)) + 1
 *   p = 1 / (exp(ε/K) + 1)
 *
 * SVT parameters (Algorithm 3 / 4, Section VI of the paper) are optional:
 * single-SP fingerprinting (Algorithm 1 + 2) does not require them. They are
 * populated by `from_cumulative_budget()` when the caller wants to share the
 * database with multiple SPs.
 */
struct FingerprintParams {
    double  epsilon;        ///< Privacy budget ε > 0 (Algorithm 1, entry-level DP)
    int32_t sensitivity;    ///< Δ = database sensitivity (max pairwise entry diff)
    int     K;              ///< Number of LSBs per entry: K = ceil(log2(Δ)) + 1
    double  p;              ///< Flip probability: p = 1 / (e^(ε/K) + 1)
    int     L;              ///< Fingerprint length in bits (= 128, MD5 output)
    int     C;              ///< Number of SPs (used for threshold D and SVT composition)
    int     D;              ///< Bit-match threshold for accusation

    // ----------------------------------------------------------------------
    // SVT (Sparse Vector Technique) parameters — Algorithms 3 & 4
    // ----------------------------------------------------------------------
    //
    // These are populated by `from_cumulative_budget()`. Callers using only
    // Algorithm 1/2 may leave them zero-initialized.
    //
    double  epsilon2 = 0.0;     ///< ε₂ — privacy budget for density noise μ
    double  epsilon3 = 0.0;     ///< ε₃ — privacy budget for threshold noise ρ
    double  Gamma    = 0.0;     ///< Fingerprint density threshold Γ
    int     max_trials = 100;   ///< Cap on SVT retry count (safety; paper observes 1-2)

    // Cumulative privacy budget (Theorem 4) and its δ parameter.
    //   ε₀ = 2C·ln(1/δ')·(ε + ε₂ + ε₃) + C·ε·(e^ε − 1) + C·(ε₂+ε₃)·(e^(ε₂+ε₃) − 1)
    //   δ₀ = 2δ'
    double  epsilon0    = 0.0;  ///< Cumulative privacy budget (Theorem 4)
    double  delta0      = 0.0;  ///< Cumulative δ (Theorem 4)
    double  delta_prime = 0.0;  ///< δ' from advanced composition; δ₀ = 2δ'

    /**
     * Construct params from epsilon and sensitivity.
     * Derives K, p automatically per Theorem 1.
     *
     * SVT fields (epsilon2/3, Gamma, epsilon0, delta0) are left at 0;
     * callers needing Algorithm 3/4 should use `from_cumulative_budget()`.
     *
     * @param epsilon      ε > 0, privacy budget
     * @param sensitivity  Δ ≥ 1
     * @param C            Number of SPs (for computing D)
     */
    static FingerprintParams from_epsilon(double epsilon,
                                          int32_t sensitivity,
                                          int C);

    /**
     * Construct params for Algorithm 4 (multi-SP sharing) from a cumulative
     * privacy budget (ε₀, δ₀) and a chosen per-sharing budget ε.
     *
     * Paper Section VI-B "Privacy budget allocation":
     *   Given ε₀, δ₀ = 2δ', and chosen ε, solve numerically for ε* = ε₂ + ε₃:
     *     2C·ln(1/δ')·ε* + C·ε*·(e^ε* − 1) = ε₀ − 2C·ln(1/δ')·ε − C·ε·(e^ε − 1)
     *   Then allocate ε* optimally: ε₂ = ε₃ = ε* / 2
     *   (this minimises Var(ρ_i − μ_i) = 2·(Δ/ε₂)² + 2·(Δ/ε₃)²).
     *
     * Γ is also computed here (Section VII-C, experimental setup):
     *   Γ = (1/2 + 1/√12) · Δ · p · N · K
     * where N = number of records, K = LSBs per entry.
     *
     * @param epsilon0     ε₀ — cumulative privacy budget across C SPs
     * @param delta0       δ₀ — cumulative DP failure parameter (δ₀ = 2δ')
     * @param epsilon      Per-sharing budget ε used for Algorithm 1
     * @param sensitivity  Δ ≥ 1
     * @param C            Number of SPs to share with
     * @param N            Number of records in the database (for Γ)
     * @param max_trials   Safety cap on SVT retries (default 100)
     */
    static FingerprintParams from_cumulative_budget(double target_epsilon0,
                                                    double target_delta0,
                                                    double per_share_eps,
                                                    int32_t delta,
                                                    int num_sps,
                                                    size_t num_records,
                                                    int trial_cap = 100);

    /**
     * Compute the detection threshold D.
     *
     * Paper Appendix C: find minimum D s.t. C(L, D) * (1/2)^D * (1/2)^(L-D) ≥ 1/C
     * Equivalently: sum_{d=D}^{L} C(L,d) / 2^L ≥ 1/C
     *
     * ASSUMPTION: We use a simple numerical search over D ∈ [L/2, L].
     */
    static int compute_detection_threshold(int L, int C);

    /**
     * Compute the fingerprint density threshold Γ.
     *
     * Paper Section VII-C (experimental setup, p.28):
     *   Γ = (1/2 + 1/√12) · Δ · p · N · K
     *
     * Rationale: ‖M^i_c(R) − R‖_{1,1} is modelled as Uniform[0, Δ·p·N·T] with
     * mean ΔpNT/2 and (per the paper's experimental section) standard deviation
     * ΔpNK/√12. The threshold is mean + one standard deviation, which captures
     * "typical" fingerprint densities; the SVT noisy comparison then accepts an
     * ID when the density exceeds this threshold (under Laplace noise).
     *
     * Note: the paper writes both ΔpNT and ΔpNK in adjacent sentences; the
     * experimental formula explicitly uses K, so we follow that.
     *
     * @param sensitivity  Δ
     * @param p            Flip probability
     * @param N            Number of records
     * @param K            Number of LSBs per entry
     * @return             Γ ≈ 0.789 · Δ · p · N · K
     */
    static double compute_Gamma(int32_t delta, double flip_p,
                                 size_t num_records, int k_bits);

    /**
     * Compute the cumulative privacy budget ε₀ for C SPs (Theorem 4).
     *
     *   ε₀ = 2C·ln(1/δ')·(ε + ε₂ + ε₃) + C·ε·(e^ε − 1) + C·(ε₂+ε₃)·(e^(ε₂+ε₃) − 1)
     *   δ₀ = 2δ'
     *
     * @param C            Number of SPs
     * @param delta_prime  δ' (intermediate parameter; δ₀ = 2δ')
     * @param epsilon      Per-sharing budget ε
     * @param epsilon23    ε₂ + ε₃ (combined SVT budget)
     * @return             (ε₀, δ₀) pair
     */
    static std::pair<double, double>
    compute_cumulative_budget(int num_sps, double dp,
                              double eps, double eps23);

    /**
     * Solve the privacy-budget allocation problem for ε* = ε₂ + ε₃.
     *
     * Paper Section VI-B:
     *   2C·ln(1/δ')·ε* + C·ε*·(e^ε* − 1) = ε₀ − 2C·ln(1/δ')·ε − C·ε·(e^ε − 1)
     *
     * The left-hand side is strictly monotonically increasing in ε* (for
     * ε* > 0), so we solve by bisection.
     *
     * @return             ε* = ε₂ + ε₃, or -1.0 if no feasible solution exists
     *                     (i.e. the requested ε₀ is too small for the chosen ε).
     */
    static double solve_epsilon23(int num_sps, double dp,
                                   double target_eps0, double eps);

    /**
     * Optimal allocation of ε* to ε₂ and ε₃.
     *
     * Paper Section VI-B: minimising Var(ρ_i − μ_i) = 2(Δ/ε₂)² + 2(Δ/ε₃)²
     * subject to ε₂ + ε₃ = ε* gives ε₂ = ε₃ = ε* / 2.
     *
     * @return  (ε₂, ε₃) = (ε* / 2, ε* / 2)
     */
    static std::pair<double, double> allocate_epsilon23(double epsilon_star);
};

// ============================================================================
// SPRecord: stored by the owner for each SP that received a fingerprinted copy
// ============================================================================

/**
 * Per-SP record produced by Algorithm 3 (`determine_internal_id`) and
 * consumed by Algorithm 4 (`share_with_multiple`) and Algorithm 2 (detection).
 *
 * Paper Section VI: the database owner stores (c, ID_internal_c, f_c) for each
 * shared SP so that, when a leaked database is found, Algorithm 2 can compare
 * the extracted fingerprint f̂ against each stored f_c.
 */
struct SPRecord {
    uint64_t    sp_id_external;   ///< Publicly known SP identifier (input to Alg 3)
    std::string id_internal;      ///< Internal ID assigned by the owner (secret)
    Fingerprint fingerprint;      ///< f = HMAC_Y(id_internal)
    int         trial_count;      ///< Number of SVT trials needed (Algorithm 3)
    double      achieved_density; ///< ‖M(R)-R‖_{1,1} of the shared copy
};

// ============================================================================
// ExtractionResult: output of Algorithm 2
// ============================================================================

struct ExtractionResult {
    Fingerprint        extracted_fp;            ///< f_hat after majority vote
    std::vector<int>   c0;                      ///< c0[l]: times bit l decoded as 0
    std::vector<int>   c1;                      ///< c1[l]: times bit l decoded as 1
    int                num_positions_processed; ///< Total selected positions found
    int                num_records_matched;     ///< Records in both leaked & original
};
