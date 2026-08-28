/**
 * test_clf_commit_fingerprint.cpp — M4 acceptance tests for CLF.CommitFingerprint.
 *
 * Verifies (per VF_Print §3.3 and CLF progress doc M4 验收测试):
 *   1. Binding: distinct fingerprints → distinct commitments (w.h.p.); a
 *      commitment cannot be opened with a different fingerprint.
 *   2. Round-trip: open_fingerprint_commitment succeeds on the honest opening
 *      (com_f, f_c, ρ_c) and fails on a tampered fingerprint / tampered ρ_c.
 *   3. verify_fingerprint_commitment: owner self-check passes on freshly
 *      generated commitments, fails on tampered com_f / ρ_c / f_c.
 *   4. Hiding: 200 commitments generated with two distinct fingerprints are
 *      all mutually distinct (sanity check that ρ_c uniformly randomizes
 *      com_f, so com_f does not deterministically reveal f_c).
 *   5. Additive homomorphism: commit(f1) + commit(f2) equals
 *      (ρ1+ρ2)·gen + Σ (f1[l]+f2[l])·h_fp[l] (Pedersen linearity).
 *   6. Invalid pp (wrong h_fp size) is rejected (throw on commit, false on
 *      verify/open).
 *   7. Minimal params (K=1, L=128) round-trip.
 *   8. Bit-by-bit reconstruction: a fingerprint with only bit l set yields
 *      com_f = ρ_c·gen + h_fp[l].
 */

#include "test_framework.h"
#include "../src/clf/commit_fingerprint.h"
#include "../src/clf/params.h"
#include "../src/clf/setup.h"
#include "../src/clf/types.h"

#include "orrc/commitscheme.hpp"
#include "orrc/point.hpp"
#include "orrc/scalar.hpp"

#include <cstddef>
#include <cstdint>
#include <stdexcept>
#include <string>
#include <unordered_set>
#include <vector>

namespace {

/// ε=ln3, Δ=15, C=10 → K=5, ℓ₂=5, ℓ₁=5 (per-attribute packing, M3 spec).
clf::CLFParams make_test_params() {
    return clf::clf_params_from_paper(std::log(3.0), 15, 10);
}

/// ε=ln3, Δ=1, C=2 → K=1, ℓ₂=1, ℓ₁=1 (Warner RR, smallest instance).
clf::CLFParams make_minimal_params() {
    return clf::clf_params_from_paper(std::log(3.0), 1, 2);
}

/// Deterministic CLFPublicSetup (seeded) so tests are reproducible.
clf::CLFPublicSetup make_pp(const clf::CLFParams& params) {
    return clf::setup_from_seed(params, 0xC0FFEEULL);
}

Fingerprint all_zero_fp() { Fingerprint f; return f; }   // 128 zero bits

Fingerprint all_one_fp() {
    Fingerprint f;
    for (int l = 0; l < Fingerprint::LENGTH_BITS; ++l) f.set_bit(l, 1);
    return f;
}

Fingerprint alternating_fp() {
    Fingerprint f;
    for (int l = 0; l < Fingerprint::LENGTH_BITS; ++l) f.set_bit(l, l & 1);
    return f;
}

template <typename Fn> bool threw_ia(Fn fn) {
    try { fn(); } catch (const std::invalid_argument&) { return true; }
    catch (...) { return false; }
    return false;
}

}  // namespace

void run_clf_commit_fingerprint_tests() {

    // ------------------------------------------------------------------------
    // Test 1: binding — distinct fingerprints → distinct commitments (spec 验收测试).
    // ------------------------------------------------------------------------
    run_test("clf_commit_fingerprint_binding_distinct_fps", [] {
        auto params = make_test_params();
        auto pp = make_pp(params);
        auto f1 = all_zero_fp();
        auto f2 = all_one_fp();

        auto c1 = clf::commit_fingerprint(pp, f1, "ID1");
        auto c2 = clf::commit_fingerprint(pp, f2, "ID2");
        ASSERT_TRUE(c1.com_f != c2.com_f);

        // Bonus: same fingerprint with fresh ρ also yields a distinct com_f
        // (because ρ_c is uniform random). com_f ≠ com_f' w.h.p.
        auto c1b = clf::commit_fingerprint(pp, f1, "ID1b");
        ASSERT_TRUE(c1.com_f != c1b.com_f);
    });

    // ------------------------------------------------------------------------
    // Test 2: open_fingerprint_commitment succeeds on honest opening, fails
    //         on tampered f_c or tampered ρ_c (spec 验收测试).
    // ------------------------------------------------------------------------
    run_test("clf_commit_fingerprint_open_roundtrip", [] {
        auto params = make_test_params();
        auto pp = make_pp(params);
        auto f = alternating_fp();

        auto c = clf::commit_fingerprint(pp, f, "ID_c");
        ASSERT_TRUE(clf::open_fingerprint_commitment(pp, c.com_f, c.f_c, c.rho_c));
        ASSERT_TRUE(clf::open_fingerprint_commitment(pp, c.com_f, f,     c.rho_c));

        // Tampered fingerprint (flip one bit) fails binding check.
        Fingerprint f_bad = f;
        f_bad.set_bit(0, 1 - f_bad.get_bit(0));
        ASSERT_TRUE(!clf::open_fingerprint_commitment(pp, c.com_f, f_bad, c.rho_c));

        // Tampered ρ_c (add one) fails binding check.
        orrc::Scalar rho_bad = orrc::Scalar::random();
        ASSERT_TRUE(!clf::open_fingerprint_commitment(pp, c.com_f, c.f_c, rho_bad));

        // Tampered com_f (replace with random point) fails.
        ASSERT_TRUE(!clf::open_fingerprint_commitment(
            pp, orrc::Point::random(), c.f_c, c.rho_c));
    });

    // ------------------------------------------------------------------------
    // Test 3: verify_fingerprint_commitment — owner self-check.
    // ------------------------------------------------------------------------
    run_test("clf_commit_fingerprint_verify_self_check", [] {
        auto params = make_test_params();
        auto pp = make_pp(params);
        auto f = alternating_fp();

        auto c = clf::commit_fingerprint(pp, f, "ID_c");
        ASSERT_TRUE(clf::verify_fingerprint_commitment(pp, c));

        // Tampered com_f (replace with random point) fails.
        auto c_bad_com = c;
        c_bad_com.com_f = orrc::Point::random();
        ASSERT_TRUE(!clf::verify_fingerprint_commitment(pp, c_bad_com));

        // Tampered ρ_c fails.
        auto c_bad_rho = c;
        c_bad_rho.rho_c = c.rho_c + orrc::Scalar::one();
        ASSERT_TRUE(!clf::verify_fingerprint_commitment(pp, c_bad_rho));

        // Tampered f_c (flip one bit) fails.
        auto c_bad_f = c;
        c_bad_f.f_c.set_bit(7, 1 - c.f_c.get_bit(7));
        ASSERT_TRUE(!clf::verify_fingerprint_commitment(pp, c_bad_f));
    });

    // ------------------------------------------------------------------------
    // Test 4: hiding — 200 commitments with two distinct fingerprints are all
    //         distinct (sanity check that ρ_c uniformly randomizes com_f).
    // ------------------------------------------------------------------------
    run_test("clf_commit_fingerprint_hiding_uniform", [] {
        auto params = make_test_params();
        auto pp = make_pp(params);
        auto f1 = all_zero_fp();
        auto f2 = all_one_fp();

        std::unordered_set<std::string> coms;
        constexpr int N = 100;
        for (int i = 0; i < N; ++i) {
            auto c1 = clf::commit_fingerprint(pp, f1, "ID1");
            auto c2 = clf::commit_fingerprint(pp, f2, "ID2");
            const auto& b1 = c1.com_f.to_bytes();
            const auto& b2 = c2.com_f.to_bytes();
            coms.insert(std::string(b1.begin(), b1.end()));
            coms.insert(std::string(b2.begin(), b2.end()));
        }
        // All 2N commitments are distinct (w.h.p. under uniform ρ_c).
        ASSERT_EQ(coms.size(), static_cast<std::size_t>(2 * N));
    });

    // ------------------------------------------------------------------------
    // Test 5: additive homomorphism —
    //   commit(f1) + commit(f2) = (ρ1+ρ2)·gen + Σ (f1[l]+f2[l])·h_fp[l].
    // ------------------------------------------------------------------------
    run_test("clf_commit_fingerprint_additive_homomorphism", [] {
        auto params = make_test_params();
        auto pp = make_pp(params);
        auto f1 = all_zero_fp();
        auto f2 = alternating_fp();

        auto c1 = clf::commit_fingerprint(pp, f1, "ID1");
        auto c2 = clf::commit_fingerprint(pp, f2, "ID2");

        // LHS: sum of two published commitments.
        orrc::Point lhs = c1.com_f + c2.com_f;

        // RHS: reconstruct the "sum commitment" using ρ_sum = ρ1+ρ2 and the
        // integer sum f1[l]+f2[l] ∈ {0,1,2} as the bit vector.
        orrc::Scalar rho_sum = c1.rho_c + c2.rho_c;
        orrc::Point rhs = rho_sum * pp.orrc_set.gen;
        for (int l = 0; l < Fingerprint::LENGTH_BITS; ++l) {
            int bit_sum = f1.get_bit(l) + f2.get_bit(l);   // ∈ {0, 1, 2}
            for (int r = 0; r < bit_sum; ++r) {
                rhs = rhs + pp.h_fp[static_cast<std::size_t>(l)];
            }
        }
        ASSERT_TRUE(lhs == rhs);
    });

    // ------------------------------------------------------------------------
    // Test 6: invalid pp (wrong h_fp size) is rejected.
    // ------------------------------------------------------------------------
    run_test("clf_commit_fingerprint_rejects_invalid_pp", [] {
        auto params = make_test_params();
        auto pp_good = make_pp(params);
        auto f = all_zero_fp();
        auto c = clf::commit_fingerprint(pp_good, f, "ID");

        // Mutate h_fp to have the wrong length (one extra generator).
        auto pp_bad = pp_good;
        pp_bad.h_fp.push_back(orrc::Point::random());

        // commit throws std::invalid_argument.
        ASSERT_TRUE(threw_ia([&] { clf::commit_fingerprint(pp_bad, f, "ID"); }));
        // verify/open return false (no throw).
        ASSERT_TRUE(!clf::verify_fingerprint_commitment(pp_bad, c));
        ASSERT_TRUE(!clf::open_fingerprint_commitment(pp_bad, c.com_f, c.f_c, c.rho_c));

        // Empty h_fp is also rejected.
        auto pp_empty = pp_good;
        pp_empty.h_fp.clear();
        ASSERT_TRUE(threw_ia([&] { clf::commit_fingerprint(pp_empty, f, "ID"); }));
        ASSERT_TRUE(!clf::verify_fingerprint_commitment(pp_empty, c));
        ASSERT_TRUE(!clf::open_fingerprint_commitment(pp_empty, c.com_f, c.f_c, c.rho_c));
    });

    // ------------------------------------------------------------------------
    // Test 7 (bonus): minimal params (K=1, L=128) round-trip.
    // ------------------------------------------------------------------------
    run_test("clf_commit_fingerprint_minimal_params_roundtrip", [] {
        auto params = make_minimal_params();
        auto pp = make_pp(params);
        auto f = all_one_fp();

        auto c = clf::commit_fingerprint(pp, f, "ID_min");
        ASSERT_TRUE(clf::open_fingerprint_commitment(pp, c.com_f, c.f_c, c.rho_c));
        ASSERT_TRUE(clf::verify_fingerprint_commitment(pp, c));
    });

    // ------------------------------------------------------------------------
    // Test 8: bit-by-bit reconstruction — a fingerprint with only bit l set
    //         yields com_f = ρ_c·gen + h_fp[l].
    // ------------------------------------------------------------------------
    run_test("clf_commit_fingerprint_bit_by_bit_reconstruction", [] {
        auto params = make_test_params();
        auto pp = make_pp(params);

        // Set only bit 5.
        Fingerprint f5; f5.set_bit(5, 1);
        auto c5 = clf::commit_fingerprint(pp, f5, "ID5");
        orrc::Point expected5 = c5.rho_c * pp.orrc_set.gen + pp.h_fp[5];
        ASSERT_TRUE(expected5 == c5.com_f);
        ASSERT_TRUE(clf::open_fingerprint_commitment(pp, c5.com_f, f5, c5.rho_c));

        // Set only bit 0 (MSB of byte 0).
        Fingerprint f0; f0.set_bit(0, 1);
        auto c0 = clf::commit_fingerprint(pp, f0, "ID0");
        orrc::Point expected0 = c0.rho_c * pp.orrc_set.gen + pp.h_fp[0];
        ASSERT_TRUE(expected0 == c0.com_f);

        // Set only bit 127 (LSB of byte 15).
        Fingerprint f127; f127.set_bit(127, 1);
        auto c127 = clf::commit_fingerprint(pp, f127, "ID127");
        orrc::Point expected127 = c127.rho_c * pp.orrc_set.gen + pp.h_fp[127];
        ASSERT_TRUE(expected127 == c127.com_f);
    });
}
