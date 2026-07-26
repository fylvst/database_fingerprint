/**
 * test_clf_params.cpp — M1 acceptance tests for CLF parameter derivation.
 *
 * Verifies compute_K_from_delta, compute_p_from_epsilon_K,
 * compute_ell1_from_eps_l2, clf_params_from_paper, compute_detection_threshold
 * and that all CLF struct types are default-constructible / value-copyable.
 *
 * Conventions (per src/fingerprint/types.cpp): Δ=1→K=1, Δ=4→K=3, Δ=15→K=5.
 * ORRC ℓ₁: ε=ln 3, ℓ₂=1→ℓ₁=1 (Warner RR); ε=ln 3, ℓ₂=5→ℓ₁=5.
 */

#include "test_framework.h"
#include "../src/clf/params.h"
#include "../src/clf/types.h"
#include "../src/fingerprint/types.h"

#include <cmath>
#include <cstdint>
#include <stdexcept>
#include <type_traits>

namespace {
template <typename Fn>
bool threw_ia(Fn fn) {
    try { fn(); } catch (const std::invalid_argument&) { return true; }
    catch (...) { return false; }
    return false;
}
}  // namespace

void run_clf_params_tests() {

    // ---- compute_K_from_delta + compute_p_from_epsilon_K ----
    run_test("clf_compute_K_and_p_match_FP_conventions", [] {
        ASSERT_EQ(clf::compute_K_from_delta(1), 1);
        ASSERT_EQ(clf::compute_K_from_delta(4), 3);     // ceil(log2 4) + 1 = 3
        ASSERT_EQ(clf::compute_K_from_delta(15), 5);    // ceil(log2 15) + 1 = 5
        ASSERT_EQ(clf::compute_K_from_delta(256), 9);   // ceil(log2 256) + 1 = 9

        // p = 1 / (exp(ε/K) + 1)
        ASSERT_NEAR(clf::compute_p_from_epsilon_K(1.0, 2),
                     1.0 / (std::exp(0.5) + 1.0), 1e-12);
        // ε = ln 3, K = 1: classic RR base, p = 1/4
        ASSERT_NEAR(clf::compute_p_from_epsilon_K(std::log(3.0), 1), 0.25, 1e-12);
        // Smaller ε → larger p; p ∈ (0, 0.5)
        double p_strong = clf::compute_p_from_epsilon_K(0.5, 4);
        double p_weak   = clf::compute_p_from_epsilon_K(4.0, 4);
        ASSERT_TRUE(p_strong > p_weak);
        ASSERT_TRUE(p_strong > 0.0 && p_strong < 0.5);
        ASSERT_TRUE(p_weak   > 0.0 && p_weak   < 0.5);
    });

    run_test("clf_compute_K_and_p_reject_invalid_args", [] {
        ASSERT_TRUE(threw_ia([] { clf::compute_K_from_delta(0); }));
        ASSERT_TRUE(threw_ia([] { clf::compute_K_from_delta(-1); }));
        ASSERT_TRUE(threw_ia([] { clf::compute_p_from_epsilon_K(0.0, 1); }));
        ASSERT_TRUE(threw_ia([] { clf::compute_p_from_epsilon_K(-1.0, 1); }));
        ASSERT_TRUE(threw_ia([] { clf::compute_p_from_epsilon_K(1.0, 0); }));
    });

    // ---- compute_ell1_from_eps_l2 ----
    run_test("clf_compute_ell1_ORRC_formula_and_monotonicity", [] {
        // ε = ln 3, ℓ₂ = 1: (2 + 3 - 1)/(3 - 1) = 2 → ⌈log₂ 2⌉ = 1 (Warner RR)
        ASSERT_EQ(clf::compute_ell1_from_eps_l2(std::log(3.0), 1), 1u);
        // ε = ln 3, ℓ₂ = 5: (32 + 3 - 1)/(3 - 1) = 17 → ⌈log₂ 17⌉ = 5
        ASSERT_EQ(clf::compute_ell1_from_eps_l2(std::log(3.0), 5), 5u);
        // ℓ₁ non-decreasing in ℓ₂ for fixed ε
        const double eps = std::log(3.0);
        std::size_t prev = 0;
        for (std::size_t ell2 = 1; ell2 <= 16; ++ell2) {
            std::size_t e1 = clf::compute_ell1_from_eps_l2(eps, ell2);
            ASSERT_TRUE(e1 >= prev);
            prev = e1;
        }
    });

    run_test("clf_compute_ell1_rejects_invalid_args", [] {
        ASSERT_TRUE(threw_ia([] { clf::compute_ell1_from_eps_l2(0.0, 1); }));
        ASSERT_TRUE(threw_ia([] { clf::compute_ell1_from_eps_l2(-1.0, 1); }));
        ASSERT_TRUE(threw_ia([] { clf::compute_ell1_from_eps_l2(1.0, 0); }));
    });

    // ---- clf_params_from_paper ----
    run_test("clf_params_from_paper_default_and_override", [] {
        // Default ℓ₂ = K (per-attribute packing, VF_Print §9.4)
        auto p = clf::clf_params_from_paper(std::log(3.0), 15, 10);
        ASSERT_EQ(p.K, 5);
        ASSERT_EQ(p.ell2, 5u);
        ASSERT_EQ(p.ell1, 5u);   // ⌈log₂ 17⌉ = 5
        ASSERT_EQ(p.L, 128);
        ASSERT_EQ(p.C, 10);
        ASSERT_NEAR(p.p, clf::compute_p_from_epsilon_K(std::log(3.0), 5), 1e-12);
        ASSERT_TRUE(p.p > 0.0 && p.p < 0.5);

        // PoC per-bit mode (VF_Print §10.1): ℓ₂ = 1 → ℓ₁ = 1
        auto p2 = clf::clf_params_from_paper(std::log(3.0), 15, 10,
                                              Fingerprint::LENGTH_BITS,
                                              /*ell2_override=*/1);
        ASSERT_EQ(p2.K, 5);       // K still derived from Δ
        ASSERT_EQ(p2.ell2, 1u);  // overridden
        ASSERT_EQ(p2.ell1, 1u);  // classic Warner RR
    });

    run_test("clf_params_from_paper_D_and_consistency", [] {
        // D must match FingerprintParams::compute_detection_threshold
        auto p = clf::clf_params_from_paper(1.0, 4, 10);
        ASSERT_EQ(p.D, FingerprintParams::compute_detection_threshold(p.L, 10));
        ASSERT_TRUE(p.D >= p.L / 2 && p.D <= p.L);

        // Two calls with identical inputs → identical params
        auto p1 = clf::clf_params_from_paper(2.0, 7, 5);
        auto p2 = clf::clf_params_from_paper(2.0, 7, 5);
        ASSERT_TRUE(p1 == p2);
        ASSERT_EQ(p1.K, clf::compute_K_from_delta(7));
        ASSERT_NEAR(p1.p, clf::compute_p_from_epsilon_K(2.0, p1.K), 1e-12);
        ASSERT_EQ(p1.ell1, clf::compute_ell1_from_eps_l2(2.0, p1.ell2));
    });

    run_test("clf_params_from_paper_rejects_invalid_inputs", [] {
        ASSERT_TRUE(threw_ia([] { clf::clf_params_from_paper(0.0, 4, 10); }));
        ASSERT_TRUE(threw_ia([] { clf::clf_params_from_paper(-1.0, 4, 10); }));
        ASSERT_TRUE(threw_ia([] { clf::clf_params_from_paper(1.0, 0, 10); }));
        ASSERT_TRUE(threw_ia([] { clf::clf_params_from_paper(1.0, 4, 0); }));
        ASSERT_TRUE(threw_ia([] { clf::clf_params_from_paper(1.0, 4, 10, 0); }));
    });

    // ---- compute_detection_threshold ----
    run_test("clf_compute_detection_threshold_parity_and_monotonicity", [] {
        for (int C : {1, 2, 5, 10, 100}) {
            ASSERT_EQ(clf::compute_detection_threshold(128, C),
                       FingerprintParams::compute_detection_threshold(128, C));
        }
        // Larger C → stricter D. D(C=100) ≥ D(C=1).
        int d_small_C = clf::compute_detection_threshold(128, 1);
        int d_large_C = clf::compute_detection_threshold(128, 100);
        ASSERT_TRUE(d_large_C >= d_small_C);
        ASSERT_TRUE(d_small_C >= 64);
        ASSERT_TRUE(d_large_C >= 64);
    });

    // ---- CLF struct types: default-constructible and value-copyable ----
    run_test("clf_structs_default_constructible_and_copyable", [] {
        static_assert(std::is_default_constructible<clf::CLFParams>::value, "");
        static_assert(std::is_default_constructible<clf::CLFPublicSetup>::value, "");
        static_assert(std::is_default_constructible<clf::OwnerState>::value, "");
        static_assert(std::is_default_constructible<clf::EntryCommitment>::value, "");
        static_assert(std::is_default_constructible<clf::FingerprintCommitment>::value, "");
        static_assert(std::is_default_constructible<clf::OpenFPResult>::value, "");
        static_assert(std::is_copy_constructible<clf::CLFParams>::value, "");
        static_assert(std::is_copy_constructible<clf::CLFPublicSetup>::value, "");
        static_assert(std::is_copy_constructible<clf::OwnerState>::value, "");
        static_assert(std::is_copy_constructible<clf::EntryCommitment>::value, "");
        static_assert(std::is_copy_constructible<clf::FingerprintCommitment>::value, "");
        static_assert(std::is_copy_constructible<clf::OpenFPResult>::value, "");

        // Equality and copy semantics
        clf::CLFParams p1{};
        clf::CLFParams p2 = p1;
        ASSERT_TRUE(p1 == p2);
        p1.K = 7;
        ASSERT_TRUE(p1 != p2);

        // Default == default → equal for all other CLF structs
        ASSERT_TRUE(clf::CLFPublicSetup{} == clf::CLFPublicSetup{});
        ASSERT_TRUE(clf::OwnerState{} == clf::OwnerState{});
        ASSERT_TRUE(clf::EntryCommitment{} == clf::EntryCommitment{});
        ASSERT_TRUE(clf::FingerprintCommitment{} == clf::FingerprintCommitment{});
        ASSERT_TRUE(clf::OpenFPResult{} == clf::OpenFPResult{});
    });
}
