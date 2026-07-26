/**
 * test_clf_setup.cpp — M2 acceptance tests for CLF.Setup.
 *
 * Verifies:
 *   - setup(params) produces a CLFPublicSetup with the correct shape
 *     (orrc_set.l1/l2 match params; h_fp.size() == L; every h_fp is a valid,
 *     non-identity, non-gen, mutually distinct Ristretto255 point).
 *   - setup_from_seed(params, seed) is reproducible (two calls with the same
 *     seed yield byte-for-byte equal CLFPublicSetup).
 *   - setup_from_seed produces an orrc::Set that interops with ORRC.commit /
 *     ver_commit / openldp / ver_openldp (the deterministic Set is a valid
 *     ORRC public parameter, not just a structurally-correct one).
 *   - h_fp is independent from ORRC's h_ matrix (no shared generators).
 *   - Invalid params (L < 1, ell1/ell2 < 1) are rejected.
 *
 * Paper reference: VF_Print_Protocol_Design.md §3.1.
 */

#include "test_framework.h"
#include "../src/clf/setup.h"
#include "../src/clf/params.h"
#include "../src/clf/types.h"

#include "orrc/commitscheme.hpp"
#include "orrc/point.hpp"

#include <cstddef>
#include <cstdint>
#include <stdexcept>

namespace {

/// Build a small but representative CLFParams for testing: ε=ln3, Δ=15, C=10.
/// This yields K=5, ell2=5, ell1=5 (per-attribute packing, VF_Print §9.4).
clf::CLFParams make_test_params() {
    return clf::clf_params_from_paper(std::log(3.0), 15, 10);
}

/// Build an even smaller CLFParams for ORRC round-trip tests: ε=ln3, Δ=1, C=2.
/// K=1, ell2=1, ell1=1 — minimal Warner RR instance.
clf::CLFParams make_minimal_params() {
    return clf::clf_params_from_paper(std::log(3.0), 1, 2);
}

/// Check that all points in `pts` are (a) valid, (b) non-identity, (c) distinct
/// from `forbidden`, and (d) mutually distinct.
bool all_distinct_and_valid(const std::vector<orrc::Point>& pts,
                            const orrc::Point& forbidden) {
    for (std::size_t i = 0; i < pts.size(); ++i) {
        if (!pts[i].is_valid()) return false;
        if (pts[i].is_identity()) return false;
        if (pts[i] == forbidden) return false;
        for (std::size_t j = i + 1; j < pts.size(); ++j) {
            if (pts[i] == pts[j]) return false;
        }
    }
    return true;
}

template <typename Fn>
bool threw_ia(Fn fn) {
    try { fn(); } catch (const std::invalid_argument&) { return true; }
    catch (...) { return false; }
    return false;
}

}  // namespace

void run_clf_setup_tests() {

    // ------------------------------------------------------------------------
    // Test 1: setup(params) produces the correct shape (spec 验收测试).
    // ------------------------------------------------------------------------
    run_test("clf_setup_shape_matches_params", [] {
        auto params = make_test_params();
        auto pp = clf::setup(params);
        ASSERT_EQ(pp.h_fp.size(), static_cast<std::size_t>(params.L));
        ASSERT_EQ(pp.orrc_set.l1, params.ell1);
        ASSERT_EQ(pp.orrc_set.l2, params.ell2);
        ASSERT_TRUE(pp.params == params);
        // ORRC Set shape: g_/f_/h_ each have 2 rows of the right length.
        ASSERT_EQ(pp.orrc_set.g_.size(), 2u);
        ASSERT_EQ(pp.orrc_set.f_.size(), 2u);
        ASSERT_EQ(pp.orrc_set.h_.size(), 2u);
        ASSERT_EQ(pp.orrc_set.g_[0].size(), params.ell1);
        ASSERT_EQ(pp.orrc_set.g_[1].size(), params.ell1);
        ASSERT_EQ(pp.orrc_set.f_[0].size(), params.ell2);
        ASSERT_EQ(pp.orrc_set.h_[0].size(), params.ell2);
    });

    // ------------------------------------------------------------------------
    // Test 2: every h_fp is valid, non-identity, non-gen, mutually distinct,
    //         and independent of ORRC's h_ matrix.
    // ------------------------------------------------------------------------
    run_test("clf_setup_h_fp_valid_and_distinct_from_orrc", [] {
        auto params = make_test_params();
        auto pp = clf::setup(params);

        for (const auto& h : pp.h_fp) {
            ASSERT_TRUE(h.is_valid());
            ASSERT_TRUE(!h.is_identity());
            ASSERT_TRUE(!(h == pp.orrc_set.gen));
        }
        // h_fp entries are mutually distinct.
        ASSERT_TRUE(all_distinct_and_valid(pp.h_fp, pp.orrc_set.gen));

        // h_fp must not collide with any ORRC h_[b][i] (VF_Print §5.1: the two
        // sets of generators MUST NOT be shared).
        for (int b = 0; b < 2; ++b) {
            for (std::size_t i = 0; i < pp.orrc_set.h_[b].size(); ++i) {
                for (const auto& h : pp.h_fp) {
                    ASSERT_TRUE(!(h == pp.orrc_set.h_[b][i]));
                }
            }
        }
    });

    // ------------------------------------------------------------------------
    // Test 3: setup is non-deterministic (CSPRNG) — two calls give equal shape
    //         but (w.h.p.) different random generators.
    // ------------------------------------------------------------------------
    run_test("clf_setup_non_deterministic_across_calls", [] {
        auto params = make_minimal_params();
        auto pp1 = clf::setup(params);
        auto pp2 = clf::setup(params);
        // Shape is identical.
        ASSERT_EQ(pp1.orrc_set.l1, pp2.orrc_set.l1);
        ASSERT_EQ(pp1.orrc_set.l2, pp2.orrc_set.l2);
        ASSERT_EQ(pp1.h_fp.size(), pp2.h_fp.size());
        // Random generators differ w.h.p.
        ASSERT_TRUE(!(pp1.orrc_set == pp2.orrc_set));
        ASSERT_TRUE(!(pp1.h_fp == pp2.h_fp));
    });

    // ------------------------------------------------------------------------
    // Test 4: setup_from_seed is reproducible — two calls with the same seed
    //         yield byte-for-byte equal CLFPublicSetup (spec 验收测试).
    // ------------------------------------------------------------------------
    run_test("clf_setup_from_seed_reproducible", [] {
        auto params = make_test_params();
        auto pp2 = clf::setup_from_seed(params, 42);
        auto pp3 = clf::setup_from_seed(params, 42);
        ASSERT_TRUE(pp2.orrc_set == pp3.orrc_set);
        ASSERT_TRUE(pp2.h_fp      == pp3.h_fp);
        ASSERT_TRUE(pp2           == pp3);   // full equality (params too)
    });

    // ------------------------------------------------------------------------
    // Test 5: setup_from_seed produces valid, distinct h_fp + a usable ORRC Set
    //         (every h_fp is non-identity, non-base, mutually distinct, and
    //         disjoint from ORRC's h_ matrix).
    // ------------------------------------------------------------------------
    run_test("clf_setup_from_seed_valid_and_disjoint", [] {
        auto params = make_test_params();
        auto pp = clf::setup_from_seed(params, 42);
        ASSERT_EQ(pp.h_fp.size(), static_cast<std::size_t>(params.L));
        for (const auto& h : pp.h_fp) {
            ASSERT_TRUE(h.is_valid());
            ASSERT_TRUE(!h.is_identity());
            ASSERT_TRUE(!(h == pp.orrc_set.gen));
        }
        ASSERT_TRUE(all_distinct_and_valid(pp.h_fp, pp.orrc_set.gen));
        for (int b = 0; b < 2; ++b) {
            for (std::size_t i = 0; i < pp.orrc_set.h_[b].size(); ++i) {
                for (const auto& h : pp.h_fp) {
                    ASSERT_TRUE(!(h == pp.orrc_set.h_[b][i]));
                }
            }
        }
    });

    // ------------------------------------------------------------------------
    // Test 6: setup_from_seed differs across seeds (w.h.p.) and the seeded Set
    //         interops with ORRC.commit / ver_commit / openldp / ver_openldp.
    // ------------------------------------------------------------------------
    run_test("clf_setup_from_seed_differs_and_interops_with_orrc", [] {
        auto params = make_minimal_params();
        auto pp_a = clf::setup_from_seed(params, 1);
        auto pp_b = clf::setup_from_seed(params, 2);
        // Different seeds → different generators (w.h.p.).
        ASSERT_TRUE(!(pp_a.orrc_set == pp_b.orrc_set));
        ASSERT_TRUE(!(pp_a.h_fp      == pp_b.h_fp));

        // The seeded Set must be a valid ORRC Set: commit → ver_commit, and
        // openldp → ver_openldp round-trip. This proves the deterministic
        // Pedersen generators are non-degenerate in the ORRC algebra too.
        auto theta = std::vector<std::vector<uint8_t>>{
            orrc::rand_bitstring(pp_a.orrc_set.l1),
            orrc::rand_bitstring(pp_a.orrc_set.l2)
        };
        std::vector<uint8_t> m = orrc::rand_bitstring(pp_a.orrc_set.l2);
        orrc::CommitResult cr = orrc::commit(pp_a.orrc_set, m, theta);
        ASSERT_TRUE(orrc::ver_commit(pp_a.orrc_set, cr.c, cr.proof));

        orrc::OpenLDPResult r = orrc::openldp(pp_a.orrc_set, cr.k, cr.c, theta);
        ASSERT_TRUE(orrc::ver_openldp(pp_a.orrc_set, cr.c, r.hat_m,
                                        r.vec_h, r.vec_y_p, r.proof, theta));
    });

    // ------------------------------------------------------------------------
    // Test 7: setup_from_seed respects params — different (ell1, ell2) shapes
    //         produce correctly-shaped Sets.
    // ------------------------------------------------------------------------
    run_test("clf_setup_from_seed_respects_params_shape", [] {
        auto p_small = make_minimal_params();         // ell1=1, ell2=1
        auto p_med   = make_test_params();            // ell1=5, ell2=5
        auto pp_s = clf::setup_from_seed(p_small, 7);
        auto pp_m = clf::setup_from_seed(p_med,   7);
        ASSERT_EQ(pp_s.orrc_set.l1, p_small.ell1);
        ASSERT_EQ(pp_s.orrc_set.l2, p_small.ell2);
        ASSERT_EQ(pp_m.orrc_set.l1, p_med.ell1);
        ASSERT_EQ(pp_m.orrc_set.l2, p_med.ell2);
        ASSERT_EQ(pp_s.h_fp.size(), static_cast<std::size_t>(p_small.L));
        ASSERT_EQ(pp_m.h_fp.size(), static_cast<std::size_t>(p_med.L));
    });

    // ------------------------------------------------------------------------
    // Test 8: invalid params are rejected by both setup and setup_from_seed.
    // ------------------------------------------------------------------------
    run_test("clf_setup_rejects_invalid_params", [] {
        auto good = make_test_params();
        ASSERT_TRUE(threw_ia([&] { clf::setup(good); }) == false);   // baseline OK
        ASSERT_TRUE(threw_ia([&] { clf::setup_from_seed(good, 0); }) == false);

        // L < 1
        auto bad_L = good; bad_L.L = 0;
        ASSERT_TRUE(threw_ia([&] { clf::setup(bad_L); }));
        ASSERT_TRUE(threw_ia([&] { clf::setup_from_seed(bad_L, 1); }));

        // ell1 == 0
        auto bad_e1 = good; bad_e1.ell1 = 0;
        ASSERT_TRUE(threw_ia([&] { clf::setup(bad_e1); }));
        ASSERT_TRUE(threw_ia([&] { clf::setup_from_seed(bad_e1, 1); }));

        // ell2 == 0
        auto bad_e2 = good; bad_e2.ell2 = 0;
        ASSERT_TRUE(threw_ia([&] { clf::setup(bad_e2); }));
        ASSERT_TRUE(threw_ia([&] { clf::setup_from_seed(bad_e2, 1); }));
    });
}
