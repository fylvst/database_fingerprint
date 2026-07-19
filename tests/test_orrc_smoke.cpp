/**
 * test_orrc_smoke.cpp — M0 smoke test for the vendored ORRC C++ implementation.
 *
 * Goal: confirm that the ORRC sources vendored under third_party/orrc/ build
 * cleanly inside the database_fingerprint project (with libsodium) and that
 * the core public API (setup → commit → ver_commit → openldp → ver_openldp)
 * round-trips as expected. This is a prerequisite for every subsequent CLF
 * milestone, which will reuse these ORRC primitives.
 *
 * Paper reference: ORRC_IMPLEMENTATION.md §5.1–§5.7 and §9.5 test scenarios.
 * The tests here mirror the structure of `cpp_impl/tests/test_orrc.cpp` but
 * use the database_fingerprint test framework (test_framework.h) instead of
 * raw `assert()`.
 */

#include "test_framework.h"

#include "orrc/commitscheme.hpp"

#include <vector>
#include <cstdint>
#include <cstddef>

using namespace orrc;

namespace {

/// XOR two bit vectors of equal length.
std::vector<uint8_t> xor_bits(const std::vector<uint8_t>& a,
                              const std::vector<uint8_t>& b) {
    std::vector<uint8_t> out(a.size());
    for (std::size_t i = 0; i < a.size(); ++i) out[i] = a[i] ^ b[i];
    return out;
}

/// Helper: build theta = (s, t) from two bit-strings.
std::vector<std::vector<uint8_t>> make_theta(std::vector<uint8_t> s,
                                              std::vector<uint8_t> t) {
    return { std::move(s), std::move(t) };
}

}  // namespace

void run_orrc_smoke_tests() {

    // ------------------------------------------------------------------------
    // Test 1: setup produces a valid Set with the requested (l1, l2) shape.
    // ------------------------------------------------------------------------
    run_test("orrc_setup_shapes_l1_l2", [] {
        const std::size_t l1 = 2, l2 = 2;
        Set set = setup(l1, l2);
        ASSERT_EQ(set.l1, l1);
        ASSERT_EQ(set.l2, l2);
        // Each g_/f_/h_ row has length l1 or l2 as appropriate.
        ASSERT_EQ(set.g_.size(), 2u);
        ASSERT_EQ(set.f_.size(), 2u);
        ASSERT_EQ(set.h_.size(), 2u);
        ASSERT_EQ(set.g_[0].size(), l1);
        ASSERT_EQ(set.g_[1].size(), l1);
        ASSERT_EQ(set.f_[0].size(), l2);
        ASSERT_EQ(set.f_[1].size(), l2);
        ASSERT_EQ(set.h_[0].size(), l2);
        ASSERT_EQ(set.h_[1].size(), l2);
        // The base point must be the Ristretto255 standard base and valid.
        ASSERT_TRUE(set.gen.is_valid());
        ASSERT_TRUE(!set.gen.is_identity());
    });

    // ------------------------------------------------------------------------
    // Test 2: commit + ver_commit round-trip on a small (2,2) instance.
    // ------------------------------------------------------------------------
    run_test("orrc_commit_ver_commit_round_trip", [] {
        const std::size_t l1 = 2, l2 = 2;
        Set set = setup(l1, l2);
        auto theta = make_theta(rand_bitstring(l1), rand_bitstring(l2));
        std::vector<uint8_t> m = rand_bitstring(l2);

        CommitResult cr = commit(set, m, theta);
        ASSERT_TRUE(ver_commit(set, cr.c, cr.proof));
    });

    // ------------------------------------------------------------------------
    // Test 3: open + ver_open round-trip — owner reveals m.
    // ------------------------------------------------------------------------
    run_test("orrc_open_ver_open_recovers_m", [] {
        const std::size_t l1 = 2, l2 = 2;
        Set set = setup(l1, l2);
        auto theta = make_theta(rand_bitstring(l1), rand_bitstring(l2));
        std::vector<uint8_t> m = rand_bitstring(l2);

        CommitResult cr = commit(set, m, theta);
        OpenResult op = open(set, cr.k, cr.c);
        ASSERT_TRUE(op.m == m);
        ASSERT_TRUE(ver_open(set, cr.c, op.m, op.proof));
    });

    // ------------------------------------------------------------------------
    // Test 4: OpenLDP with hat_theta == theta  =>  hat_m == m (path 0).
    // ------------------------------------------------------------------------
    run_test("orrc_openldp_hat_theta_equals_theta", [] {
        const std::size_t l1 = 2, l2 = 2;
        Set set = setup(l1, l2);
        auto theta = make_theta(rand_bitstring(l1), rand_bitstring(l2));
        std::vector<uint8_t> m = rand_bitstring(l2);

        CommitResult cr = commit(set, m, theta);
        OpenLDPResult r = openldp(set, cr.k, cr.c, theta);
        ASSERT_TRUE(r.hat_m == m);
        ASSERT_TRUE(ver_openldp(set, cr.c, r.hat_m, r.vec_h, r.vec_y_p,
                                  r.proof, theta));
    });

    // ------------------------------------------------------------------------
    // Test 5: OpenLDP with hat_theta != theta  =>  hat_m == t XOR hat_t.
    // ------------------------------------------------------------------------
    run_test("orrc_openldp_hat_theta_diff_theta_path1", [] {
        const std::size_t l1 = 4, l2 = 4;
        Set set = setup(l1, l2);
        auto theta = make_theta(rand_bitstring(l1), rand_bitstring(l2));
        std::vector<uint8_t> m = rand_bitstring(l2);

        CommitResult cr = commit(set, m, theta);
        ASSERT_TRUE(ver_commit(set, cr.c, cr.proof));

        // Generate a distinct hat_theta so that hat_s != s.
        auto hat_theta = make_theta(rand_bitstring(l1), rand_bitstring(l2));
        // Defensive: ensure hat_s != s so we follow path 1.
        while (hat_theta[0] == theta[0]) {
            hat_theta[0] = rand_bitstring(l1);
        }

        OpenLDPResult r = openldp(set, cr.k, cr.c, hat_theta);
        std::vector<uint8_t> expected = xor_bits(theta[1], hat_theta[1]);
        ASSERT_TRUE(r.hat_m == expected);
        ASSERT_TRUE(ver_openldp(set, cr.c, r.hat_m, r.vec_h, r.vec_y_p,
                                  r.proof, hat_theta));
    });

    // ------------------------------------------------------------------------
    // Test 6: larger (l1=8, l2=8) instance still round-trips via OpenLDP
    // (covers the size regime that CLF will use with K=8, ℓ₁≈1).
    // ------------------------------------------------------------------------
    run_test("orrc_openldp_larger_instance", [] {
        const std::size_t l1 = 8, l2 = 8;
        Set set = setup(l1, l2);
        auto theta = make_theta(rand_bitstring(l1), rand_bitstring(l2));
        std::vector<uint8_t> m = rand_bitstring(l2);

        CommitResult cr = commit(set, m, theta);
        ASSERT_TRUE(ver_commit(set, cr.c, cr.proof));

        // path 0
        OpenLDPResult r0 = openldp(set, cr.k, cr.c, theta);
        ASSERT_TRUE(r0.hat_m == m);
        ASSERT_TRUE(ver_openldp(set, cr.c, r0.hat_m, r0.vec_h, r0.vec_y_p,
                                  r0.proof, theta));

        // path 1
        auto hat_theta = make_theta(rand_bitstring(l1), rand_bitstring(l2));
        while (hat_theta[0] == theta[0]) {
            hat_theta[0] = rand_bitstring(l1);
        }
        OpenLDPResult r1 = openldp(set, cr.k, cr.c, hat_theta);
        ASSERT_TRUE(r1.hat_m == xor_bits(theta[1], hat_theta[1]));
        ASSERT_TRUE(ver_openldp(set, cr.c, r1.hat_m, r1.vec_h, r1.vec_y_p,
                                  r1.proof, hat_theta));
    });

    // ------------------------------------------------------------------------
    // Test 7: Schnorr signature (gen / sign / ver) on a commitment.
    // CLF.CommitEntry (M3) will reuse this to make commitments non-repudiable.
    // ------------------------------------------------------------------------
    run_test("orrc_sign_ver_on_commitment", [] {
        const std::size_t l1 = 2, l2 = 2;
        Set set = setup(l1, l2);
        auto theta = make_theta(rand_bitstring(l1), rand_bitstring(l2));
        std::vector<uint8_t> m = rand_bitstring(l2);

        CommitResult cr = commit(set, m, theta);
        ASSERT_TRUE(ver_commit(set, cr.c, cr.proof));

        GenResult gr = gen(set.gen);
        Signature s = sign(cr.c, set.gen, gr.pk, gr.sk);
        ASSERT_TRUE(ver(cr.c, set.gen, gr.pk, s));

        // A different signature on the same commitment must still verify.
        Signature s2 = sign(cr.c, set.gen, gr.pk, gr.sk);
        ASSERT_TRUE(ver(cr.c, set.gen, gr.pk, s2));

        // Tampering with the signature must fail verification.
        Signature bad = s;
        bad.z = bad.z + Scalar::one();
        ASSERT_TRUE(!ver(cr.c, set.gen, gr.pk, bad));
    });

    // ------------------------------------------------------------------------
    // Test 8: setup reproducibility — same (l1, l2) does not yield the same
    // Set (rand_element is non-deterministic), but the shape is identical.
    // This documents the fact that CLF.Setup will need a deterministic
    // generator (provided in M2 via setup_from_seed) for reproducible
    // public parameters.
    // ------------------------------------------------------------------------
    run_test("orrc_setup_shape_stable_across_calls", [] {
        Set a = setup(3, 3);
        Set b = setup(3, 3);
        ASSERT_EQ(a.l1, b.l1);
        ASSERT_EQ(a.l2, b.l2);
        // Random elements should differ (w.h.p.).
        ASSERT_TRUE(!(a.gen == b.gen && a.g_ == b.g_));
    });
}
