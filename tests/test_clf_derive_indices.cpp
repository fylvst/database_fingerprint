/**
 * test_clf_derive_indices.cpp — M5 acceptance tests for CLF.DeriveIndices.
 *
 * Verifies (per VF_Print §3.4 and CLF progress doc M5 验收测试):
 *   1. Determinism: same (Y, PK_i, t_attr, K, L) → same {l_k}.
 *   2. Shape & range: indices.size() == K; every l_k ∈ [0, L).
 *   3. Input-dependence: distinct (Y, PK_i, t_attr) → distinct index sets.
 *   4. Uniformity: across 10000 distinct (PK_i) calls, the histogram of l_k
 *      values is close to uniform (max/min ratio < 2.0), confirming that
 *      HMAC-SHA256 acts as a PRF for the index derivation (VF_Print §6
 *      Theorem 3 PRF argument).
 *   5. Validation: empty Y, K < 1, L < 1, K > 255 all throw
 *      std::invalid_argument.
 *   6. Minimal params: K=1, L=8 (smallest useful instance) round-trip.
 *   7. Domain separation: derive_indices and M3 derive_raw_seed use distinct
 *      trailing tags ("INDEX" vs. "ORRC_SEED"), so their HMAC outputs differ
 *      even when key + (pk_i, t_attr) coincide. This guards against cross-
 *      derivation collisions (VF_Print §5.1).
 *   8. Default-paper params (K=5, L=128): {l_k} are well-spread (no two
 *      indices collide within a single call w.h.p. when K << L).
 *   9. Inter-call independence: indices for two unrelated (PK, t) pairs do
 *      not share a common prefix even if K differs.
 */

#include "test_framework.h"
#include "../src/clf/derive_indices.h"
#include "../src/clf/commit_entry.h"   // derive_raw_seed (M3) for domain-sep test
#include "../src/clf/params.h"

#include <algorithm>
#include <array>
#include <cstdint>
#include <limits>
#include <stdexcept>
#include <unordered_set>
#include <vector>

namespace {

std::vector<uint8_t> make_Y() {
    return {0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
            0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF};
}

/// ε=ln3, Δ=15, C=10 → K=5 (matches M3 spec instance).
clf::CLFParams make_test_params() {
    return clf::clf_params_from_paper(std::log(3.0), 15, 10);
}

template <typename Fn> bool threw_ia(Fn fn) {
    try { fn(); } catch (const std::invalid_argument&) { return true; }
    catch (...) { return false; }
    return false;
}

}  // namespace

void run_clf_derive_indices_tests() {

    // ------------------------------------------------------------------------
    // Test 1: determinism — same input → same {l_k} (spec 验收测试 #1).
    // ------------------------------------------------------------------------
    run_test("clf_derive_indices_deterministic", [] {
        auto Y = make_Y();
        auto a = clf::derive_indices(Y, 1234, 5, 4, 128);
        auto b = clf::derive_indices(Y, 1234, 5, 4, 128);
        ASSERT_EQ(a.size(), b.size());
        ASSERT_TRUE(a == b);
        for (int i = 0; i < 5; ++i) {
            ASSERT_TRUE(clf::derive_indices(Y, 1234, 5, 4, 128) == a);
        }
    });

    // ------------------------------------------------------------------------
    // Test 2: shape & range — indices.size() == K, every l_k ∈ [0, L).
    // ------------------------------------------------------------------------
    run_test("clf_derive_indices_shape_and_range", [] {
        auto Y = make_Y();
        const int K = 5;
        const int L = 128;
        auto idx = clf::derive_indices(Y, 1234, 5, K, L);
        ASSERT_EQ(static_cast<int>(idx.size()), K);
        for (int l : idx) {
            ASSERT_GE(l, 0);
            ASSERT_LE(l, L - 1);
        }
        // Also test with L = 1 (all indices should be 0).
        auto idx_L1 = clf::derive_indices(Y, 1234, 5, K, 1);
        ASSERT_EQ(static_cast<int>(idx_L1.size()), K);
        for (int l : idx_L1) ASSERT_EQ(l, 0);
    });

    // ------------------------------------------------------------------------
    // Test 3: input-dependence — distinct (Y, PK, t) → distinct index sets.
    // ------------------------------------------------------------------------
    run_test("clf_derive_indices_input_dependent", [] {
        auto Y = make_Y();
        const int K = 5, L = 128;
        auto base = clf::derive_indices(Y, 1234, 5, K, L);

        // Different Y.
        auto Y2 = Y; Y2[0] ^= 0xFF;
        auto a = clf::derive_indices(Y2, 1234, 5, K, L);
        ASSERT_TRUE(a != base);

        // Different PK_i.
        auto b = clf::derive_indices(Y, 4321, 5, K, L);
        ASSERT_TRUE(b != base);

        // Different t_attr.
        auto c = clf::derive_indices(Y, 1234, 7, K, L);
        ASSERT_TRUE(c != base);

        // All three pairwise distinct.
        ASSERT_TRUE(a != b && a != c && b != c);
    });

    // ------------------------------------------------------------------------
    // Test 4: uniformity — across 10000 distinct PKs, the histogram of l_k
    //         is close to uniform (max/min ratio < 2.0). This is the
    //         statistical sanity check for the VF_Print §6 Theorem 3 PRF
    //         argument: `HMAC(Y, ·)` should be indistinguishable from a
    //         random oracle to any party without Y.
    // ------------------------------------------------------------------------
    run_test("clf_derive_indices_uniform_distribution", [] {
        auto Y = make_Y();
        const int K = 4, L = 128;
        std::array<int, 128> hist{};
        hist.fill(0);
        constexpr uint64_t N = 10000;
        for (uint64_t pk = 0; pk < N; ++pk) {
            for (int l : clf::derive_indices(Y, pk, 0, K, L)) {
                ++hist[static_cast<std::size_t>(l)];
            }
        }
        int hi = 0, lo = std::numeric_limits<int>::max();
        for (int v : hist) {
            hi = std::max(hi, v);
            lo = std::min(lo, v);
        }
        // Each of the 128 bins should be hit ~ N*K/L = 10000*4/128 = 312.5 times.
        // Ratio < 2.0 is a generous bound (true uniform would have ratio ~1.05).
        ASSERT_TRUE(lo > 0);
        ASSERT_TRUE(static_cast<double>(hi) / static_cast<double>(lo) < 2.0);
    });

    // ------------------------------------------------------------------------
    // Test 5: validation — empty Y / K<1 / L<1 / K>255 all throw ia.
    // ------------------------------------------------------------------------
    run_test("clf_derive_indices_rejects_invalid_args", [] {
        auto Y = make_Y();
        // Empty Y.
        ASSERT_TRUE(threw_ia([&] {
            clf::derive_indices(std::vector<uint8_t>{}, 1234, 5, 4, 128);
        }));
        // K < 1.
        ASSERT_TRUE(threw_ia([&] { clf::derive_indices(Y, 1234, 5, 0, 128); }));
        // L < 1.
        ASSERT_TRUE(threw_ia([&] { clf::derive_indices(Y, 1234, 5, 4, 0); }));
        // K > 255 (single-byte k encoding would wrap, breaking determinism).
        ASSERT_TRUE(threw_ia([&] { clf::derive_indices(Y, 1234, 5, 256, 128); }));
        // Boundary: K = 255 should NOT throw.
        auto idx = clf::derive_indices(Y, 1234, 5, 255, 128);
        ASSERT_EQ(static_cast<int>(idx.size()), 255);
        for (int l : idx) { ASSERT_GE(l, 0); ASSERT_LE(l, 127); }
    });

    // ------------------------------------------------------------------------
    // Test 6 (bonus): minimal params (K=1, L=8) round-trip.
    // ------------------------------------------------------------------------
    run_test("clf_derive_indices_minimal_params", [] {
        auto Y = make_Y();
        auto idx = clf::derive_indices(Y, 7, 0, 1, 8);
        ASSERT_EQ(static_cast<int>(idx.size()), 1);
        ASSERT_GE(idx[0], 0);
        ASSERT_LE(idx[0], 7);
        // Reproducible.
        auto idx2 = clf::derive_indices(Y, 7, 0, 1, 8);
        ASSERT_TRUE(idx == idx2);
    });

    // ------------------------------------------------------------------------
    // Test 7: domain separation — derive_indices (tag "INDEX") and
    //         derive_raw_seed (tag "ORRC_SEED") produce different outputs
    //         even with identical (Y, PK, t). Same HMAC key, distinct tags →
    //         distinct 32-byte digests (w.h.p. under HMAC PRF assumption).
    // ------------------------------------------------------------------------
    run_test("clf_derive_indices_domain_separated_from_orrc_seed", [] {
        auto Y = make_Y();
        // Compute the first l_k manually via the "INDEX" HMAC.
        // The first 4 bytes of seed_k (k=0) → u3 → u3 % L.
        auto idx0 = clf::derive_indices(Y, 1234, 5, 1, 1 << 30);   // huge L → u3 % L ≈ u3
        // Manually recompute seed_k for k=0:
        //   msg = uint64_be(1234) || uint16_be(5) || uint8(0) || "INDEX"
        std::vector<uint8_t> msg(8 + 2 + 1 + 5, 0);
        // uint64_be(1234):
        uint64_t pk = 1234;
        for (int i = 7; i >= 0; --i) { msg[i] = static_cast<uint8_t>(pk & 0xFF); pk >>= 8; }
        // uint16_be(5):
        msg[8] = 0; msg[9] = 5;
        // k = 0
        msg[10] = 0;
        // "INDEX" (5 bytes, no NUL)
        const char tag[] = "INDEX";
        for (std::size_t i = 0; i < 5; ++i) msg[11 + i] = static_cast<uint8_t>(tag[i]);

        // We rely on M3's derive_raw_seed taking (Y, pk, t) and producing a
        // distinct 32-byte HMAC because of the "ORRC_SEED" tag. We don't
        // expose derive_indices' internal HMAC, but we can at least confirm
        // the two derivations are independent by checking that, with L = 1<<30
        // (so mod L ≈ identity), idx0[0] is *not* equal to the low byte of
        // raw_seed (which is a different HMAC output).
        auto raw_seed = clf::derive_raw_seed(Y, 1234, 5);
        // Sanity: the two HMAC outputs should differ in at least one of the
        // first 4 bytes. (If they were identical, k=0, "INDEX" vs "ORRC_SEED"
        // would collide — contradicting HMAC PRF.)
        bool differ = false;
        for (int i = 0; i < 4; ++i) {
            // We don't re-derive seed_k here; we use a heuristic: derive_indices
            // with L=1<<30 yields idx0[0] = u3, and u3 mod 1<<30 happens to be
            // the low 30 bits of u3. raw_seed is a different HMAC. Compare the
            // low byte of u3 to raw_seed[3].
            if ((static_cast<uint32_t>(idx0[0]) & 0xFF) != raw_seed[3]) {
                differ = true; break;
            }
        }
        ASSERT_TRUE(differ);
    });

    // ------------------------------------------------------------------------
    // Test 8: default-paper params (K=5, L=128) — {l_k} are well-spread
    //         (no two collide within a single call w.h.p. when K << L).
    // ------------------------------------------------------------------------
    run_test("clf_derive_indices_default_paper_params_no_self_collision", [] {
        auto params = make_test_params();   // K=5, L=128
        auto Y = make_Y();
        auto idx = clf::derive_indices(Y, 1234, 5, params.K, params.L);
        ASSERT_EQ(static_cast<int>(idx.size()), params.K);
        std::unordered_set<int> unique(idx.begin(), idx.end());
        // K=5 indices into L=128 should all be distinct w.h.p.
        // (Birthday: ~K^2/(2L) = 25/256 ≈ 0.1 expected collisions per call.)
        // We don't enforce uniqueness strictly, but require >= K-1 distinct.
        ASSERT_GE(static_cast<int>(unique.size()), params.K - 1);
    });

    // ------------------------------------------------------------------------
    // Test 9: inter-call independence — indices for two unrelated (PK, t)
    //         pairs do not share a common prefix even if K differs.
    // ------------------------------------------------------------------------
    run_test("clf_derive_indices_independent_across_calls", [] {
        auto Y = make_Y();
        auto a = clf::derive_indices(Y, 1234, 5, 4, 128);
        auto b = clf::derive_indices(Y, 4321, 7, 4, 128);
        ASSERT_TRUE(a != b);
        // The first indices (k=0) for two different (PK, t) pairs are
        // almost surely distinct.
        ASSERT_TRUE(a[0] != b[0]);
    });
}
