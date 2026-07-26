/**
 * test_clf_commit_entry.cpp — M3 acceptance tests for CLF.CommitEntry.
 *
 * Verifies (per VF_Print §3.2 and CLF progress doc M3 验收测试):
 *   1. Determinism: derive_theta / derive_raw_seed are deterministic in
 *      (Y, PK_i, t_attr) — same inputs → same outputs.
 *   2. Input-dependence: distinct (Y, PK_i, t_attr) → distinct θ (w.h.p.).
 *   3. Shape: s.size() == ℓ₁, t_mask.size() == ℓ₂, bits ∈ {0,1}, LSB-first
 *      bit extraction matches raw_seed.
 *   4. VerCommit + Schnorr.Ver: commit_entry produces a verifiable EntryCommitment
 *      (spec 验收测试 #2, #3); verify_entry returns true.
 *   5. Tamper-resistance: verify_entry rejects tampered c, tampered sig, wrong
 *      pk_O; commit_entry rejects empty Y and wrong-size m.
 *   6. `key` contract: ec.key is the ORRC secret scalar (non-zero, satisfies
 *      c.pk = key * gen) — the contract M7 OpenFP relies on.
 */

#include "test_framework.h"
#include "../src/clf/commit_entry.h"
#include "../src/clf/params.h"
#include "../src/clf/setup.h"
#include "../src/clf/types.h"

#include "orrc/commitscheme.hpp"
#include "orrc/point.hpp"
#include "orrc/scalar.hpp"

#include <cstddef>
#include <cstdint>
#include <stdexcept>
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

std::vector<uint8_t> make_Y() {
    return {0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
            0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF};
}

orrc::GenResult make_owner_keypair(const orrc::Set& set) { return orrc::gen(set.gen); }

/// Deterministic CLFPublicSetup (seeded) so tests are reproducible.
clf::CLFPublicSetup make_pp(const clf::CLFParams& params) {
    return clf::setup_from_seed(params, 0xC0FFEEULL);
}

/// ℓ₂-bit message: fixed pattern 0b10110010 truncated to ℓ₂ bits.
std::vector<uint8_t> make_message(std::size_t ell2) {
    const std::vector<uint8_t> pattern{1, 0, 1, 1, 0, 0, 1, 0};
    std::vector<uint8_t> m; m.reserve(ell2);
    for (std::size_t i = 0; i < ell2; ++i) m.push_back(pattern[i % pattern.size()]);
    return m;
}

bool all_bits_valid(const std::vector<uint8_t>& v) {
    for (uint8_t b : v) if (b != 0 && b != 1) return false;
    return true;
}

template <typename Fn> bool threw_ia(Fn fn) {
    try { fn(); } catch (const std::invalid_argument&) { return true; }
    catch (...) { return false; }
    return false;
}

}  // namespace

void run_clf_commit_entry_tests() {

    // Test 1: derive_raw_seed is deterministic in (Y, PK_i, t_attr).
    run_test("clf_derive_raw_seed_deterministic", [] {
        auto Y = make_Y();
        auto a = clf::derive_raw_seed(Y, 1234, 5);
        auto b = clf::derive_raw_seed(Y, 1234, 5);
        ASSERT_TRUE(a == b);
        for (int i = 0; i < 5; ++i) ASSERT_TRUE(clf::derive_raw_seed(Y, 1234, 5) == a);
    });

    // Test 2: distinct (Y, pk, t) → distinct 32-byte outputs (HMAC is a PRF).
    run_test("clf_derive_raw_seed_input_dependent", [] {
        auto Y = make_Y();
        auto a = clf::derive_raw_seed(Y, 1234, 5);
        auto Y2 = Y; Y2[0] ^= 0xFF;
        auto b = clf::derive_raw_seed(Y2, 1234, 5);
        auto c = clf::derive_raw_seed(Y, 4321, 5);  // different pk
        auto d = clf::derive_raw_seed(Y, 1234, 7);  // different t_attr
        ASSERT_TRUE(a != b); ASSERT_TRUE(a != c); ASSERT_TRUE(a != d);
        ASSERT_TRUE(b != c && b != d && c != d);
    });

    // Test 3: derive_theta shape + LSB-first bit extraction matches raw_seed.
    run_test("clf_derive_theta_shape_and_bit_values", [] {
        auto params = make_test_params();   // ℓ₁=5, ℓ₂=5
        auto Y = make_Y();
        auto raw = clf::derive_raw_seed(Y, 1234, 5);
        auto theta = clf::derive_theta(params, Y, 1234, 5);
        const auto& s = theta.first;
        const auto& t_mask = theta.second;

        ASSERT_EQ(s.size(), params.ell1);
        ASSERT_EQ(t_mask.size(), params.ell2);
        ASSERT_TRUE(all_bits_valid(s));
        ASSERT_TRUE(all_bits_valid(t_mask));

        for (std::size_t i = 0; i < params.ell1; ++i) {
            ASSERT_EQ(static_cast<int>(s[i]), static_cast<int>((raw[i / 8] >> (i % 8)) & 1));
        }
        for (std::size_t j = 0; j < params.ell2; ++j) {
            std::size_t idx = params.ell1 + j;
            ASSERT_EQ(static_cast<int>(t_mask[j]), static_cast<int>((raw[idx / 8] >> (idx % 8)) & 1));
        }
    });

    // Test 4: derive_theta is deterministic (spec 验收测试 #1).
    run_test("clf_derive_theta_deterministic", [] {
        auto params = make_test_params();
        auto Y = make_Y();
        auto t1 = clf::derive_theta(params, Y, 1234, 5);
        auto t2 = clf::derive_theta(params, Y, 1234, 5);
        ASSERT_TRUE(t1.first  == t2.first);
        ASSERT_TRUE(t1.second == t2.second);
    });

    // Test 5: distinct Y / pk / t → distinct θ (spec 验收测试 #4, #5 combined).
    run_test("clf_derive_theta_distinct_inputs_distinct_theta", [] {
        auto params = make_test_params();
        auto Y = make_Y();
        auto t1 = clf::derive_theta(params, Y, 1234, 5);

        auto Y2 = Y; Y2[0] ^= 0xFF;       // different Y
        auto t2 = clf::derive_theta(params, Y2, 1234, 5);
        ASSERT_TRUE(t1.first != t2.first || t1.second != t2.second);

        auto t3 = clf::derive_theta(params, Y, 4321, 5);   // different pk
        ASSERT_TRUE(t1.first != t3.first || t1.second != t3.second);

        auto t4 = clf::derive_theta(params, Y, 1234, 7);   // different t_attr
        ASSERT_TRUE(t1.first != t4.first || t1.second != t4.second);
    });

    // Test 6: commit_entry → verify_entry (spec 验收测试 #2, #3 combined).
    run_test("clf_commit_entry_produces_verifiable_commitment", [] {
        auto params = make_test_params();
        auto pp = make_pp(params);
        auto Y = make_Y();
        auto owner = make_owner_keypair(pp.orrc_set);
        auto m = make_message(params.ell2);

        auto ec = clf::commit_entry(pp, Y, owner.sk, owner.pk, 1234, 5, m);
        ASSERT_TRUE(clf::verify_entry(pp, owner.pk, ec));
    });

    // Test 7: ec.s/ec.t_mask match derive_theta; ec.key is the ORRC scalar
    //         (non-zero, c.pk = key*gen) — the contract M7 OpenFP relies on.
    run_test("clf_commit_entry_theta_and_key_consistent", [] {
        auto params = make_test_params();
        auto pp = make_pp(params);
        auto Y = make_Y();
        auto owner = make_owner_keypair(pp.orrc_set);
        auto m = make_message(params.ell2);

        auto ec = clf::commit_entry(pp, Y, owner.sk, owner.pk, 1234, 5, m);
        auto theta = clf::derive_theta(params, Y, 1234, 5);
        ASSERT_TRUE(ec.s      == theta.first);
        ASSERT_TRUE(ec.t_mask == theta.second);

        ASSERT_TRUE(!ec.key.is_zero());
        ASSERT_TRUE((ec.key * pp.orrc_set.gen) == ec.c.pk);
    });

    // Test 8: verify_entry rejects tampered c, tampered sig, wrong pk_O;
    //         commit_entry rejects empty Y and wrong-size m.
    run_test("clf_verify_entry_rejects_tampering_and_invalid_args", [] {
        auto params = make_test_params();
        auto pp = make_pp(params);
        auto Y = make_Y();
        auto owner = make_owner_keypair(pp.orrc_set);
        auto m = make_message(params.ell2);

        auto ec = clf::commit_entry(pp, Y, owner.sk, owner.pk, 1234, 5, m);
        ASSERT_TRUE(clf::verify_entry(pp, owner.pk, ec));

        // (a) Tamper with c: flip c.pk to a different point.
        auto ec_bad_c = ec;
        ec_bad_c.c.pk = orrc::Point::base();
        ASSERT_TRUE(!clf::verify_entry(pp, owner.pk, ec_bad_c));

        // (b) Tamper with sig: add one to sig.z.
        auto ec_bad_sig = ec;
        ec_bad_sig.sig.z = ec_bad_sig.sig.z + orrc::Scalar::one();
        ASSERT_TRUE(!clf::verify_entry(pp, owner.pk, ec_bad_sig));

        // (c) Wrong Owner public key.
        auto other_owner = make_owner_keypair(pp.orrc_set);
        ASSERT_TRUE(!clf::verify_entry(pp, other_owner.pk, ec));

        // (d) commit_entry rejects empty Y.
        ASSERT_TRUE(threw_ia([&] {
            clf::commit_entry(pp, std::vector<uint8_t>{}, owner.sk, owner.pk, 1234, 5, m);
        }));
        // (e) commit_entry rejects wrong-size m.
        ASSERT_TRUE(threw_ia([&] {
            clf::commit_entry(pp, Y, owner.sk, owner.pk, 1234, 5,
                              std::vector<uint8_t>(params.ell2 + 1, 0));
        }));
        // (f) commit_entry rejects empty m when ell2 > 0.
        ASSERT_TRUE(threw_ia([&] {
            clf::commit_entry(pp, Y, owner.sk, owner.pk, 1234, 5, std::vector<uint8_t>{});
        }));
    });

    // Test 9 (bonus): minimal params (K=1, ℓ₁=1, ℓ₂=1) round-trip.
    run_test("clf_commit_entry_minimal_params_roundtrip", [] {
        auto params = make_minimal_params();
        auto pp = make_pp(params);
        auto Y = make_Y();
        auto owner = make_owner_keypair(pp.orrc_set);
        auto m = std::vector<uint8_t>{1};

        auto ec = clf::commit_entry(pp, Y, owner.sk, owner.pk, 7, 0, m);
        ASSERT_TRUE(clf::verify_entry(pp, owner.pk, ec));
        ASSERT_EQ(ec.s.size(), 1u);
        ASSERT_EQ(ec.t_mask.size(), 1u);
        ASSERT_TRUE(ec.s[0] == 0 || ec.s[0] == 1);
        ASSERT_TRUE(ec.t_mask[0] == 0 || ec.t_mask[0] == 1);
    });
}
