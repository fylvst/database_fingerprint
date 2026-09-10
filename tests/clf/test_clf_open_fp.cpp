#include "test_framework.h"
#include "clf/open_fp.h"
#include "clf/commit_entry.h"
#include "clf/commit_fingerprint.h"
#include "clf/derive_indices.h"
#include "clf/params.h"
#include "clf/setup.h"
#include "ndss/crypto/crypto_utils.h"

#include <algorithm>
#include <cmath>

namespace {
using namespace clf;

std::vector<uint8_t> owner_key() {
    return {0x10,0x21,0x32,0x43,0x54,0x65,0x76,0x87,
            0x98,0xa9,0xba,0xcb,0xdc,0xed,0xfe,0x0f};
}

void derive_s_hat_contract() {
    const auto params = clf_params_from_paper(std::log(3.0), 15, 10);
    const auto Y = owner_key();
    const auto actual = derive_s_hat(params, Y, 0x0102030405060708ULL, 0x090a);
    ASSERT_EQ(actual.size(), params.ell1);
    ASSERT_TRUE(std::all_of(actual.begin(), actual.end(), [](uint8_t b){ return b <= 1; }));
    ASSERT_TRUE(actual == derive_s_hat(params, Y, 0x0102030405060708ULL, 0x090a));
    ASSERT_TRUE(actual != derive_s_hat(params, Y, 0x0102030405060709ULL, 0x090a));

    std::vector<uint8_t> message{1,2,3,4,5,6,7,8,9,10,'S','H','A','T'};
    const auto digest = crypto::hmac_sha256(Y, message);
    for (std::size_t i = 0; i < actual.size(); ++i)
        ASSERT_EQ(actual[i], (digest[i / 8] >> (i % 8)) & 1);

    bool threw = false;
    try { (void)derive_s_hat(params, {}, 1, 2); }
    catch (const std::invalid_argument&) { threw = true; }
    ASSERT_TRUE(threw);
}

void end_to_end(int sensitivity) {
    const auto params = clf_params_from_paper(std::log(3.0), sensitivity, 10);
    const auto pp = setup_from_seed(params, 707);
    const auto owner = orrc::gen(pp.orrc_set.gen);
    const auto Y = owner_key();
    HiddenFPContext context{1,"params-707","dataset-v1","SP-7","batch-2",1234,5};
    std::vector<uint8_t> m(params.K);
    for (int k = 0; k < params.K; ++k) m[k] = static_cast<uint8_t>(k & 1);
    const auto entry = commit_entry(pp, Y, owner.sk, owner.pk,
                                    context.primary_key, context.attribute, m);
    Fingerprint fingerprint;
    for (int l = 0; l < Fingerprint::LENGTH_BITS; l += 3) fingerprint.set_bit(l, true);
    const auto committed_fp = commit_fingerprint(pp, fingerprint, "recipient-7");

    const auto result = open_fp(pp, Y, owner.pk, entry, committed_fp, context);
    ASSERT_TRUE(result.statement.context == context);
    ASSERT_TRUE(result.statement.owner_pk == owner.pk);
    ASSERT_TRUE(result.statement.c == entry.c);
    ASSERT_TRUE(result.statement.com_f == committed_fp.com_f);
    ASSERT_TRUE(result.statement.indices == derive_indices(
        Y, context.primary_key, context.attribute, params.K, params.L));
    ASSERT_TRUE(result.release.context == context);
    ASSERT_TRUE(result.release.statement_digest == hidden_fp_statement_digest(result.statement));
    ASSERT_TRUE(verify_fp(result.release, result.statement, result.proof));

    const auto s_hat = derive_s_hat(params, Y, context.primary_key, context.attribute);
    const bool unchanged = s_hat == entry.s;
    for (int k = 0; k < params.K; ++k) {
        const uint8_t selected = fingerprint.get_bit(result.statement.indices[k]);
        const uint8_t expected = unchanged ? m[k] : (entry.t_mask[k] ^ selected);
        ASSERT_EQ(result.statement.m_hat[k], expected);
    }
}

void rejects_inconsistent_private_inputs() {
    const auto params = clf_params_from_paper(std::log(3.0), 1, 10);
    const auto pp = setup_from_seed(params, 708);
    const auto owner = orrc::gen(pp.orrc_set.gen);
    const auto Y = owner_key();
    HiddenFPContext context{1,"params-708","dataset-v1","SP-8","batch-1",99,2};
    const auto entry = commit_entry(pp, Y, owner.sk, owner.pk, 99, 2, {1});
    Fingerprint f;
    const auto fp = commit_fingerprint(pp, f, "recipient-8");

    auto must_throw = [&](const EntryCommitment& e, const FingerprintCommitment& c,
                          const HiddenFPContext& x, const orrc::Point& pk) {
        bool threw = false;
        try { (void)open_fp(pp, Y, pk, e, c, x); }
        catch (const std::invalid_argument&) { threw = true; }
        ASSERT_TRUE(threw);
    };
    auto wrong_context = context;
    do { ++wrong_context.primary_key; }
    while (derive_theta(params, Y, wrong_context.primary_key, wrong_context.attribute) ==
           derive_theta(params, Y, context.primary_key, context.attribute));
    must_throw(entry, fp, wrong_context, owner.pk);
    auto wrong_entry = entry; wrong_entry.key = orrc::Scalar::one();
    must_throw(wrong_entry, fp, context, owner.pk);
    auto wrong_fp = fp; wrong_fp.f_c.set_bit(0, true);
    must_throw(entry, wrong_fp, context, owner.pk);
    const auto other = orrc::gen(pp.orrc_set.gen);
    must_throw(entry, fp, context, other.pk);
}

}  // namespace

void run_clf_open_fp_tests() {
    run_test("clf_open_fp_shat_domain_and_bit_order", derive_s_hat_contract);
    run_test("clf_open_fp_end_to_end_k1", [] { end_to_end(1); });
    run_test("clf_open_fp_end_to_end_k5", [] { end_to_end(15); });
    run_test("clf_open_fp_rejects_inconsistent_private_inputs", rejects_inconsistent_private_inputs);
}
