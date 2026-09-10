#include "test_framework.h"
#include "clf/extract.h"
#include "clf/commit_entry.h"
#include "clf/derive_indices.h"
#include "clf/open_fp.h"
#include "clf/params.h"
#include "clf/setup.h"

#include <cmath>

namespace {
using namespace clf;

struct Fixture {
    CLFPublicSetup pp;
    std::vector<uint8_t> Y;
    Fingerprint fingerprint;
    RelationalDatabase leaked;
    std::vector<ExtractEntry> entries;
    int expected_votes = 0;
};

Fixture fixture(bool attack = false, bool subset = false) {
    Fixture f;
    f.pp = setup_from_seed(clf_params_from_paper(std::log(3.0), 15, 10), 909);
    f.Y = {9,8,7,6,5,4,3,2,1,0,11,12,13,14,15,16};
    for (int l = 0; l < Fingerprint::LENGTH_BITS; ++l)
        f.fingerprint.set_bit(l, ((l * 17 + 3) % 11) < 5);
    f.leaked.domains.push_back({"value", 0, 1023, true});

    constexpr int records = 1200;
    f.entries.reserve(records);
    for (int i = 0; i < records; ++i) {
        const uint64_t pk = static_cast<uint64_t>(10000 + i);
        const auto theta = derive_theta(f.pp.params, f.Y, pk, 0);
        f.entries.push_back({pk, 0, theta.first, theta.second});
        if (subset && (i % 2 != 0)) continue;

        uint32_t value = 512u;
        const auto s_hat = derive_s_hat(f.pp.params, f.Y, pk, 0);
        const auto indices = derive_indices(f.Y, pk, 0, f.pp.params.K, f.pp.params.L);
        const bool perturb = s_hat != theta.first;
        if (perturb) f.expected_votes += f.pp.params.K;
        for (int k = 0; k < f.pp.params.K; ++k) {
            uint8_t bit = perturb
                ? static_cast<uint8_t>(theta.second[k] ^ f.fingerprint.get_bit(indices[k]))
                : static_cast<uint8_t>((pk >> k) & 1u);
            if (attack && perturb && ((i + k) % 5 == 0)) bit ^= 1;
            value = (value & ~(1u << k)) | (static_cast<uint32_t>(bit) << k);
        }
        f.leaked.records.push_back({pk, {static_cast<int32_t>(value)}});
    }
    return f;
}

void perfect_and_branch_filtering() {
    const auto f = fixture();
    const auto result = extract(f.pp, f.Y, f.entries, f.leaked);
    ASSERT_EQ(result.extracted_fp.bit_matches(f.fingerprint), 128);
    ASSERT_TRUE(result.uncovered_indices.empty());
    ASSERT_TRUE(result.tied_indices.empty());
    ASSERT_EQ(result.num_entries_processed, static_cast<int>(f.leaked.num_records()));
    ASSERT_EQ(result.num_positions_processed, f.expected_votes);
    ASSERT_TRUE(result.num_positions_processed <
                result.num_entries_processed * f.pp.params.K);
}

void attacks_and_subsets() {
    const auto attacked = fixture(true, false);
    const auto attack_result = extract(attacked.pp, attacked.Y, attacked.entries, attacked.leaked);
    ASSERT_GE(attack_result.extracted_fp.bit_matches(attacked.fingerprint), 120);

    const auto subset = fixture(false, true);
    const auto subset_result = extract(subset.pp, subset.Y, subset.entries, subset.leaked);
    ASSERT_GE(subset_result.extracted_fp.bit_matches(subset.fingerprint), 120);
    ASSERT_EQ(subset_result.num_entries_processed, static_cast<int>(subset.leaked.num_records()));
    ASSERT_EQ(subset_result.num_positions_processed, subset.expected_votes);
}

void unresolved_bits_are_reported() {
    auto state = extract_init(Fingerprint::LENGTH_BITS);
    state.c0[4] = 2; state.c1[4] = 2;
    state.c1[7] = 1;
    const auto result = extract_finalize(state);
    ASSERT_TRUE(result.extracted_fp.get_bit(4) == 0);
    ASSERT_TRUE(result.extracted_fp.get_bit(7) == 1);
    ASSERT_TRUE(result.tied_indices == std::vector<int>{4});
    ASSERT_EQ(result.uncovered_indices.size(), 126u);
}

void rejects_bad_audit_material() {
    auto f = fixture(false, true);
    auto bad = f.entries.front(); bad.t_mask[0] ^= 1;
    auto state = extract_init(f.pp.params.L);
    bool threw = false;
    try { extract_vote(state, f.pp, f.Y, bad, f.leaked.records.front().attributes[0]); }
    catch (const std::invalid_argument&) { threw = true; }
    ASSERT_TRUE(threw);

    auto duplicates = f.entries;
    duplicates.push_back(f.entries.front());
    threw = false;
    try { (void)extract(f.pp, f.Y, duplicates, f.leaked); }
    catch (const std::invalid_argument&) { threw = true; }
    ASSERT_TRUE(threw);

    auto duplicate_db = f.leaked;
    duplicate_db.records.push_back(duplicate_db.records.front());
    threw = false;
    try { (void)extract(f.pp, f.Y, f.entries, duplicate_db); }
    catch (const std::invalid_argument&) { threw = true; }
    ASSERT_TRUE(threw);
}

void identification_wrapper() {
    const auto f = fixture();
    const auto extracted = extract(f.pp, f.Y, f.entries, f.leaked).extracted_fp;
    Fingerprint other;
    const auto identified = identify_traitor(extracted, {other, f.fingerprint}, f.pp.params.D);
    ASSERT_EQ(identified.first, 1);
    ASSERT_EQ(identified.second, 128);
}

}  // namespace

void run_clf_extract_tests() {
    run_test("clf_extract_perfect_and_filters_direct_branch", perfect_and_branch_filtering);
    run_test("clf_extract_tolerates_flips_and_subset", attacks_and_subsets);
    run_test("clf_extract_reports_uncovered_and_ties", unresolved_bits_are_reported);
    run_test("clf_extract_rejects_bad_audit_material", rejects_bad_audit_material);
    run_test("clf_extract_identifies_traitor", identification_wrapper);
}
