#include "test_framework.h"
#include "clf/commit_entry.h"
#include "clf/commit_fingerprint.h"
#include "clf/extract.h"
#include "clf/open_fp.h"
#include "clf/params.h"
#include "clf/setup.h"
#include "ndss/fingerprint/fingerprint_generator.h"

#include <cmath>

namespace {
using namespace clf;

struct Pipeline {
    CLFPublicSetup pp;
    std::vector<uint8_t> Y;
    orrc::GenResult owner;
    std::vector<Fingerprint> candidates;
    std::vector<FingerprintCommitment> fingerprint_commitments;
    std::vector<EntryCommitment> commitments;
    std::vector<ExtractEntry> openings;
    RelationalDatabase leaked;
    int target = 3;
};

std::vector<uint8_t> message_bits(uint32_t value, int K) {
    std::vector<uint8_t> bits(static_cast<std::size_t>(K));
    for (int k = 0; k < K; ++k) bits[k] = static_cast<uint8_t>((value >> k) & 1u);
    return bits;
}

int32_t pack_output(const std::vector<uint8_t>& bits) {
    uint32_t value = 512u;
    for (std::size_t k = 0; k < bits.size(); ++k)
        value = (value & ~(1u << k)) | (static_cast<uint32_t>(bits[k]) << k);
    return static_cast<int32_t>(value);
}

Pipeline build_pipeline() {
    Pipeline p;
    p.pp = setup_from_seed(clf_params_from_paper(std::log(3.0), 15, 5), 1010);
    p.Y = {0x41,0x52,0x63,0x74,0x85,0x96,0xa7,0xb8,
           0xc9,0xda,0xeb,0xfc,0x1d,0x2e,0x3f,0x40};
    p.owner = orrc::gen(p.pp.orrc_set.gen);
    FingerprintGenerator generator(p.Y);
    for (int sp = 0; sp < 5; ++sp) {
        const std::string id = "clf-e2e-sp-" + std::to_string(sp);
        p.candidates.push_back(generator.generate(id));
        p.fingerprint_commitments.push_back(
            commit_fingerprint(p.pp, p.candidates.back(), id));
    }
    p.leaked.domains.push_back({"value", 0, 1023, true});

    constexpr int record_count = 96;
    p.commitments.reserve(record_count);
    p.openings.reserve(record_count);
    p.leaked.records.reserve(record_count);
    for (int i = 0; i < record_count; ++i) {
        const uint64_t pk = static_cast<uint64_t>(50000 + i);
        const uint32_t original = static_cast<uint32_t>((i * 37 + 19) & 1023);
        auto entry = commit_entry(p.pp, p.Y, p.owner.sk, p.owner.pk, pk, 0,
                                  message_bits(original, p.pp.params.K));
        HiddenFPContext context{1,"e2e-params-1010","dataset-e2e","SP-3",
                                "batch-e2e",pk,0};
        const auto opened = open_fp(p.pp, p.Y, p.owner.pk, entry,
                                    p.fingerprint_commitments[p.target], context);
        ASSERT_TRUE(verify_fp(opened.release, opened.statement, opened.proof));
        ASSERT_TRUE(verify_entry(p.pp, p.owner.pk, entry));
        p.leaked.records.push_back({pk, {pack_output(opened.statement.m_hat)}});
        p.openings.push_back(make_extract_entry(pk, 0, entry));
        p.commitments.push_back(std::move(entry));
    }

    // Every SP receives at least one independently bound OpenFP release. The
    // target SP above receives the full database; the other calls verify SP
    // isolation without repeating the full, expensive proof set five times.
    for (int sp = 0; sp < 5; ++sp) {
        HiddenFPContext context{1,"e2e-params-1010","dataset-e2e",
                                "SP-" + std::to_string(sp),"batch-e2e",50000,0};
        const auto opened = open_fp(p.pp, p.Y, p.owner.pk, p.commitments.front(),
                                    p.fingerprint_commitments[sp], context);
        ASSERT_TRUE(verify_fp(opened.release, opened.statement, opened.proof));
        ASSERT_TRUE(opened.statement.com_f == p.fingerprint_commitments[sp].com_f);
    }
    return p;
}

const Pipeline& pipeline() {
    static const Pipeline value = build_pipeline();
    return value;
}

void single_and_multi_sp() {
    const auto& p = pipeline();
    const auto recovered = extract(p.pp, p.Y, p.openings, p.leaked);
    const auto accused = identify_traitor(recovered.extracted_fp,
                                          p.candidates, p.pp.params.D);
    ASSERT_EQ(accused.first, p.target);
    ASSERT_GE(accused.second, p.pp.params.D + 1);
    for (int sp = 0; sp < 5; ++sp)
        ASSERT_TRUE(verify_fingerprint_commitment(p.pp, p.fingerprint_commitments[sp]));
}

void subset_attack() {
    const auto& p = pipeline();
    auto subset = p.leaked;
    subset.records.clear();
    for (std::size_t i = 0; i < p.leaked.records.size(); ++i)
        if (i % 10 < 7) subset.records.push_back(p.leaked.records[i]);
    const auto recovered = extract(p.pp, p.Y, p.openings, subset);
    const auto accused = identify_traitor(recovered.extracted_fp,
                                          p.candidates, p.pp.params.D);
    ASSERT_EQ(accused.first, p.target);
    ASSERT_GE(accused.second, p.pp.params.D + 1);
}

void flipping_attack() {
    const auto& p = pipeline();
    auto attacked = p.leaked;
    for (std::size_t i = 0; i < attacked.records.size(); ++i) {
        uint32_t value = static_cast<uint32_t>(attacked.records[i].attributes[0]);
        for (int k = 0; k < p.pp.params.K; ++k)
            if ((static_cast<int>(i) * 5 + k * 7) % 10 < 3) value ^= (1u << k);
        attacked.records[i].attributes[0] = static_cast<int32_t>(value);
    }
    const auto recovered = extract(p.pp, p.Y, p.openings, attacked);
    const auto accused = identify_traitor(recovered.extracted_fp,
                                          p.candidates, p.pp.params.D);
    ASSERT_EQ(accused.first, p.target);
    ASSERT_GE(accused.second, p.pp.params.D + 1);
}

void audit_non_repudiation() {
    const auto& p = pipeline();
    const auto& fp = p.fingerprint_commitments[p.target];
    ASSERT_TRUE(open_fingerprint_commitment(p.pp, fp.com_f, fp.f_c, fp.rho_c));
    for (std::size_t i = 0; i < p.commitments.size(); ++i) {
        ASSERT_TRUE(verify_entry(p.pp, p.owner.pk, p.commitments[i]));
        const auto theta = derive_theta(p.pp.params, p.Y,
                                        p.openings[i].primary_key,
                                        p.openings[i].attribute);
        ASSERT_TRUE(theta.first == p.openings[i].s);
        ASSERT_TRUE(theta.second == p.openings[i].t_mask);
    }
}

}  // namespace

void run_clf_e2e_tests() {
    run_test("clf_e2e_single_and_multi_sp", single_and_multi_sp);
    run_test("clf_e2e_70_percent_subset_attack", subset_attack);
    run_test("clf_e2e_30_percent_bit_flip_attack", flipping_attack);
    run_test("clf_e2e_non_repudiation_audit", audit_non_repudiation);
}
