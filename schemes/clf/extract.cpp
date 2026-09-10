#include "extract.h"

#include "commit_entry.h"
#include "derive_indices.h"
#include "open_fp.h"
#include "ndss/fingerprint/fingerprint_extractor.h"

#include <algorithm>
#include <limits>
#include <stdexcept>
#include <unordered_map>
#include <unordered_set>

namespace clf {
namespace {

bool bits(const std::vector<uint8_t>& value, std::size_t size) {
    return value.size() == size &&
           std::all_of(value.begin(), value.end(), [](uint8_t bit) { return bit <= 1; });
}

uint64_t position_key(uint64_t primary_key, uint16_t attribute) {
    // Used only after checking that the pair itself is unique in a bucketed set.
    return primary_key ^ (static_cast<uint64_t>(attribute) << 48) ^
           (primary_key >> 17);
}

struct Position {
    uint64_t primary_key;
    uint16_t attribute;
    bool operator==(const Position& other) const {
        return primary_key == other.primary_key && attribute == other.attribute;
    }
};
struct PositionHash {
    std::size_t operator()(const Position& p) const {
        return static_cast<std::size_t>(position_key(p.primary_key, p.attribute));
    }
};

}  // namespace

ExtractEntry make_extract_entry(uint64_t primary_key, uint16_t attribute,
                                const EntryCommitment& entry) {
    return {primary_key, attribute, entry.s, entry.t_mask};
}

ExtractState extract_init(int L) {
    if (L < 1 || L > Fingerprint::LENGTH_BITS)
        throw std::invalid_argument("clf::extract_init: L must be in [1, 128]");
    return {std::vector<int>(static_cast<std::size_t>(L), 0),
            std::vector<int>(static_cast<std::size_t>(L), 0), 0, 0};
}

void extract_vote(ExtractState& state,
                  const CLFPublicSetup& pp,
                  const std::vector<uint8_t>& Y,
                  const ExtractEntry& entry,
                  int32_t leaked_attribute_value) {
    if (state.c0.size() != static_cast<std::size_t>(pp.params.L) ||
        state.c1.size() != state.c0.size())
        throw std::invalid_argument("clf::extract_vote: state/parameter size mismatch");
    if (Y.empty() || pp.params.L != Fingerprint::LENGTH_BITS || pp.params.K < 1 ||
        pp.params.K > 32 || pp.params.ell2 != static_cast<std::size_t>(pp.params.K))
        throw std::invalid_argument("clf::extract_vote: invalid parameters");
    if (!bits(entry.s, pp.params.ell1) || !bits(entry.t_mask, pp.params.ell2))
        throw std::invalid_argument("clf::extract_vote: malformed theta opening");

    const auto theta = derive_theta(pp.params, Y, entry.primary_key, entry.attribute);
    if (entry.s != theta.first || entry.t_mask != theta.second)
        throw std::invalid_argument("clf::extract_vote: theta opening does not match Y and position");

    ++state.num_entries_processed;
    const auto s_hat = derive_s_hat(pp.params, Y, entry.primary_key, entry.attribute);
    if (entry.s == s_hat) return;

    const auto indices = derive_indices(Y, entry.primary_key, entry.attribute,
                                        pp.params.K, pp.params.L);
    const uint32_t encoded = static_cast<uint32_t>(leaked_attribute_value);
    for (int k = 0; k < pp.params.K; ++k) {
        const uint8_t leaked_bit = static_cast<uint8_t>((encoded >> k) & 1u);
        const uint8_t recovered = leaked_bit ^ entry.t_mask[static_cast<std::size_t>(k)];
        if (recovered == 0) ++state.c0[static_cast<std::size_t>(indices[k])];
        else ++state.c1[static_cast<std::size_t>(indices[k])];
        ++state.num_positions_processed;
    }
}

CLFExtractionResult extract_finalize(const ExtractState& state) {
    if (state.c0.empty() || state.c0.size() != state.c1.size() ||
        state.c0.size() > Fingerprint::LENGTH_BITS ||
        state.num_entries_processed < 0 || state.num_positions_processed < 0)
        throw std::invalid_argument("clf::extract_finalize: invalid state");

    CLFExtractionResult result;
    result.c0 = state.c0;
    result.c1 = state.c1;
    result.num_entries_processed = state.num_entries_processed;
    result.num_positions_processed = state.num_positions_processed;
    for (std::size_t l = 0; l < state.c0.size(); ++l) {
        if (state.c0[l] < 0 || state.c1[l] < 0)
            throw std::invalid_argument("clf::extract_finalize: negative vote count");
        if (state.c0[l] == 0 && state.c1[l] == 0)
            result.uncovered_indices.push_back(static_cast<int>(l));
        else if (state.c0[l] == state.c1[l])
            result.tied_indices.push_back(static_cast<int>(l));
        result.extracted_fp.set_bit(static_cast<int>(l), state.c1[l] > state.c0[l]);
    }
    return result;
}

CLFExtractionResult extract(const CLFPublicSetup& pp,
                            const std::vector<uint8_t>& Y,
                            const std::vector<ExtractEntry>& entries,
                            const RelationalDatabase& leaked_db) {
    if (Y.empty()) throw std::invalid_argument("clf::extract: Y must be non-empty");
    for (const auto& record : leaked_db.records)
        if (record.attributes.size() != leaked_db.domains.size())
            throw std::invalid_argument("clf::extract: malformed leaked database row");

    std::unordered_map<uint64_t, std::size_t> rows;
    rows.reserve(leaked_db.records.size());
    for (std::size_t i = 0; i < leaked_db.records.size(); ++i)
        if (!rows.emplace(leaked_db.records[i].primary_key, i).second)
            throw std::invalid_argument("clf::extract: duplicate leaked primary key");

    std::unordered_set<Position, PositionHash> positions;
    positions.reserve(entries.size());
    auto state = extract_init(pp.params.L);
    for (const auto& entry : entries) {
        if (!positions.insert({entry.primary_key, entry.attribute}).second)
            throw std::invalid_argument("clf::extract: duplicate audit entry");
        const auto row = rows.find(entry.primary_key);
        if (row == rows.end()) continue;  // subset attack
        if (entry.attribute >= leaked_db.domains.size())
            throw std::invalid_argument("clf::extract: attribute out of range");
        const auto& domain = leaked_db.domains[entry.attribute];
        const int32_t value = leaked_db.records[row->second].attributes[entry.attribute];
        if (!domain.fingerprint || domain.is_null(value)) continue;
        if (domain.num_bits() < pp.params.K)
            throw std::invalid_argument("clf::extract: attribute has fewer than K bits");
        extract_vote(state, pp, Y, entry, value);
    }
    return extract_finalize(state);
}

std::pair<int, int> identify_traitor(const Fingerprint& extracted,
                                     const std::vector<Fingerprint>& candidates,
                                     int threshold_D) {
    if (threshold_D < 0 || threshold_D > Fingerprint::LENGTH_BITS)
        throw std::invalid_argument("clf::identify_traitor: threshold out of range");
    return FingerprintExtractor::identify_traitor(extracted, candidates, threshold_D);
}

}  // namespace clf
