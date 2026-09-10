#pragma once

/** CLF.Extract: recover a fingerprint without the original database. */

#include "types.h"

#include <utility>

namespace clf {

/// Audit-time opening of the deterministic ORRC theta for one entry.
struct ExtractEntry {
    uint64_t primary_key = 0;
    uint16_t attribute = 0;
    std::vector<uint8_t> s;
    std::vector<uint8_t> t_mask;
};

ExtractEntry make_extract_entry(uint64_t primary_key, uint16_t attribute,
                                const EntryCommitment& entry);

struct ExtractState {
    std::vector<int> c0;
    std::vector<int> c1;
    int num_entries_processed = 0;
    int num_positions_processed = 0;
};

struct CLFExtractionResult {
    Fingerprint extracted_fp;
    std::vector<int> c0;
    std::vector<int> c1;
    std::vector<int> uncovered_indices;
    std::vector<int> tied_indices;
    int num_entries_processed = 0;
    int num_positions_processed = 0;
};

ExtractState extract_init(int L);

/// Add votes for one audit opening. Direct-path entries (s == s_hat) are
/// skipped because their released bits contain the original message, not f.
void extract_vote(ExtractState& state,
                  const CLFPublicSetup& pp,
                  const std::vector<uint8_t>& Y,
                  const ExtractEntry& entry,
                  int32_t leaked_attribute_value);

/// Majority vote. Uncovered positions and ties are explicitly reported and
/// receive the deterministic fallback bit 0 in extracted_fp.
CLFExtractionResult extract_finalize(const ExtractState& state);

/// Match audit openings to leaked records by primary key. The original
/// database and original attribute values are not inputs.
CLFExtractionResult extract(const CLFPublicSetup& pp,
                            const std::vector<uint8_t>& Y,
                            const std::vector<ExtractEntry>& entries,
                            const RelationalDatabase& leaked_db);

std::pair<int, int> identify_traitor(const Fingerprint& extracted,
                                     const std::vector<Fingerprint>& candidates,
                                     int threshold_D);

}  // namespace clf
