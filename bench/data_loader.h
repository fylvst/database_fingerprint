#pragma once
/**
 * data_loader.h — Build RelationalDatabase objects from synthetic & real data.
 *
 * Real data:  reads dataset/processed/<name>_Encode.txt produced by preprocess.py
 *   Columns (TSV, values are binary strings):
 *     col0 asin       (80 bits)  -> 3 int32_t  (24 bits each, padded)
 *     col1 reviewText (200 bits) -> 7 int32_t  (low 29 bits each, ~200 bits)
 *     col2 overall    (8 bits)   -> 1 int32_t
 *     col3 verified   (9 bits)   -> 1 int32_t
 *     col4 summary    (200 bits) -> 7 int32_t
 *     col5 key        sequential -> primary_key
 *
 * For benchmarking purposes we collapse each binary column to a single int32_t
 * by taking the low 31 bits (sufficient to exercise the fingerprinting logic
 * at any K ≤ 31; the paper's K = ⌈log₂(Δ)⌉+1 is well within this range).
 * This keeps the schema uniform (5 attributes) and avoids bitmap bookkeeping
 * that would obscure the core timing measurements.
 */
#include "../src/fingerprint/types.h"

#include <cstdint>
#include <string>

namespace bench {

/// Synthetic uniform-random database; all attributes have domain [0, max_val].
/// @param N         number of records
/// @param T         number of fingerprintable attributes (excludes PK)
/// @param max_val   inclusive upper bound for attribute domain
RelationalDatabase make_synthetic_db(size_t N, size_t T, int32_t max_val,
                                       uint64_t seed = 42);

/// Load (up to max_rows) records from a preprocessed Amazon dataset.
/// @param path      e.g. "dataset/processed/gift_cards_Encode.txt"
/// @param max_rows  0 = all
/// @param T_out     set to number of attributes loaded (always 5)
RelationalDatabase load_amazon_db(const std::string& path,
                                    size_t max_rows = 0,
                                    size_t* T_out = nullptr);

}  // namespace bench
