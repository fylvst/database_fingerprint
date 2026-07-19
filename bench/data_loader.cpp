/**
 * data_loader.cpp
 */
#include "data_loader.h"

#include <cassert>
#include <cstring>
#include <fstream>
#include <random>
#include <sstream>
#include <stdexcept>

namespace bench {

// ---- Synthetic ------------------------------------------------------------

RelationalDatabase make_synthetic_db(size_t N, size_t T, int32_t max_val,
                                       uint64_t seed) {
    RelationalDatabase db;
    db.domains.resize(T);
    for (size_t t = 0; t < T; ++t) {
        db.domains[t].name       = "attr_" + std::to_string(t);
        db.domains[t].min_val    = 0;
        db.domains[t].max_val    = max_val;
        db.domains[t].fingerprint = true;
    }
    db.records.reserve(N);
    std::mt19937_64 rng(seed);
    for (size_t i = 0; i < N; ++i) {
        Record r;
        r.primary_key = i + 1;
        r.attributes.resize(T);
        for (size_t t = 0; t < T; ++t) {
            // uniform in [0, max_val]
            r.attributes[t] = static_cast<int32_t>(rng() % (static_cast<uint64_t>(max_val) + 1));
        }
        db.records.push_back(std::move(r));
    }
    return db;
}

// ---- Real (Amazon preprocessed TSV) ---------------------------------------

/// Parse a binary string of '0'/'1' chars into a single uint32 by taking
/// the low 31 bits (so values stay non-negative int32_t).
static uint32_t binstr_to_uint31(const std::string& s) {
    uint32_t v = 0;
    // Walk from LSB (rightmost char) taking up to 31 bits.
    int bits = 0;
    for (auto it = s.rbegin(); it != s.rend() && bits < 31; ++it, ++bits) {
        if (*it == '1') v |= (1u << bits);
    }
    return v;
}

RelationalDatabase load_amazon_db(const std::string& path,
                                    size_t max_rows,
                                    size_t* T_out) {
    std::ifstream in(path);
    if (!in) throw std::runtime_error("Cannot open " + path);

    constexpr size_t T = 5;  // asin, reviewText, overall, verified, summary
    if (T_out) *T_out = T;

    RelationalDatabase db;
    db.domains.resize(T);
    // Domain bounds chosen from the data schema; fingerprint = true for all.
    db.domains[0] = {"asin",       0, (1u << 31) - 1, true};
    db.domains[1] = {"reviewText", 0, (1u << 31) - 1, true};
    db.domains[2] = {"overall",    0, 255,            true};   // 8-bit
    db.domains[3] = {"verified",   0, 511,            true};   // 9-bit
    db.domains[4] = {"summary",    0, (1u << 31) - 1, true};

    std::string line;
    if (!std::getline(in, line)) return db;   // skip header

    size_t loaded = 0;
    while (std::getline(in, line)) {
        if (line.empty()) continue;

        // Tab-separated, fields optionally double-quoted.
        std::vector<std::string> fields;
        fields.reserve(T + 1);
        std::string cur;
        bool in_quote = false;
        for (char c : line) {
            if (c == '"') { in_quote = !in_quote; continue; }
            if (c == '\t' && !in_quote) { fields.push_back(cur); cur.clear(); continue; }
            cur.push_back(c);
        }
        fields.push_back(cur);

        if (fields.size() < T + 1) continue;   // malformed

        Record r;
        r.primary_key = std::stoull(fields[T]);   // last col = key
        r.attributes.resize(T);
        for (size_t t = 0; t < T; ++t) {
            r.attributes[t] = static_cast<int32_t>(binstr_to_uint31(fields[t]));
        }
        db.records.push_back(std::move(r));

        ++loaded;
        if (max_rows && loaded >= max_rows) break;
    }
    return db;
}

}  // namespace bench
