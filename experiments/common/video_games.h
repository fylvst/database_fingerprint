#pragma once

#include "ndss/fingerprint/types.h"

#include <algorithm>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <random>
#include <stdexcept>
#include <string>
#include <vector>

namespace experiment {

struct VideoGameRow {
    uint64_t source_line = 0;
    int32_t unix_time = 0;
};

inline long long integer_field(const std::string& json, const std::string& name) {
    const std::string marker = "\"" + name + "\":";
    std::size_t pos = json.find(marker);
    if (pos == std::string::npos) throw std::runtime_error("missing JSON field: " + name);
    pos += marker.size();
    while (pos < json.size() && json[pos] == ' ') ++pos;
    return std::stoll(json.substr(pos));
}

inline std::vector<VideoGameRow> load_video_games(const std::filesystem::path& input,
                                                   std::size_t count,
                                                   uint64_t seed = 0x564944454f47414dULL) {
    std::ifstream stream(input);
    if (!stream) throw std::runtime_error("cannot open dataset: " + input.string());
    std::mt19937_64 rng(seed);
    std::vector<VideoGameRow> sample;
    sample.reserve(count);
    std::string line;
    uint64_t line_number = 0;
    while (std::getline(stream, line)) {
        ++line_number;
        const auto raw = integer_field(line, "unixReviewTime");
        if (raw < INT32_MIN || raw > INT32_MAX) continue;
        VideoGameRow row{line_number, static_cast<int32_t>(raw)};
        if (sample.size() < count) sample.push_back(row);
        else {
            std::uniform_int_distribution<uint64_t> choose(0, line_number - 1);
            const uint64_t index = choose(rng);
            if (index < count) sample[static_cast<std::size_t>(index)] = row;
        }
    }
    if (sample.size() != count) throw std::runtime_error("dataset has fewer valid rows than requested");
    std::sort(sample.begin(), sample.end(), [](const auto& a, const auto& b) {
        return a.source_line < b.source_line;
    });
    return sample;
}

inline RelationalDatabase make_database(const std::vector<VideoGameRow>& rows) {
    RelationalDatabase db;
    db.domains.push_back({"unixReviewTime", 0, 2000000000, true});
    for (const auto& row : rows) db.records.push_back({row.source_line, {row.unix_time}});
    return db;
}

inline void write_preprocessed(const std::filesystem::path& output,
                               const std::vector<VideoGameRow>& rows) {
    std::filesystem::create_directories(output);
    const auto path = output / "preprocessed_records.csv";
    if (std::filesystem::exists(path)) return;
    std::ofstream out(path);
    out << "source_line,primary_key,unixReviewTime\n";
    for (const auto& row : rows)
        out << row.source_line << ',' << row.source_line << ',' << row.unix_time << '\n';
}

inline double milliseconds(std::chrono::steady_clock::time_point begin,
                           std::chrono::steady_clock::time_point end) {
    return std::chrono::duration<double, std::milli>(end - begin).count();
}

inline std::vector<uint8_t> low_bits(int32_t value, int K) {
    std::vector<uint8_t> result(static_cast<std::size_t>(K));
    const uint32_t encoded = static_cast<uint32_t>(value);
    for (int k = 0; k < K; ++k) result[static_cast<std::size_t>(k)] = (encoded >> k) & 1u;
    return result;
}

inline double mae(const RelationalDatabase& changed, const RelationalDatabase& original) {
    double sum = 0.0;
    for (std::size_t i = 0; i < original.records.size(); ++i)
        sum += std::abs(static_cast<double>(changed.records[i].attributes[0]) -
                        static_cast<double>(original.records[i].attributes[0]));
    return sum / static_cast<double>(original.records.size());
}

inline double rmse(const RelationalDatabase& changed, const RelationalDatabase& original) {
    double sum = 0.0;
    for (std::size_t i = 0; i < original.records.size(); ++i) {
        const double d = static_cast<double>(changed.records[i].attributes[0]) -
                         static_cast<double>(original.records[i].attributes[0]);
        sum += d * d;
    }
    return std::sqrt(sum / static_cast<double>(original.records.size()));
}

}  // namespace experiment
