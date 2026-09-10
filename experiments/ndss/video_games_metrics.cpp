#include "../common/video_games.h"
#include "ndss/fingerprint/fingerprint_extractor.h"
#include "ndss/fingerprint/fingerprint_generator.h"
#include "ndss/fingerprint/fingerprint_inserter.h"

#include <chrono>
#include <filesystem>
#include <fstream>
#include <iostream>

namespace fs = std::filesystem;
using Clock = std::chrono::steady_clock;

int main(int argc, char** argv) {
    try {
        const fs::path input = argc > 1 ? argv[1] : "dataset/Video_Games_5.json/Video_Games_5.json";
        const fs::path output = argc > 2 ? argv[2] : "results/baseline_comparison";
        const std::size_t n = argc > 3 ? std::stoull(argv[3]) : 96;
        const auto rows = experiment::load_video_games(input, n);
        experiment::write_preprocessed(output, rows);
        const auto original = experiment::make_database(rows);
        const auto params = FingerprintParams::from_epsilon(std::log(3.0), 15, 5);
        const std::vector<uint8_t> key{'V','i','d','e','o','G','a','m','e','s','-','N','D','S','S'};
        FingerprintGenerator generator(key);
        std::vector<Fingerprint> candidates;
        std::vector<std::string> ids;
        for (int i = 0; i < params.C; ++i) {
            ids.push_back("video-games-sp-" + std::to_string(i));
            candidates.push_back(generator.generate(ids.back()));
        }
        constexpr int target = 3;
        FingerprintInserter inserter(params, key);
        FingerprintExtractor extractor(params, key);

        const auto t0 = Clock::now();
        const auto marked = inserter.insert(original, candidates[target], ids[target]);
        const auto t1 = Clock::now();
        const auto extracted = extractor.extract(marked, original);
        const auto t2 = Clock::now();
        const auto identified = FingerprintExtractor::identify_traitor(
            extracted.extracted_fp, candidates, params.D);
        const auto t3 = Clock::now();

        std::size_t changed = 0;
        for (std::size_t i = 0; i < n; ++i)
            changed += marked.records[i].attributes[0] != original.records[i].attributes[0];
        fs::create_directories(output);
        std::ofstream out(output / "ndss_results.csv");
        out << "scheme,scenario,N,L,K,epsilon,delta,C,insert_ms,extract_ms,identify_ms,throughput_entries_s,artifact_bytes,modified_rate,mae,rmse,bit_recovery_rate,coverage_rate,tie_rate,accused_sp,identification_success,false_accusation_rate\n";
        const double insert_ms = experiment::milliseconds(t0, t1);
        auto write_scenario = [&](const char* scenario, const RelationalDatabase& attacked,
                                  double scenario_insert_ms) {
            const auto e0 = Clock::now();
            const auto result = extractor.extract(attacked, original);
            const auto e1 = Clock::now();
            const auto id = FingerprintExtractor::identify_traitor(result.extracted_fp, candidates, params.D);
            const auto e2 = Clock::now();
            std::size_t covered = 0, ties = 0;
            for (int l = 0; l < params.L; ++l) {
                const int votes = result.c0[l] + result.c1[l];
                covered += votes > 0;
                ties += votes > 0 && result.c0[l] == result.c1[l];
            }
            out << "ndss," << scenario << ',' << attacked.records.size() << ',' << params.L
                << ',' << params.K << ',' << params.epsilon << ',' << params.sensitivity << ','
                << params.C << ',' << scenario_insert_ms << ',' << experiment::milliseconds(e0, e1)
                << ',' << experiment::milliseconds(e1, e2) << ',' << (1000.0 * n / insert_ms)
                << ",0," << (double(changed) / n) << ',' << experiment::mae(marked, original)
                << ',' << experiment::rmse(marked, original) << ','
                << (double(result.extracted_fp.bit_matches(candidates[target])) / params.L)
                << ',' << (double(covered) / params.L) << ',' << (double(ties) / params.L)
                << ',' << id.first << ',' << (id.first == target)
                << ',' << (id.first >= 0 && id.first != target) << '\n';
        };
        write_scenario("normal", marked, insert_ms);
        auto subset = marked;
        subset.records.clear();
        for (std::size_t i = 0; i < marked.records.size(); ++i)
            if (i % 10 < 7) subset.records.push_back(marked.records[i]);
        write_scenario("subset_70", subset, insert_ms);
        auto flipped = marked;
        for (std::size_t i = 0; i < flipped.records.size(); ++i)
            for (int k = 0; k < params.K; ++k)
                if ((static_cast<int>(i) * 5 + k * 7) % 10 < 3)
                    flipped.records[i].attributes[0] ^= static_cast<int32_t>(1u << k);
        write_scenario("flip_30", flipped, insert_ms);
        std::cout << "wrote " << (output / "ndss_results.csv") << '\n';
        return identified.first == target ? 0 : 2;
    } catch (const std::exception& e) {
        std::cerr << "NDSS experiment failed: " << e.what() << '\n';
        return 1;
    }
}
