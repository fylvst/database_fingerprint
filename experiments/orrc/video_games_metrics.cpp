#include "../common/video_games.h"
#include "clf/params.h"
#include "orrc/commitscheme.hpp"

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
        const auto params = clf::clf_params_from_paper(std::log(3.0), 15, 5);

        const auto setup_begin = Clock::now();
        const auto set = orrc::setup(params.ell1, params.ell2);
        const auto setup_end = Clock::now();
        double commit_ms = 0, ver_commit_ms = 0, open_ms = 0, verify_ms = 0;
        std::size_t accepted_commit = 0, accepted_open = 0, preserved = 0;
        std::size_t rejected_commit_tamper = 0, rejected_open_tamper = 0;
        for (const auto& row : rows) {
            const auto m = experiment::low_bits(row.unix_time, params.K);
            std::vector<std::vector<uint8_t>> theta{
                std::vector<uint8_t>(params.ell1), std::vector<uint8_t>(params.ell2)};
            for (std::size_t i = 0; i < params.ell1; ++i) theta[0][i] = (row.source_line >> (i % 32)) & 1u;
            for (std::size_t i = 0; i < params.ell2; ++i) theta[1][i] = (row.source_line >> ((i + 7) % 32)) & 1u;
            auto hat_theta = theta;
            if (!hat_theta[0].empty()) hat_theta[0][0] ^= 1u;

            auto begin = Clock::now();
            const auto committed = orrc::commit(set, m, theta);
            auto end = Clock::now(); commit_ms += experiment::milliseconds(begin, end);
            begin = Clock::now(); accepted_commit += orrc::ver_commit(set, committed.c, committed.proof);
            end = Clock::now(); ver_commit_ms += experiment::milliseconds(begin, end);
            begin = Clock::now(); const auto opened = orrc::openldp(set, committed.k, committed.c, hat_theta);
            end = Clock::now(); open_ms += experiment::milliseconds(begin, end);
            begin = Clock::now(); accepted_open += orrc::ver_openldp(
                set, committed.c, opened.hat_m, opened.vec_h, opened.vec_y_p, opened.proof, hat_theta);
            end = Clock::now(); verify_ms += experiment::milliseconds(begin, end);
            preserved += opened.hat_m == m;
            auto bad_commit = committed.c;
            bad_commit.pk = orrc::Point::random();
            rejected_commit_tamper += !orrc::ver_commit(set, bad_commit, committed.proof);
            auto bad_output = opened.hat_m;
            bad_output[0] ^= 1u;
            rejected_open_tamper += !orrc::ver_openldp(
                set, committed.c, bad_output, opened.vec_h, opened.vec_y_p, opened.proof, hat_theta);
        }

        const std::size_t commit_bytes = 32 * (1 + params.ell1 + 3 * params.ell2) +
            256 * (params.ell1 + params.ell2) + 320 * params.ell2;
        const std::size_t openldp_bytes = params.ell2 + 32 * (6 + 14);
        fs::create_directories(output);
        std::ofstream out(output / "orrc_results.csv");
        out << "scheme,N,L,K,epsilon,delta,C,setup_ms,commit_ms,ver_commit_ms,openldp_ms,ver_openldp_ms,throughput_entries_s,commit_artifact_bytes,openldp_artifact_bytes,commit_accept_rate,openldp_accept_rate,commit_tamper_reject_rate,openldp_tamper_reject_rate,original_value_preservation_rate,bit_recovery_rate,identification_success\n";
        out << "orrc," << n << ",NA," << params.K << ',' << params.epsilon << ','
            << params.sensitivity << ",NA," << experiment::milliseconds(setup_begin, setup_end)
            << ',' << commit_ms << ',' << ver_commit_ms << ',' << open_ms << ',' << verify_ms
            << ',' << (1000.0 * n / (commit_ms + open_ms)) << ',' << commit_bytes << ','
            << openldp_bytes << ',' << (double(accepted_commit) / n) << ','
            << (double(accepted_open) / n) << ',' << (double(rejected_commit_tamper) / n)
            << ',' << (double(rejected_open_tamper) / n) << ',' << (double(preserved) / n)
            << ",NA,NA\n";
        std::cout << "wrote " << (output / "orrc_results.csv") << '\n';
        return accepted_commit == n && accepted_open == n ? 0 : 2;
    } catch (const std::exception& e) {
        std::cerr << "ORRC experiment failed: " << e.what() << '\n';
        return 1;
    }
}
