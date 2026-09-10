#include "clf/commit_entry.h"
#include "clf/commit_fingerprint.h"
#include "clf/extract.h"
#include "clf/open_fp.h"
#include "clf/params.h"
#include "clf/setup.h"
#include "ndss/fingerprint/fingerprint_generator.h"

#include <algorithm>
#include <chrono>
#include <cmath>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <random>
#include <sstream>
#include <stdexcept>

namespace fs = std::filesystem;
using namespace clf;

namespace {

struct Review {
    uint64_t line = 0;
    std::string reviewer, asin;
    int overall = 0;
    bool verified = false;
    int32_t unix_time = 0;
};

std::string string_field(const std::string& json, const std::string& name) {
    const std::string marker = "\"" + name + "\":";
    std::size_t pos = json.find(marker);
    if (pos == std::string::npos) return {};
    pos = json.find('"', pos + marker.size());
    if (pos == std::string::npos) return {};
    std::string result;
    for (++pos; pos < json.size(); ++pos) {
        const char c = json[pos];
        if (c == '"') return result;
        if (c == '\\' && pos + 1 < json.size()) result.push_back(json[++pos]);
        else result.push_back(c);
    }
    return {};
}

long long integer_field(const std::string& json, const std::string& name) {
    const std::string marker = "\"" + name + "\":";
    std::size_t pos = json.find(marker);
    if (pos == std::string::npos) throw std::runtime_error("missing JSON field: " + name);
    pos += marker.size();
    while (pos < json.size() && json[pos] == ' ') ++pos;
    return std::stoll(json.substr(pos));
}

bool bool_field(const std::string& json, const std::string& name) {
    const std::string marker = "\"" + name + "\":";
    std::size_t pos = json.find(marker);
    if (pos == std::string::npos) throw std::runtime_error("missing JSON field: " + name);
    pos += marker.size();
    while (pos < json.size() && json[pos] == ' ') ++pos;
    return json.compare(pos, 4, "true") == 0;
}

std::string csv(const std::string& value) {
    std::string out = "\"";
    for (char c : value) { if (c == '"') out += '"'; out += c; }
    return out + '"';
}

std::string hex(const uint8_t* data, std::size_t size) {
    std::ostringstream out;
    out << std::hex << std::setfill('0');
    for (std::size_t i = 0; i < size; ++i) out << std::setw(2) << unsigned(data[i]);
    return out.str();
}

std::string bits(const std::vector<uint8_t>& value) {
    std::string out; out.reserve(value.size());
    for (uint8_t bit : value) out.push_back(bit ? '1' : '0');
    return out;
}

std::vector<uint8_t> low_bits(int32_t value, int K) {
    const uint32_t encoded = static_cast<uint32_t>(value);
    std::vector<uint8_t> result(static_cast<std::size_t>(K));
    for (int k = 0; k < K; ++k) result[k] = static_cast<uint8_t>((encoded >> k) & 1u);
    return result;
}

int32_t replace_low_bits(int32_t value, const std::vector<uint8_t>& replacement) {
    uint32_t encoded = static_cast<uint32_t>(value);
    for (std::size_t k = 0; k < replacement.size(); ++k)
        encoded = (encoded & ~(1u << k)) | (static_cast<uint32_t>(replacement[k]) << k);
    return static_cast<int32_t>(encoded);
}

std::vector<Review> reservoir_sample(const fs::path& input, std::size_t count,
                                     uint64_t& total_lines) {
    std::ifstream stream(input);
    if (!stream) throw std::runtime_error("cannot open dataset: " + input.string());
    std::mt19937_64 rng(0x564944454f47414dULL);
    std::vector<Review> sample; sample.reserve(count);
    std::string line;
    total_lines = 0;
    while (std::getline(stream, line)) {
        Review review;
        review.line = ++total_lines;
        review.reviewer = string_field(line, "reviewerID");
        review.asin = string_field(line, "asin");
        review.overall = static_cast<int>(integer_field(line, "overall"));
        review.verified = bool_field(line, "verified");
        review.unix_time = static_cast<int32_t>(integer_field(line, "unixReviewTime"));
        if (sample.size() < count) sample.push_back(std::move(review));
        else {
            std::uniform_int_distribution<uint64_t> choose(0, total_lines - 1);
            const uint64_t index = choose(rng);
            if (index < count) sample[static_cast<std::size_t>(index)] = std::move(review);
        }
    }
    if (sample.size() != count) throw std::runtime_error("dataset has fewer rows than requested");
    std::sort(sample.begin(), sample.end(), [](const Review& a, const Review& b) {
        return a.line < b.line;
    });
    return sample;
}

void write_votes(const fs::path& path, const CLFExtractionResult& result) {
    std::ofstream out(path);
    out << "fingerprint_index,c0,c1,status,extracted_bit\n";
    for (std::size_t l = 0; l < result.c0.size(); ++l) {
        const char* status = result.c0[l] == 0 && result.c1[l] == 0 ? "uncovered"
                           : result.c0[l] == result.c1[l] ? "tie" : "resolved";
        out << l << ',' << result.c0[l] << ',' << result.c1[l] << ',' << status
            << ',' << result.extracted_fp.get_bit(static_cast<int>(l)) << '\n';
    }
}

}  // namespace

int main(int argc, char** argv) {
    try {
        const fs::path input = argc > 1 ? argv[1]
            : fs::path("dataset/Video_Games_5.json/Video_Games_5.json");
        const fs::path output = argc > 2 ? argv[2]
            : fs::path("results/clf_video_games_5_e2e");
        const std::size_t sample_size = argc > 3 ? std::stoul(argv[3]) : 96;
        if (sample_size < 32) throw std::invalid_argument("sample size must be at least 32");
        fs::create_directories(output / "proofs");

        const auto started = std::chrono::steady_clock::now();
        uint64_t total_lines = 0;
        const auto reviews = reservoir_sample(input, sample_size, total_lines);
        const auto sampled = std::chrono::steady_clock::now();
        if (!fs::exists(output / "preprocessed_records.csv")) {
            std::ofstream normalized(output / "preprocessed_records.csv");
            normalized << "source_line,primary_key,unixReviewTime\n";
            for (const auto& review : reviews)
                normalized << review.line << ',' << review.line << ',' << review.unix_time << '\n';
        }

        const auto setup_started = std::chrono::steady_clock::now();
        const auto pp = setup_from_seed(clf_params_from_paper(std::log(3.0), 15, 5), 20260909);
        const auto setup_finished = std::chrono::steady_clock::now();
        const std::vector<uint8_t> Y = {0x56,0x69,0x64,0x65,0x6f,0x47,0x61,0x6d,
                                        0x65,0x73,0x2d,0x43,0x4c,0x46,0x2d,0x31};
        const auto owner = orrc::gen(pp.orrc_set.gen);
        FingerprintGenerator generator(Y);
        std::vector<Fingerprint> candidates;
        std::vector<FingerprintCommitment> fp_commitments;
        const auto fingerprint_started = std::chrono::steady_clock::now();
        for (int sp = 0; sp < 5; ++sp) {
            const std::string id = "video-games-sp-" + std::to_string(sp);
            candidates.push_back(generator.generate(id));
            fp_commitments.push_back(commit_fingerprint(pp, candidates.back(), id));
        }
        const auto fingerprint_finished = std::chrono::steady_clock::now();
        constexpr int target = 3;

        RelationalDatabase leaked;
        leaked.domains.push_back({"unixReviewTime", 0, 2000000000, true});
        std::vector<ExtractEntry> openings;
        std::vector<EntryCommitment> commitments;
        std::ofstream selected(output / "selected_records.csv");
        std::ofstream releases(output / "releases.jsonl");
        std::ofstream audit(output / "audit_openings_private.csv");
        selected << "source_line,primary_key,reviewerID,asin,overall,verified,unixReviewTime,releasedUnixReviewTime\n";
        audit << "primary_key,attribute,s,t_mask\n";

        std::size_t verified_proofs = 0;
        std::size_t rejected_tampering = 0;
        std::size_t proof_bytes_total = 0;
        std::size_t changed_values = 0;
        double absolute_error = 0.0, squared_error = 0.0;
        double commit_entry_ms = 0.0;
        double open_fp_ms = 0.0;
        double verify_fp_ms = 0.0;
        double tamper_verify_ms = 0.0;
        double artifact_io_ms = 0.0;
        for (const auto& review : reviews) {
            const uint64_t pk = review.line;
            auto phase_started = std::chrono::steady_clock::now();
            auto entry = commit_entry(pp, Y, owner.sk, owner.pk, pk, 0,
                                      low_bits(review.unix_time, pp.params.K));
            auto phase_finished = std::chrono::steady_clock::now();
            commit_entry_ms += std::chrono::duration<double, std::milli>(phase_finished - phase_started).count();
            HiddenFPContext context{1,"video-games-real-v1","Video_Games_5",
                                    "SP-3","sample-20260909",pk,0};
            phase_started = std::chrono::steady_clock::now();
            const auto opened = open_fp(pp, Y, owner.pk, entry,
                                        fp_commitments[target], context);
            phase_finished = std::chrono::steady_clock::now();
            open_fp_ms += std::chrono::duration<double, std::milli>(phase_finished - phase_started).count();
            phase_started = std::chrono::steady_clock::now();
            if (!verify_fp(opened.release, opened.statement, opened.proof))
                throw std::runtime_error("HiddenFP verification failed");
            phase_finished = std::chrono::steady_clock::now();
            verify_fp_ms += std::chrono::duration<double, std::milli>(phase_finished - phase_started).count();
            ++verified_proofs;
            auto tampered_statement = opened.statement;
            tampered_statement.m_hat[0] ^= 1u;
            phase_started = std::chrono::steady_clock::now();
            rejected_tampering += !verify_fp(opened.release, tampered_statement, opened.proof);
            phase_finished = std::chrono::steady_clock::now();
            tamper_verify_ms += std::chrono::duration<double, std::milli>(phase_finished - phase_started).count();
            const int32_t released = replace_low_bits(review.unix_time, opened.statement.m_hat);
            const double error = static_cast<double>(released) - review.unix_time;
            changed_values += released != review.unix_time;
            absolute_error += std::abs(error);
            squared_error += error * error;
            leaked.records.push_back({pk, {released}});
            openings.push_back(make_extract_entry(pk, 0, entry));
            commitments.push_back(entry);

            phase_started = std::chrono::steady_clock::now();
            const auto proof = encode_hidden_fp_proof(opened.statement, opened.proof);
            proof_bytes_total += proof.size();
            std::ofstream proof_file(output / "proofs" / (std::to_string(pk) + ".bin"),
                                     std::ios::binary);
            proof_file.write(reinterpret_cast<const char*>(proof.data()),
                             static_cast<std::streamsize>(proof.size()));
            selected << review.line << ',' << pk << ',' << csv(review.reviewer) << ','
                     << csv(review.asin) << ',' << review.overall << ','
                     << (review.verified ? "true" : "false") << ',' << review.unix_time
                     << ',' << released << '\n';
            releases << "{\"primary_key\":" << pk << ",\"sp_id\":\"SP-3\",\"m_hat\":\""
                     << bits(opened.statement.m_hat) << "\",\"indices\":[";
            for (std::size_t i = 0; i < opened.statement.indices.size(); ++i) {
                if (i) releases << ','; releases << opened.statement.indices[i];
            }
            releases << "],\"statement_digest\":\""
                     << hex(opened.release.statement_digest.data(), opened.release.statement_digest.size())
                     << "\",\"proof_file\":\"proofs/" << pk << ".bin\",\"proof_bytes\":"
                     << proof.size() << ",\"verified\":true}\n";
            audit << pk << ",0," << bits(entry.s) << ',' << bits(entry.t_mask) << '\n';
            phase_finished = std::chrono::steady_clock::now();
            artifact_io_ms += std::chrono::duration<double, std::milli>(phase_finished - phase_started).count();
        }
        const auto generated = std::chrono::steady_clock::now();

        auto phase_started = std::chrono::steady_clock::now();
        const auto normal = extract(pp, Y, openings, leaked);
        auto phase_finished = std::chrono::steady_clock::now();
        const double extract_normal_ms = std::chrono::duration<double, std::milli>(phase_finished - phase_started).count();
        auto subset_db = leaked; subset_db.records.clear();
        for (std::size_t i = 0; i < leaked.records.size(); ++i)
            if (i % 10 < 7) subset_db.records.push_back(leaked.records[i]);
        phase_started = std::chrono::steady_clock::now();
        const auto subset = extract(pp, Y, openings, subset_db);
        phase_finished = std::chrono::steady_clock::now();
        const double extract_subset_ms = std::chrono::duration<double, std::milli>(phase_finished - phase_started).count();
        auto attacked_db = leaked;
        for (std::size_t i = 0; i < attacked_db.records.size(); ++i)
            for (int k = 0; k < pp.params.K; ++k)
                if ((static_cast<int>(i) * 5 + k * 7) % 10 < 3)
                    attacked_db.records[i].attributes[0] ^= static_cast<int32_t>(1u << k);
        phase_started = std::chrono::steady_clock::now();
        const auto attacked = extract(pp, Y, openings, attacked_db);
        phase_finished = std::chrono::steady_clock::now();
        const double extract_flip_ms = std::chrono::duration<double, std::milli>(phase_finished - phase_started).count();
        phase_started = std::chrono::steady_clock::now();
        const auto normal_id = identify_traitor(normal.extracted_fp, candidates, pp.params.D);
        phase_finished = std::chrono::steady_clock::now();
        const double identify_normal_ms = std::chrono::duration<double, std::milli>(phase_finished - phase_started).count();
        phase_started = std::chrono::steady_clock::now();
        const auto subset_id = identify_traitor(subset.extracted_fp, candidates, pp.params.D);
        phase_finished = std::chrono::steady_clock::now();
        const double identify_subset_ms = std::chrono::duration<double, std::milli>(phase_finished - phase_started).count();
        phase_started = std::chrono::steady_clock::now();
        const auto attacked_id = identify_traitor(attacked.extracted_fp, candidates, pp.params.D);
        phase_finished = std::chrono::steady_clock::now();
        const double identify_flip_ms = std::chrono::duration<double, std::milli>(phase_finished - phase_started).count();
        if (normal_id.first != target || subset_id.first != target || attacked_id.first != target)
            throw std::runtime_error("traitor identification failed");
        const auto audit_started = std::chrono::steady_clock::now();
        if (!open_fingerprint_commitment(pp, fp_commitments[target].com_f,
                                         fp_commitments[target].f_c,
                                         fp_commitments[target].rho_c))
            throw std::runtime_error("fingerprint audit opening failed");
        for (const auto& entry : commitments)
            if (!verify_entry(pp, owner.pk, entry))
                throw std::runtime_error("entry signature audit failed");
        const auto audit_finished = std::chrono::steady_clock::now();
        const double audit_ms = std::chrono::duration<double, std::milli>(audit_finished - audit_started).count();
        const auto finished = std::chrono::steady_clock::now();

        std::size_t covered = 0, ties = 0;
        for (std::size_t l = 0; l < normal.c0.size(); ++l) {
            const int votes = normal.c0[l] + normal.c1[l];
            covered += votes > 0;
            ties += votes > 0 && normal.c0[l] == normal.c1[l];
        }
        const double protocol_ms = std::chrono::duration<double, std::milli>(generated - sampled).count();
        const double extract_audit_ms = std::chrono::duration<double, std::milli>(finished - generated).count();
        std::ofstream metrics(output / "clf_results.csv");
        metrics << "scheme,N,L,K,epsilon,delta,C,setup_ms,commit_fingerprint_ms,commit_entry_ms,open_fp_ms,verify_fp_ms,tamper_verify_ms,artifact_io_ms,extract_normal_ms,identify_normal_ms,extract_subset_70_ms,identify_subset_70_ms,extract_flip_30_ms,identify_flip_30_ms,audit_ms,openfp_and_verify_ms,extract_and_audit_ms,throughput_entries_s,proof_bytes_total,proof_bytes_per_entry,modified_rate,mae,rmse,bit_recovery_rate,coverage_rate,tie_rate,accused_sp,identification_success,false_accusation_rate,subset_70_bit_recovery_rate,flip_30_bit_recovery_rate,proof_accept_rate,tamper_reject_rate\n";
        metrics << "clf," << sample_size << ',' << pp.params.L << ',' << pp.params.K << ','
                << pp.params.epsilon << ',' << pp.params.sensitivity << ',' << pp.params.C << ','
                << std::chrono::duration<double, std::milli>(setup_finished - setup_started).count() << ','
                << std::chrono::duration<double, std::milli>(fingerprint_finished - fingerprint_started).count() << ','
                << commit_entry_ms << ',' << open_fp_ms << ',' << verify_fp_ms << ','
                << tamper_verify_ms << ',' << artifact_io_ms << ',' << extract_normal_ms << ','
                << identify_normal_ms << ',' << extract_subset_ms << ',' << identify_subset_ms << ','
                << extract_flip_ms << ',' << identify_flip_ms << ',' << audit_ms << ','
                << protocol_ms << ',' << extract_audit_ms << ','
                << (1000.0 * sample_size / (commit_entry_ms + open_fp_ms + verify_fp_ms))
                << ',' << proof_bytes_total << ',' << (double(proof_bytes_total) / sample_size)
                << ',' << (double(changed_values) / sample_size) << ','
                << (absolute_error / sample_size) << ',' << std::sqrt(squared_error / sample_size)
                << ',' << (double(normal_id.second) / pp.params.L)
                << ',' << (double(covered) / pp.params.L) << ',' << (double(ties) / pp.params.L)
                << ',' << normal_id.first << ',' << (normal_id.first == target)
                << ',' << (normal_id.first >= 0 && normal_id.first != target)
                << ',' << (double(subset_id.second) / pp.params.L)
                << ',' << (double(attacked_id.second) / pp.params.L)
                << ',' << (double(verified_proofs) / sample_size)
                << ',' << (double(rejected_tampering) / sample_size) << '\n';

        write_votes(output / "votes_normal.csv", normal);
        write_votes(output / "votes_subset_70.csv", subset);
        write_votes(output / "votes_flip_30.csv", attacked);
        std::ofstream summary(output / "summary.json");
        summary << "{\n"
                << "  \"dataset\": \"" << input.generic_string() << "\",\n"
                << "  \"dataset_rows\": " << total_lines << ",\n"
                << "  \"sample_rows\": " << sample_size << ",\n"
                << "  \"sampling\": \"reservoir_mt19937_64_seed_0x564944454f47414d\",\n"
                << "  \"mapped_attribute\": \"unixReviewTime\",\n"
                << "  \"K\": " << pp.params.K << ",\n"
                << "  \"L\": " << pp.params.L << ",\n"
                << "  \"D\": " << pp.params.D << ",\n"
                << "  \"verified_hidden_fp_proofs\": " << verified_proofs << ",\n"
                << "  \"normal\": {\"accused_sp\": " << normal_id.first
                << ", \"matches\": " << normal_id.second << ", \"votes\": "
                << normal.num_positions_processed << "},\n"
                << "  \"subset_70_percent\": {\"accused_sp\": " << subset_id.first
                << ", \"matches\": " << subset_id.second << ", \"votes\": "
                << subset.num_positions_processed << "},\n"
                << "  \"flip_30_percent\": {\"accused_sp\": " << attacked_id.first
                << ", \"matches\": " << attacked_id.second << ", \"votes\": "
                << attacked.num_positions_processed << "},\n"
                << "  \"fingerprint_opening_verified\": true,\n"
                << "  \"entry_signatures_verified\": " << commitments.size() << ",\n"
                << "  \"sampling_seconds\": "
                << std::chrono::duration<double>(sampled - started).count() << ",\n"
                << "  \"proof_generation_and_verification_seconds\": "
                << std::chrono::duration<double>(generated - sampled).count() << ",\n"
                << "  \"total_seconds\": "
                << std::chrono::duration<double>(finished - started).count() << "\n}\n";
        std::cout << "CLF Video_Games_5 E2E passed: " << verified_proofs
                  << " proofs, matches normal/subset/flip = " << normal_id.second << '/'
                  << subset_id.second << '/' << attacked_id.second << "\nResults: "
                  << fs::absolute(output).string() << '\n';
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "CLF Video_Games_5 E2E failed: " << error.what() << '\n';
        return 1;
    }
}
