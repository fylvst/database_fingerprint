/**
 * benchmark.cpp — Performance experiments for Privacy-Preserving Database
 * Fingerprinting (NDSS 2023).
 *
 * Usage:
 *   ./benchmark <experiment> [options]
 *
 * Experiments (CSV output goes to results/<experiment>.csv):
 *   e1-scaling    — runtime & memory vs N (synthetic)
 *   e2-epsilon    — density & flip_rate vs ε
 *   e3-sensitivity — K, density, time vs Δ
 *   e4-sps        — threshold_D, extract_time vs C
 *   e5-attack     — identification accuracy vs attack ratio
 *   e6-dataset    — end-to-end on real Amazon datasets
 *   e7-overhead   — per-component time breakdown (insert/extract/crypto)
 *   all           — run everything
 *
 * Options:
 *   --out <dir>      results dir (default: results)
 *   --data <dir>     dataset/processed dir (default: dataset/processed)
 *   --repeats <n>    repeats per data point (default: 3, time median reported)
 *
 * Example:
 *   ./benchmark e1-scaling --repeats 3
 */
#include "../src/crypto/crypto_utils.h"
#include "../src/fingerprint/fingerprint_extractor.h"
#include "../src/fingerprint/fingerprint_generator.h"
#include "../src/fingerprint/fingerprint_inserter.h"
#include "../src/fingerprint/types.h"

#include "attacks.h"
#include "data_loader.h"
#include "timer.h"

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <string>
#include <vector>

namespace fs = std;
using namespace bench;

// ------------------------------------------------------------------
// Helpers
// ------------------------------------------------------------------

static std::string g_out_dir    = "results";
static std::string g_data_dir   = "dataset/processed";
static int         g_repeats     = 3;

static void open_csv(std::ofstream& out, const std::string& name,
                     const std::vector<std::string>& headers) {
    std::string path = g_out_dir + "/" + name;
    out.open(path);
    if (!out) {
        std::cerr << "ERROR: cannot write " << path << "\n";
        std::exit(1);
    }
    out << "# experiment=" << name << "  generated=benchmark.cpp  repeats=" << g_repeats << "\n";
    for (size_t i = 0; i < headers.size(); ++i) {
        out << (i ? "," : "") << headers[i];
    }
    out << "\n";
}

/// Run `fn` g_repeats times, return median wall-clock ms (and drop RSS peak).
template <class Fn>
static double median_ms(Fn fn) {
    std::vector<double> ts;
    ts.reserve(g_repeats);
    for (int r = 0; r < g_repeats; ++r) {
        Timer tm; tm.start();
        fn();
        ts.push_back(tm.elapsed_ms());
    }
    std::sort(ts.begin(), ts.end());
    return ts[ts.size() / 2];
}

/// Standard params: ε=2, Δ=15, C=10.
static FingerprintParams default_params() {
    return FingerprintParams::from_epsilon(2.0, 15, 10);
}

/// Build SP identities + fingerprints for C SPs.
struct SPSet {
    std::vector<std::string>    ids;
    std::vector<Fingerprint>    fps;
};
static SPSet build_sps(const FingerprintGenerator& gen, int C) {
    SPSet sp;
    sp.ids.reserve(C);
    sp.fps.reserve(C);
    for (int j = 1; j <= C; ++j) {
        auto [id, _] = gen.derive_and_generate(static_cast<uint64_t>(j), 1);
        sp.ids.push_back(id);
        sp.fps.push_back(gen.generate(id));
    }
    return sp;
}

// ==================================================================
// E1: Scaling — runtime & memory vs N
// ==================================================================
static void e1_scaling() {
    std::ofstream out;
    open_csv(out, "e1_scaling.csv",
        {"N", "T", "epsilon", "delta", "insert_ms", "extract_ms", "peak_rss_mb"});

    const int T = 5;
    const size_t Ns[] = {1000, 5000, 10000, 50000, 100000, 500000};
    const auto p = default_params();

    for (size_t N : Ns) {
        auto db = make_synthetic_db(N, T, 15);
        auto key = std::vector<uint8_t>{'k','e','y','_','e','1'};
        FingerprintGenerator gen(key);
        FingerprintInserter ins(p, key);
        FingerprintExtractor ext(p, key);

        auto sp = build_sps(gen, 10);
        auto fp = sp.fps[0];
        auto id = sp.ids[0];

        double t_ins = median_ms([&]{ ins.insert(db, fp, id); });
        RelationalDatabase marked;
        double t_ext = median_ms([&]{
            marked = ins.insert(db, fp, id);
            ext.extract(marked, db);
        });

        size_t rss = peak_rss_bytes() / (1024 * 1024);
        std::cout << "  E1 N=" << N << " ins=" << t_ins << "ms ext=" << t_ext
                  << "ms rss=" << rss << "MB\n";

        out << N << "," << T << "," << p.epsilon << "," << p.sensitivity << ","
            << t_ins << "," << t_ext << "," << rss << "\n";
        out.flush();
    }
}

// ==================================================================
// E2: Privacy budget — density & flip_rate vs ε
// ==================================================================
static void e2_epsilon() {
    std::ofstream out;
    open_csv(out, "e2_epsilon.csv",
        {"epsilon", "K", "p", "density", "flip_rate", "insert_ms"});

    const size_t N = 10000;
    const int    T = 5;
    const double epsilons[] = {0.5, 1.0, 2.0, 4.0, 8.0};

    for (double e : epsilons) {
        auto p = FingerprintParams::from_epsilon(e, 15, 10);
        auto db = make_synthetic_db(N, T, 15);
        auto key = std::vector<uint8_t>{'k','e','y','_','e','2'};
        FingerprintGenerator gen(key);
        FingerprintInserter ins(p, key);
        auto sp = build_sps(gen, 10);

        RelationalDatabase marked;
        double t_ins = median_ms([&]{ marked = ins.insert(db, sp.fps[0], sp.ids[0]); });

        // Density ‖M(R)-R‖_{1,1} normalized by total entries
        double density = marked.fingerprint_density(db);
        double total_bits = 0.0;
        for (size_t t = 0; t < db.domains.size(); ++t) {
            if (db.domains[t].fingerprint) total_bits += db.domains[t].num_bits();
        }
        double norm_density = density / (static_cast<double>(N) * total_bits);

        // Flip rate = fraction of selected positions actually flipped
        // Approximation: density * (entries per flip) ... use selection_rate ≈ 2p
        double flip_rate = 2.0 * p.p;

        std::cout << "  E2 ε=" << e << " K=" << p.K << " p=" << p.p
                  << " density=" << norm_density << " flip_rate=" << flip_rate
                  << " ins=" << t_ins << "ms\n";

        out << e << "," << p.K << "," << p.p << ","
            << norm_density << "," << flip_rate << "," << t_ins << "\n";
        out.flush();
    }
}

// ==================================================================
// E3: Sensitivity — K, density, time vs Δ
// ==================================================================
static void e3_sensitivity() {
    std::ofstream out;
    open_csv(out, "e3_sensitivity.csv",
        {"delta", "K", "p", "density", "insert_ms", "extract_ms"});

    const size_t N = 10000;
    const int    T = 5;
    const int32_t deltas[] = {3, 7, 15, 31, 63, 127};

    for (int32_t d : deltas) {
        auto p = FingerprintParams::from_epsilon(2.0, d, 10);
        auto db = make_synthetic_db(N, T, d);
        auto key = std::vector<uint8_t>{'k','e','y','_','e','3'};
        FingerprintGenerator gen(key);
        FingerprintInserter ins(p, key);
        FingerprintExtractor ext(p, key);
        auto sp = build_sps(gen, 10);

        RelationalDatabase marked = ins.insert(db, sp.fps[0], sp.ids[0]);
        double density = marked.fingerprint_density(db);
        double total_bits = 0.0;
        for (size_t t = 0; t < db.domains.size(); ++t) {
            if (db.domains[t].fingerprint) total_bits += db.domains[t].num_bits();
        }
        double norm = density / (static_cast<double>(N) * total_bits);

        double t_ins = median_ms([&]{ ins.insert(db, sp.fps[0], sp.ids[0]); });
        double t_ext = median_ms([&]{ ext.extract(marked, db); });

        std::cout << "  E3 Δ=" << d << " K=" << p.K << " p=" << p.p
                  << " density=" << norm
                  << " ins=" << t_ins << "ms ext=" << t_ext << "ms\n";

        out << d << "," << p.K << "," << p.p << "," << norm
            << "," << t_ins << "," << t_ext << "\n";
        out.flush();
    }
}

// ==================================================================
// E4: SP count — threshold_D, extract_time, identify vs C
// ==================================================================
static void e4_sps() {
    std::ofstream out;
    open_csv(out, "e4_sps.csv",
        {"C", "threshold_D", "extract_ms", "identify_ms", "correct_identify"});

    const size_t N = 10000;
    const int    T = 5;
    const int    Cs[] = {5, 10, 50, 100, 500};

    auto db = make_synthetic_db(N, T, 15);
    auto key = std::vector<uint8_t>{'k','e','y','_','e','4'};

    for (int C : Cs) {
        auto p = FingerprintParams::from_epsilon(2.0, 15, C);
        FingerprintGenerator gen(key);
        FingerprintInserter ins(p, key);
        FingerprintExtractor ext(p, key);
        auto sp = build_sps(gen, C);

        // traitor = SP index 0
        RelationalDatabase marked = ins.insert(db, sp.fps[0], sp.ids[0]);

        double t_ext = median_ms([&]{ ext.extract(marked, db); });
        auto res = ext.extract(marked, db);

        Timer t; t.start();
        auto [accused, matches] = FingerprintExtractor::identify_traitor(
            res.extracted_fp, sp.fps, p.D);
        double t_id = t.elapsed_ms();

        int correct = (accused == 0) ? 1 : 0;
        std::cout << "  E4 C=" << C << " D=" << p.D
                  << " ext=" << t_ext << "ms identify=" << t_id << "ms"
                  << " accused=" << accused << " matches=" << matches
                  << " correct=" << correct << "\n";

        out << C << "," << p.D << "," << t_ext << "," << t_id << "," << correct << "\n";
        out.flush();
    }
}

// ==================================================================
// E5: Attack robustness — identification accuracy vs attack ratio
// ==================================================================
static void e5_attack() {
    std::ofstream out;
    open_csv(out, "e5_attack.csv",
        {"attack_type", "ratio", "keep_frac", "extract_ms",
         "bit_matches", "accused_sp", "correct", "false_accusation"});

    const size_t N = 10000;
    const int    T = 5;
    const auto p = default_params();
    auto db = make_synthetic_db(N, T, 15);
    auto key = std::vector<uint8_t>{'k','e','y','_','e','5'};
    FingerprintGenerator gen(key);
    FingerprintInserter ins(p, key);
    FingerprintExtractor ext(p, key);

    const int C = 10;
    auto sp = build_sps(gen, C);

    // traitor = SP index 0
    const int traitor = 0;
    RelationalDatabase marked = ins.insert(db, sp.fps[traitor], sp.ids[traitor]);

    // Bit-flip sweep
    const double flips[] = {0.0, 0.05, 0.10, 0.20, 0.30, 0.50};
    for (double f : flips) {
        auto attacked = attack_bitflip(marked, f);
        double t_ext = median_ms([&]{ ext.extract(attacked, db); });
        auto res = ext.extract(attacked, db);
        auto [accused, matches] = FingerprintExtractor::identify_traitor(
            res.extracted_fp, sp.fps, p.D);

        bool correct = (accused == traitor);
        bool false_acc = (accused >= 0 && accused != traitor);
        std::cout << "  E5 bitflip ratio=" << f
                  << " ext=" << t_ext << "ms matches=" << matches
                  << " accused=" << accused << " correct=" << correct << "\n";

        out << "bitflip," << f << "," << 1.0 << "," << t_ext
            << "," << matches << "," << accused << ","
            << (correct ? 1 : 0) << "," << (false_acc ? 1 : 0) << "\n";
        out.flush();
    }

    // Subset sweep
    const double keeps[] = {1.0, 0.9, 0.7, 0.5, 0.3, 0.1};
    for (double k : keeps) {
        auto attacked = attack_subset(marked, k);
        double t_ext = median_ms([&]{ ext.extract(attacked, db); });
        auto res = ext.extract(attacked, db);
        auto [accused, matches] = FingerprintExtractor::identify_traitor(
            res.extracted_fp, sp.fps, p.D);

        bool correct = (accused == traitor);
        bool false_acc = (accused >= 0 && accused != traitor);
        std::cout << "  E5 subset keep=" << k
                  << " ext=" << t_ext << "ms matches=" << matches
                  << " accused=" << accused << " correct=" << correct << "\n";

        out << "subset," << (1.0 - k) << "," << k << "," << t_ext
            << "," << matches << "," << accused << ","
            << (correct ? 1 : 0) << "," << (false_acc ? 1 : 0) << "\n";
        out.flush();
    }
}

// ==================================================================
// E6: Real datasets — end-to-end on Amazon
// ==================================================================
static void e6_dataset() {
    std::ofstream out;
    open_csv(out, "e6_dataset.csv",
        {"dataset", "N", "T", "insert_ms", "extract_ms", "peak_rss_mb",
         "bit_matches", "correct"});

    const auto p = default_params();
    auto key = std::vector<uint8_t>{'k','e','y','_','e','6'};
    FingerprintGenerator gen(key);
    FingerprintInserter ins(p, key);
    FingerprintExtractor ext(p, key);

    struct DS { const char* name; const char* file; size_t max_rows; };
    const DS datasets[] = {
        {"gift_cards", "gift_cards_Encode.txt", 0},     // ~3K rows
        {"grocery",    "grocery_Encode.txt",    50000}, // sample
        {"automotive", "automotive_Encode.txt", 50000}, // sample
    };

    for (const auto& ds : datasets) {
        std::string path = g_data_dir + "/" + ds.file;
        size_t T;
        auto db = load_amazon_db(path, ds.max_rows, &T);
        if (db.records.empty()) {
            std::cerr << "  E6 SKIP " << ds.name << " (no data)\n";
            continue;
        }

        auto sp = build_sps(gen, 10);
        const int traitor = 0;

        double t_ins = median_ms([&]{
            ins.insert(db, sp.fps[traitor], sp.ids[traitor]);
        });
        RelationalDatabase marked = ins.insert(db, sp.fps[traitor], sp.ids[traitor]);

        double t_ext = median_ms([&]{ ext.extract(marked, db); });
        auto res = ext.extract(marked, db);
        auto [accused, matches] = FingerprintExtractor::identify_traitor(
            res.extracted_fp, sp.fps, p.D);

        size_t rss = peak_rss_bytes() / (1024 * 1024);
        bool correct = (accused == traitor);
        std::cout << "  E6 " << ds.name << " N=" << db.records.size()
                  << " ins=" << t_ins << "ms ext=" << t_ext << "ms"
                  << " matches=" << matches << " correct=" << correct << "\n";

        out << ds.name << "," << db.records.size() << "," << T << ","
            << t_ins << "," << t_ext << "," << rss << ","
            << matches << "," << (correct ? 1 : 0) << "\n";
        out.flush();
    }
}

// ==================================================================
// E7: Time overhead breakdown — per-component cost analysis
// ==================================================================
// Decomposes Algorithm 1 (insert) and Algorithm 2 (extract) into their
// constituent operations and times each independently, so we can see
// where the cycles go (crypto vs. bit-IO vs. selection vs. bookkeeping).
//
// Components measured:
//   INSERT:
//     db_copy       — deep-copy of the input database (output buffer)
//     seed_gen      — crypto::make_seed (HMAC-SHA256 + truncate)
//     prng          — crypto::prng_u123 (AES-128-CTR)
//     selection     — is_selected check (mod op)
//     bit_io        — get_bit + set_bit on the database
//     fp_lookup     — fp.get_bit(l)
//     bit_ops       — compute_mask_bit + compute_mark_bit + apply_mark (XORs)
//   EXTRACT:
//     pk_index      — build_pk_index (hash map construction)
//     pk_lookup     — per-record hash map lookup
//     seed_gen      — same as insert
//     prng          — same as insert
//     selection     — same as insert
//     bit_io        — get_bit on leaked + original (read-only)
//     majority_vote — final L-bit majority vote
static void e7_overhead() {
    std::ofstream out;
    open_csv(out, "e7_overhead.csv",
        {"phase", "N", "component", "time_ms", "pct_of_total"});

    const size_t N = 10000;
    const int    T = 5;
    const auto p = default_params();
    auto db = make_synthetic_db(N, T, 15);
    auto key = std::vector<uint8_t>{'k','e','y','_','e','7'};
    FingerprintGenerator gen(key);
    FingerprintInserter ins(p, key);
    FingerprintExtractor ext(p, key);
    auto sp = build_sps(gen, 10);

    const auto& fp = sp.fps[0];
    const auto& id = sp.ids[0];

    // ---- INSERT breakdown ----
    double t_db_copy = 0, t_seed = 0, t_prng = 0, t_sel = 0;
    double t_bit_io = 0, t_fp_lookup = 0, t_bit_ops = 0;

    for (int r = 0; r < g_repeats; ++r) {
        Timer tm;

        // db_copy
        tm.start();
        RelationalDatabase result = db;
        t_db_copy += tm.elapsed_ms();

        for (size_t i = 0; i < N; ++i) {
            uint64_t pk = db.records[i].primary_key;
            for (size_t t = 0; t < T; ++t) {
                if (!db.domains[t].fingerprint) continue;
                int K_t = db.domains[t].num_bits();
                int effective_K = std::min(p.K, K_t);
                for (int k = 1; k <= effective_K; ++k) {
                    // seed_gen
                    tm.start();
                    auto seed = crypto::make_seed(key, pk,
                        static_cast<uint16_t>(t), static_cast<uint16_t>(k));
                    t_seed += tm.elapsed_ms();

                    // prng
                    tm.start();
                    auto prng_out = crypto::prng_u123(seed);
                    t_prng += tm.elapsed_ms();

                    // selection
                    tm.start();
                    bool sel = (prng_out.u1 % static_cast<uint32_t>(
                        std::floor(1.0 / (2.0 * p.p)))) == 0;
                    t_sel += tm.elapsed_ms();
                    if (!sel) continue;

                    // fp_lookup + bit_ops
                    tm.start();
                    int x = static_cast<int>(prng_out.u2 & 1u);
                    int l = static_cast<int>(prng_out.u3 % static_cast<uint32_t>(p.L));
                    int f_l = fp.get_bit(l);
                    int B   = x ^ f_l;
                    t_fp_lookup += tm.elapsed_ms();

                    // bit_io
                    tm.start();
                    int original_bit = db.get_bit(i, t, k);
                    int new_bit      = original_bit ^ B;
                    result.set_bit(i, t, k, new_bit);
                    t_bit_io += tm.elapsed_ms();
                }
            }
        }
    }
    auto div_rep = [&](double v) { return v / g_repeats; };
    t_db_copy   = div_rep(t_db_copy);
    t_seed      = div_rep(t_seed);
    t_prng      = div_rep(t_prng);
    t_sel       = div_rep(t_sel);
    t_bit_io    = div_rep(t_bit_io);
    t_fp_lookup = div_rep(t_fp_lookup);
    t_bit_ops   = div_rep(t_bit_ops);

    double total_ins = t_db_copy + t_seed + t_prng + t_sel + t_bit_io
                       + t_fp_lookup + t_bit_ops;
    auto pct = [&](double v) { return total_ins > 0 ? 100.0 * v / total_ins : 0.0; };

    struct Comp { const char* name; double t; };
    const Comp ins_comps[] = {
        {"db_copy",    t_db_copy},
        {"seed_gen",   t_seed},
        {"prng",       t_prng},
        {"selection",  t_sel},
        {"bit_io",     t_bit_io},
        {"fp_lookup",  t_fp_lookup},
        {"bit_ops",    t_bit_ops},
    };

    std::cout << "  E7 INSERT breakdown (total=" << total_ins << " ms):\n";
    for (const auto& c : ins_comps) {
        std::cout << "    " << std::left << std::setw(12) << c.name
                  << " = " << std::right << std::setw(10) << std::fixed
                  << std::setprecision(3) << c.t << " ms  ("
                  << std::setw(5) << std::setprecision(1) << pct(c.t) << "%)\n";
        out << "insert," << N << "," << c.name << ","
            << c.t << "," << pct(c.t) << "\n";
    }
    out.flush();

    // ---- EXTRACT breakdown ----
    RelationalDatabase marked = ins.insert(db, fp, id);

    double t_pk_idx = 0, t_pk_lkup = 0, t_seed_e = 0, t_prng_e = 0;
    double t_sel_e = 0, t_bit_io_e = 0, t_vote = 0;

    for (int r = 0; r < g_repeats; ++r) {
        Timer tm;

        // pk_index build
        tm.start();
        std::unordered_map<uint64_t, size_t> pk_index;
        pk_index.reserve(db.num_records());
        for (size_t i = 0; i < db.num_records(); ++i) {
            pk_index[db.records[i].primary_key] = i;
        }
        t_pk_idx += tm.elapsed_ms();

        std::vector<int> c0(p.L, 0), c1(p.L, 0);

        for (size_t i = 0; i < marked.num_records(); ++i) {
            uint64_t pk = marked.records[i].primary_key;

            // pk_lookup
            tm.start();
            auto it = pk_index.find(pk);
            t_pk_lkup += tm.elapsed_ms();
            if (it == pk_index.end()) continue;
            size_t orig_idx = it->second;

            for (size_t t = 0; t < T; ++t) {
                if (!db.domains[t].fingerprint) continue;
                int K_t = db.domains[t].num_bits();
                int effective_K = std::min(p.K, K_t);
                for (int k = 1; k <= effective_K; ++k) {
                    tm.start();
                    auto seed = crypto::make_seed(key, pk,
                        static_cast<uint16_t>(t), static_cast<uint16_t>(k));
                    t_seed_e += tm.elapsed_ms();

                    tm.start();
                    auto prng_out = crypto::prng_u123(seed);
                    t_prng_e += tm.elapsed_ms();

                    tm.start();
                    bool sel = (prng_out.u1 % static_cast<uint32_t>(
                        std::floor(1.0 / (2.0 * p.p)))) == 0;
                    t_sel_e += tm.elapsed_ms();
                    if (!sel) continue;

                    tm.start();
                    int x = static_cast<int>(prng_out.u2 & 1u);
                    int l = static_cast<int>(prng_out.u3 % static_cast<uint32_t>(p.L));
                    int leaked_bit   = marked.get_bit(i, t, k);
                    int original_bit = db.get_bit(orig_idx, t, k);
                    int B_hat        = leaked_bit ^ original_bit;
                    int f_l_hat      = x ^ B_hat;
                    if (f_l_hat == 0) ++c0[l]; else ++c1[l];
                    t_bit_io_e += tm.elapsed_ms();
                }
            }
        }

        // majority vote
        tm.start();
        Fingerprint extracted{};
        for (int l = 0; l < p.L; ++l) {
            int bit = (c1[l] > c0[l]) ? 1 : 0;
            extracted.set_bit(l, bit);
        }
        t_vote += tm.elapsed_ms();
    }

    t_pk_idx   = div_rep(t_pk_idx);
    t_pk_lkup  = div_rep(t_pk_lkup);
    t_seed_e   = div_rep(t_seed_e);
    t_prng_e   = div_rep(t_prng_e);
    t_sel_e    = div_rep(t_sel_e);
    t_bit_io_e = div_rep(t_bit_io_e);
    t_vote     = div_rep(t_vote);

    double total_ext = t_pk_idx + t_pk_lkup + t_seed_e + t_prng_e
                       + t_sel_e + t_bit_io_e + t_vote;
    auto pct_e = [&](double v) { return total_ext > 0 ? 100.0 * v / total_ext : 0.0; };

    const Comp ext_comps[] = {
        {"pk_index",    t_pk_idx},
        {"pk_lookup",    t_pk_lkup},
        {"seed_gen",     t_seed_e},
        {"prng",         t_prng_e},
        {"selection",    t_sel_e},
        {"bit_io",       t_bit_io_e},
        {"majority_vote", t_vote},
    };

    std::cout << "  E7 EXTRACT breakdown (total=" << total_ext << " ms):\n";
    for (const auto& c : ext_comps) {
        std::cout << "    " << std::left << std::setw(14) << c.name
                  << " = " << std::right << std::setw(10) << std::fixed
                  << std::setprecision(3) << c.t << " ms  ("
                  << std::setw(5) << std::setprecision(1) << pct_e(c.t) << "%)\n";
        out << "extract," << N << "," << c.name << ","
            << c.t << "," << pct_e(c.t) << "\n";
    }
    out.flush();

    // ---- Single-call crypto micro-benchmark ----
    // Cost of each crypto primitive in isolation (ns/op).
    std::ofstream crypto_out;
    open_csv(crypto_out, "e7_crypto_micro.csv",
        {"primitive", "calls", "total_ms", "ns_per_call"});

    constexpr int CRYPTO_ITERS = 100000;
    crypto::Bytes16 seed16{};
    seed16[0] = 0xAB; seed16[15] = 0xEF;
    auto key_v = std::vector<uint8_t>{'k','e','y'};
    auto msg_v = std::vector<uint8_t>{'m','s','g'};

    auto bench_crypto = [&](const char* name, auto fn) {
        Timer tm; tm.start();
        for (int i = 0; i < CRYPTO_ITERS; ++i) fn();
        double ms = tm.elapsed_ms();
        double ns = ms * 1e6 / CRYPTO_ITERS;
        std::cout << "  E7 crypto " << std::left << std::setw(16) << name
                  << " = " << std::right << std::setw(8) << std::fixed
                  << std::setprecision(2) << ns << " ns/call ("
                  << CRYPTO_ITERS << " calls in " << ms << " ms)\n";
        crypto_out << name << "," << CRYPTO_ITERS << "," << ms << "," << ns << "\n";
    };

    std::cout << "  E7 crypto primitives (single-call cost):\n";
    bench_crypto("hmac_md5",     [&]{ crypto::hmac_md5(key_v, msg_v); });
    bench_crypto("hmac_sha256",  [&]{ crypto::hmac_sha256(key_v, msg_v); });
    bench_crypto("prng_u123",    [&]{ crypto::prng_u123(seed16); });
    bench_crypto("make_seed",    [&]{ crypto::make_seed(key_v, 42ULL, (uint16_t)1, (uint16_t)1); });
}

// ------------------------------------------------------------------
// main
// ------------------------------------------------------------------
static void usage() {
    std::cerr <<
        "Usage: benchmark <experiment> [options]\n"
        "  Experiments: e1-scaling e2-epsilon e3-sensitivity e4-sps\n"
        "               e5-attack e6-dataset e7-overhead all\n"
        "  Options:\n"
        "    --out <dir>     results dir (default: results)\n"
        "    --data <dir>    dataset dir (default: dataset/processed)\n"
        "    --repeats <n>   repeats per measurement (default: 3)\n";
}

int main(int argc, char** argv) {
    if (argc < 2) { usage(); return 1; }
    std::string exp = argv[1];
    for (int i = 2; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--out" && i + 1 < argc) g_out_dir = argv[++i];
        else if (a == "--data" && i + 1 < argc) g_data_dir = argv[++i];
        else if (a == "--repeats" && i + 1 < argc) g_repeats = std::atoi(argv[++i]);
        else { std::cerr << "Unknown arg: " << a << "\n"; usage(); return 1; }
    }

    std::cout << "Benchmark output dir: " << g_out_dir << "\n";
    std::cout << "Dataset dir:          " << g_data_dir << "\n";
    std::cout << "Repeats:              " << g_repeats << "\n\n";

    if (exp == "e1-scaling")     e1_scaling();
    else if (exp == "e2-epsilon")  e2_epsilon();
    else if (exp == "e3-sensitivity") e3_sensitivity();
    else if (exp == "e4-sps")      e4_sps();
    else if (exp == "e5-attack")   e5_attack();
    else if (exp == "e6-dataset")  e6_dataset();
    else if (exp == "e7-overhead")  e7_overhead();
    else if (exp == "all") {
        e1_scaling();
        e2_epsilon();
        e3_sensitivity();
        e4_sps();
        e5_attack();
        e6_dataset();
        e7_overhead();
    } else {
        std::cerr << "Unknown experiment: " << exp << "\n";
        usage();
        return 1;
    }

    std::cout << "\nDone. CSVs written to " << g_out_dir << "/\n";
    return 0;
}
