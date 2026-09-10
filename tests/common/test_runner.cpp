/**
 * test_runner.cpp
 *
 * Main test runner: owns g_results and main().
 * Calls all test suite functions defined in other translation units.
 */

#include "test_framework.h"

#include <cstdio>

// Global result storage (declared extern in test_framework.h)
std::vector<TestResult> g_results;

// Forward declarations of test suites
void run_crypto_tests();
void run_types_tests();
void run_generator_tests();
void run_inserter_tests();
void run_extractor_tests();
void run_integration_tests();
void run_privacy_budget_tests();
void run_orrc_smoke_tests();  // M0: vendored ORRC smoke tests
void run_clf_params_tests();   // M1: CLF parameter derivation tests
void run_clf_setup_tests();   // M2: CLF.Setup tests
void run_clf_commit_entry_tests();  // M3: CLF.CommitEntry tests
void run_clf_commit_fingerprint_tests();  // M4: CLF.CommitFingerprint tests
void run_clf_derive_indices_tests();  // M5: CLF.DeriveIndices tests
void run_clf_hidden_fp_tests();
void run_clf_open_fp_tests();
void run_clf_extract_tests();
void run_clf_e2e_tests();

int main() {
    fprintf(stdout, "=== Database Fingerprinting Unit Tests ===\n");
    fprintf(stdout, "Paper: Ji et al., NDSS 2023\n\n");

    fprintf(stdout, "--- [1] Crypto Layer (HMAC, PRNG, seed) ---\n");
    run_crypto_tests();

    fprintf(stdout, "\n--- [2] Core Types (Fingerprint, RelationalDatabase, FingerprintParams) ---\n");
    run_types_tests();

    fprintf(stdout, "\n--- [3] FingerprintGenerator (f = HMAC_Y(ID_internal)) ---\n");
    run_generator_tests();

    fprintf(stdout, "\n--- [4] FingerprintInserter (Algorithm 1) ---\n");
    run_inserter_tests();

    fprintf(stdout, "\n--- [5] FingerprintExtractor (Algorithm 2 + majority voting) ---\n");
    run_extractor_tests();

    fprintf(stdout, "\n--- [6] Integration (end-to-end pipeline) ---\n");
    run_integration_tests();

    fprintf(stdout, "\n--- [7] Privacy Budget Manager (Algorithms 3 & 4, SVT, Theorem 4) ---\n");
    run_privacy_budget_tests();

    fprintf(stdout, "\n--- [8] ORRC Smoke (M0: vendored ORRC primitives) ---\n");
    run_orrc_smoke_tests();

    fprintf(stdout, "\n--- [9] CLF Parameters (M1: type vocabulary + parameter derivation) ---\n");
    run_clf_params_tests();

    fprintf(stdout, "\n--- [10] CLF Setup (M2: ORRC.Setup + L Pedersen generators) ---\n");
    run_clf_setup_tests();

    fprintf(stdout, "\n--- [11] CLF CommitEntry (M3: deterministic θ + ORRC.commit + Schnorr sign) ---\n");
    run_clf_commit_entry_tests();

    fprintf(stdout, "\n--- [12] CLF CommitFingerprint (M4: Pedersen vector commitment to f_c) ---\n");
    run_clf_commit_fingerprint_tests();

    fprintf(stdout, "\n--- [13] CLF DeriveIndices (M5: public K fingerprint bit-indices via HMAC-PRNG) ---\n");
    run_clf_derive_indices_tests();

    fprintf(stdout, "\n--- [14] CLF HiddenFP v1 (Ristretto255 joint proof) ---\n");
    run_clf_hidden_fp_tests();

    fprintf(stdout, "\n--- [15] CLF OpenFP (M7: derive, open, and prove) ---\n");
    run_clf_open_fp_tests();

    fprintf(stdout, "\n--- [16] CLF Extract (M9: original-database-free recovery) ---\n");
    run_clf_extract_tests();

    fprintf(stdout, "\n--- [17] CLF End-to-End (M10: commit, prove, extract, identify) ---\n");
    run_clf_e2e_tests();

    // Summary
    int passed = 0, failed = 0;
    for (const auto& r : g_results) {
        if (r.passed) ++passed; else ++failed;
    }

    fprintf(stdout, "\n============================\n");
    fprintf(stdout, "Total: %d tests\n", passed + failed);
    fprintf(stdout, "Passed: %d\n", passed);
    fprintf(stdout, "Failed: %d\n", failed);
    if (failed > 0) {
        fprintf(stdout, "\nFailed tests:\n");
        for (const auto& r : g_results) {
            if (!r.passed) {
                fprintf(stdout, "  FAIL: %s\n       %s\n",
                        r.name.c_str(), r.failure_msg.c_str());
            }
        }
    }
    fprintf(stdout, "============================\n");

    return failed == 0 ? 0 : 1;
}
