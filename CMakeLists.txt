cmake_minimum_required(VERSION 3.15)  # 修正版本号，CMake目前最高到3.x
project(database_fingerprint)

# C++17 required for std::optional and structured bindings used by
# src/privacy/PrivacyBudgetManager (Algorithm 3 / 4 SVT implementation).
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# 设置OpenSSL路径（你本机的安装位置）
set(OPENSSL_ROOT_DIR "/opt/homebrew/opt/openssl@3")
set(OPENSSL_INCLUDE_DIR "${OPENSSL_ROOT_DIR}/include")
set(OPENSSL_LIBRARIES
        "${OPENSSL_ROOT_DIR}/lib/libssl.dylib"
        "${OPENSSL_ROOT_DIR}/lib/libcrypto.dylib"
)

# ============================================================================
# M0: libsodium detection — required by vendored ORRC (Ristretto255 group
# operations, SHA-512 Fiat-Shamir hash, CSPRNG). Mirrors the detection logic
# in Cryptographic-Commitments-on-Anonymizable-Data/cpp_impl/CMakeLists.txt.
# ============================================================================
find_package(PkgConfig QUIET)
if(PkgConfig_FOUND)
    pkg_check_modules(SODIUM QUIET libsodium)
endif()

if(NOT SODIUM_FOUND)
    # Homebrew fallback (Apple Silicon + Intel)
    find_path(SODIUM_INCLUDE_DIR sodium.h
        PATHS /opt/homebrew/include /usr/local/include /usr/include
        PATH_SUFFIXES sodium)
    find_library(SODIUM_LIBRARY NAMES sodium
        PATHS /opt/homebrew/lib /usr/local/lib /usr/lib)
    if(SODIUM_INCLUDE_DIR AND SODIUM_LIBRARY)
        set(SODIUM_FOUND TRUE)
        set(SODIUM_INCLUDE_DIRS ${SODIUM_INCLUDE_DIR})
        set(SODIUM_LIBRARIES ${SODIUM_LIBRARY})
    endif()
endif()

if(NOT SODIUM_FOUND)
    message(FATAL_ERROR "libsodium not found. Install with: brew install libsodium (macOS) or apt install libsodium-dev (Linux).")
endif()

message(STATUS "Found libsodium: ${SODIUM_LIBRARIES}")
message(STATUS "  include: ${SODIUM_INCLUDE_DIRS}")

# 添加头文件搜索路径
include_directories(src/crypto)
include_directories(src/fingerprint)
include_directories(src/privacy)
include_directories(src/clf)  # M1: CLF headers
include_directories(tests)
include_directories(${OPENSSL_INCLUDE_DIR})  # 添加OpenSSL头文件路径
include_directories(third_party/orrc/include)  # M0: ORRC headers

# 添加库文件搜索路径
link_directories(${OPENSSL_ROOT_DIR}/lib)

# ============================================================================
# M0: ORRC static library — vendored from
# Cryptographic-Commitments-on-Anonymizable-Data/cpp_impl. Provides the
# Ristretto255-based commitment / OpenLDP / ZKP primitives that CLF will
# reuse. Only the library sources are vendored (main.cpp is a benchmark and
# is excluded).
# ============================================================================
add_library(orrc STATIC
        third_party/orrc/src/scalar.cpp
        third_party/orrc/src/point.cpp
        third_party/orrc/src/crypto.cpp
        third_party/orrc/src/commitscheme.cpp
)
target_include_directories(orrc PUBLIC
        ${CMAKE_SOURCE_DIR}/third_party/orrc/include
        ${SODIUM_INCLUDE_DIRS}
)
target_link_libraries(orrc PUBLIC ${SODIUM_LIBRARIES})
if(APPLE)
    target_link_libraries(orrc PUBLIC "-framework Security")
endif()

add_executable(database_fingerprint
        src/crypto/crypto_utils.cpp
        src/crypto/crypto_utils.h
        src/fingerprint/fingerprint_extractor.cpp
        src/fingerprint/fingerprint_extractor.h
        src/fingerprint/fingerprint_generator.cpp
        src/fingerprint/fingerprint_generator.h
        src/fingerprint/fingerprint_inserter.cpp
        src/fingerprint/fingerprint_inserter.h
        src/fingerprint/types.cpp
        src/fingerprint/types.h
        src/privacy/LaplaceNoise.cpp
        src/privacy/LaplaceNoise.h
        src/privacy/PrivacyBudgetManager.cpp
        src/privacy/PrivacyBudgetManager.h
        src/clf/params.cpp     # M1: CLF parameter derivation
        src/clf/params.h
        src/clf/setup.cpp      # M2: CLF.Setup
        src/clf/setup.h
        src/clf/commit_entry.cpp # M3: CLF.CommitEntry
        src/clf/commit_entry.h
        src/clf/commit_fingerprint.cpp # M4: CLF.CommitFingerprint
        src/clf/commit_fingerprint.h
        src/clf/derive_indices.cpp # M5: CLF.DeriveIndices
        src/clf/derive_indices.h
        src/clf/types.h
        tests/test_crypto.cpp
        tests/test_extractor.cpp
        tests/test_framework.h
        tests/test_generator.cpp
        tests/test_inserter.cpp
        tests/test_integration.cpp
        tests/test_orrc_smoke.cpp
        tests/test_clf_params.cpp   # M1: CLF parameter tests
        tests/test_clf_setup.cpp    # M2: CLF.Setup tests
        tests/test_clf_commit_entry.cpp # M3: CLF.CommitEntry tests
        tests/test_clf_commit_fingerprint.cpp # M4: CLF.CommitFingerprint tests
        tests/test_clf_derive_indices.cpp # M5: CLF.DeriveIndices tests
        tests/test_privacy_budget.cpp
        tests/test_runner.cpp
        tests/test_types.cpp
)

# 链接OpenSSL库 + ORRC 静态库（M0）
target_link_libraries(database_fingerprint
        ${OPENSSL_LIBRARIES}
        orrc
)

# ============================================================================
# Benchmark target — performance experiments
# ============================================================================
add_executable(benchmark
        src/crypto/crypto_utils.cpp
        src/crypto/crypto_utils.h
        src/fingerprint/fingerprint_extractor.cpp
        src/fingerprint/fingerprint_extractor.h
        src/fingerprint/fingerprint_generator.cpp
        src/fingerprint/fingerprint_generator.h
        src/fingerprint/fingerprint_inserter.cpp
        src/fingerprint/fingerprint_inserter.h
        src/fingerprint/types.cpp
        src/fingerprint/types.h
        src/privacy/LaplaceNoise.cpp
        src/privacy/LaplaceNoise.h
        src/privacy/PrivacyBudgetManager.cpp
        src/privacy/PrivacyBudgetManager.h
        bench/benchmark.cpp
        bench/attacks.cpp
        bench/attacks.h
        bench/data_loader.cpp
        bench/data_loader.h
        bench/timer.h
)

target_link_libraries(benchmark
        ${OPENSSL_LIBRARIES}
        orrc
)

target_include_directories(benchmark PRIVATE
        ${CMAKE_SOURCE_DIR}
        ${CMAKE_SOURCE_DIR}/src/crypto
        ${CMAKE_SOURCE_DIR}/src/fingerprint
        ${CMAKE_SOURCE_DIR}/src/privacy
        ${CMAKE_SOURCE_DIR}/bench
        ${CMAKE_SOURCE_DIR}/tests
)