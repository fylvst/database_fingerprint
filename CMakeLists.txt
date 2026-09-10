cmake_minimum_required(VERSION 3.15)
project(database_fingerprint LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

find_package(OpenSSL REQUIRED)
find_package(PkgConfig QUIET)
if(PkgConfig_FOUND)
    pkg_check_modules(SODIUM QUIET libsodium)
endif()
if(NOT SODIUM_FOUND)
    find_path(SODIUM_INCLUDE_DIR sodium.h PATH_SUFFIXES sodium)
    find_library(SODIUM_LIBRARY NAMES sodium libsodium)
    if(SODIUM_INCLUDE_DIR AND SODIUM_LIBRARY)
        set(SODIUM_FOUND TRUE)
        set(SODIUM_INCLUDE_DIRS ${SODIUM_INCLUDE_DIR})
        set(SODIUM_LIBRARIES ${SODIUM_LIBRARY})
    endif()
endif()
if(NOT SODIUM_FOUND)
    message(FATAL_ERROR "libsodium not found; set CMAKE_PREFIX_PATH or SODIUM_INCLUDE_DIR/SODIUM_LIBRARY")
endif()

# Scheme libraries. Dependency direction: CLF -> NDSS + ORRC.
add_library(orrc STATIC
    schemes/orrc/src/scalar.cpp
    schemes/orrc/src/point.cpp
    schemes/orrc/src/crypto.cpp
    schemes/orrc/src/commitscheme.cpp
)
target_include_directories(orrc PUBLIC
    ${CMAKE_SOURCE_DIR}/schemes/orrc/include
    ${SODIUM_INCLUDE_DIRS}
)
target_link_directories(orrc PUBLIC ${SODIUM_LIBRARY_DIRS})
target_link_libraries(orrc PUBLIC ${SODIUM_LIBRARIES})

add_library(ndss STATIC
    schemes/ndss/crypto/crypto_utils.cpp
    schemes/ndss/fingerprint/types.cpp
    schemes/ndss/fingerprint/fingerprint_generator.cpp
    schemes/ndss/fingerprint/fingerprint_inserter.cpp
    schemes/ndss/fingerprint/fingerprint_extractor.cpp
    schemes/ndss/privacy/LaplaceNoise.cpp
    schemes/ndss/privacy/PrivacyBudgetManager.cpp
)
target_include_directories(ndss PUBLIC ${CMAKE_SOURCE_DIR}/schemes ${OPENSSL_INCLUDE_DIR})
target_link_libraries(ndss PUBLIC ${OPENSSL_LIBRARIES})

add_library(clf STATIC
    schemes/clf/params.cpp
    schemes/clf/setup.cpp
    schemes/clf/commit_entry.cpp
    schemes/clf/commit_fingerprint.cpp
    schemes/clf/derive_indices.cpp
    schemes/clf/hidden_fp.cpp
    schemes/clf/open_fp.cpp
    schemes/clf/extract.cpp
)
target_include_directories(clf PUBLIC ${CMAKE_SOURCE_DIR}/schemes ${OPENSSL_INCLUDE_DIR})
target_link_libraries(clf PUBLIC ndss orrc ${OPENSSL_LIBRARIES})

# Unit and protocol tests, grouped on disk by scheme.
add_executable(database_fingerprint
    tests/common/test_runner.cpp
    tests/ndss/test_crypto.cpp
    tests/ndss/test_types.cpp
    tests/ndss/test_generator.cpp
    tests/ndss/test_inserter.cpp
    tests/ndss/test_extractor.cpp
    tests/ndss/test_integration.cpp
    tests/ndss/test_privacy_budget.cpp
    tests/orrc/test_smoke.cpp
    tests/clf/test_clf_params.cpp
    tests/clf/test_clf_setup.cpp
    tests/clf/test_clf_commit_entry.cpp
    tests/clf/test_clf_commit_fingerprint.cpp
    tests/clf/test_clf_derive_indices.cpp
    tests/clf/test_clf_hidden_fp.cpp
    tests/clf/test_clf_open_fp.cpp
    tests/clf/test_clf_extract.cpp
    tests/clf/test_clf_e2e.cpp
)
target_include_directories(database_fingerprint PRIVATE ${CMAKE_SOURCE_DIR}/tests/common)
target_link_libraries(database_fingerprint PRIVATE clf ndss orrc)

# Experiments are separate executables and are not part of the unit test run.
add_executable(benchmark
    experiments/ndss/benchmark.cpp
    experiments/ndss/attacks.cpp
    experiments/ndss/data_loader.cpp
)
target_include_directories(benchmark PRIVATE ${CMAKE_SOURCE_DIR}/experiments/ndss)
target_link_libraries(benchmark PRIVATE ndss)
if(WIN32)
    target_link_libraries(benchmark PRIVATE psapi)
endif()

add_executable(clf_video_games_e2e experiments/clf/video_games_e2e.cpp)
target_link_libraries(clf_video_games_e2e PRIVATE clf ndss orrc)

add_executable(ndss_video_games_metrics experiments/ndss/video_games_metrics.cpp)
target_include_directories(ndss_video_games_metrics PRIVATE ${CMAKE_SOURCE_DIR}/experiments/common)
target_link_libraries(ndss_video_games_metrics PRIVATE ndss)

add_executable(orrc_video_games_metrics experiments/orrc/video_games_metrics.cpp)
target_include_directories(orrc_video_games_metrics PRIVATE ${CMAKE_SOURCE_DIR}/experiments/common)
target_link_libraries(orrc_video_games_metrics PRIVATE clf orrc)

enable_testing()
add_test(NAME database_fingerprint COMMAND database_fingerprint)
