# Makefile for database_fingerprint (NDSS 2023 Privacy-Preserving DB Fingerprinting)
#
# Requirements:
#   - OpenSSL 3.x (via Homebrew on macOS):  brew install openssl@3
#   - libsodium (for ORRC, added in M0):     brew install libsodium
#
# Usage:
#   make           — build the main library and test binary
#   make test      — build and run all unit tests
#   make clean     — remove all build artifacts

# ============================================================================
# Compiler and flags
# ============================================================================

CXX      := c++
STD      := -std=c++17
WARNINGS := -Wall -Wextra -Wpedantic -Wshadow -Wno-unused-parameter
OPTIM    := -O2 -g

# OpenSSL: try Homebrew locations for macOS (arm64 and x86_64)
OPENSSL_PREFIX ?= /opt/homebrew/opt/openssl@3

# libsodium: required by vendored ORRC (M0). Homebrew default paths.
SODIUM_PREFIX ?= /opt/homebrew/opt/libsodium

CXXFLAGS := $(STD) $(WARNINGS) $(OPTIM) \
            -I$(OPENSSL_PREFIX)/include \
            -Ithird_party/orrc/include \
            -Isrc/clf \
            -I$(SODIUM_PREFIX)/include

LDFLAGS  := -L$(OPENSSL_PREFIX)/lib \
            -L$(SODIUM_PREFIX)/lib \
            -lssl -lcrypto -lsodium

# ============================================================================
# Source files
# ============================================================================

SRC_DIR   := src
TEST_DIR  := tests
ORRC_DIR  := third_party/orrc

# ORRC library sources (vendored in M0). main.cpp is a benchmark and excluded.
ORRC_SRCS := \
    $(ORRC_DIR)/src/scalar.cpp       \
    $(ORRC_DIR)/src/point.cpp        \
    $(ORRC_DIR)/src/crypto.cpp      \
    $(ORRC_DIR)/src/commitscheme.cpp

# Library sources (all .cpp under src/)
LIB_SRCS := \
    $(SRC_DIR)/crypto/crypto_utils.cpp         \
    $(SRC_DIR)/fingerprint/types.cpp           \
    $(SRC_DIR)/fingerprint/fingerprint_generator.cpp  \
    $(SRC_DIR)/fingerprint/fingerprint_inserter.cpp   \
    $(SRC_DIR)/fingerprint/fingerprint_extractor.cpp  \
    $(SRC_DIR)/privacy/LaplaceNoise.cpp              \
    $(SRC_DIR)/privacy/PrivacyBudgetManager.cpp       \
    $(SRC_DIR)/clf/params.cpp                          \
    $(SRC_DIR)/clf/setup.cpp                           \
    $(SRC_DIR)/clf/commit_entry.cpp                    \
    $(SRC_DIR)/clf/commit_fingerprint.cpp              \
    $(SRC_DIR)/clf/derive_indices.cpp

# Test sources
TEST_SRCS := \
    $(TEST_DIR)/test_runner.cpp          \
    $(TEST_DIR)/test_crypto.cpp          \
    $(TEST_DIR)/test_types.cpp           \
    $(TEST_DIR)/test_generator.cpp       \
    $(TEST_DIR)/test_inserter.cpp        \
    $(TEST_DIR)/test_extractor.cpp       \
    $(TEST_DIR)/test_integration.cpp     \
    $(TEST_DIR)/test_privacy_budget.cpp  \
    $(TEST_DIR)/test_orrc_smoke.cpp      \
    $(TEST_DIR)/test_clf_params.cpp      \
    $(TEST_DIR)/test_clf_setup.cpp       \
    $(TEST_DIR)/test_clf_commit_entry.cpp \
    $(TEST_DIR)/test_clf_commit_fingerprint.cpp \
    $(TEST_DIR)/test_clf_derive_indices.cpp

# ============================================================================
# Build directories and object files
# ============================================================================

BUILD_DIR := build
ORRC_OBJS := $(patsubst $(ORRC_DIR)/src/%.cpp,$(BUILD_DIR)/$(ORRC_DIR)/src/%.o,$(ORRC_SRCS))
LIB_OBJS  := $(patsubst $(SRC_DIR)/%.cpp,$(BUILD_DIR)/$(SRC_DIR)/%.o,$(LIB_SRCS))
TEST_OBJS := $(patsubst $(TEST_DIR)/%.cpp,$(BUILD_DIR)/$(TEST_DIR)/%.o,$(TEST_SRCS))

ORRC_LIB  := $(BUILD_DIR)/liborrc.a
TEST_BIN  := $(BUILD_DIR)/test_fingerprint

# ============================================================================
# Default target: build test binary
# ============================================================================

.PHONY: all
all: $(TEST_BIN)

# ============================================================================
# Run tests
# ============================================================================

.PHONY: test
test: $(TEST_BIN)
	@echo ""
	@echo "Running tests..."
	@echo "================"
	@$(TEST_BIN)

# ============================================================================
# ORRC static library (M0)
# ============================================================================

$(ORRC_LIB): $(ORRC_OBJS)
	@mkdir -p $(dir $@)
	@echo "Archiving: $@"
	@ar rcs $@ $^

$(BUILD_DIR)/$(ORRC_DIR)/src/%.o: $(ORRC_DIR)/src/%.cpp
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) -c $< -o $@

# ============================================================================
# Link test binary (links ORRC static lib + libsodium from LDFLAGS)
# ============================================================================

$(TEST_BIN): $(LIB_OBJS) $(TEST_OBJS) $(ORRC_LIB)
	@mkdir -p $(dir $@)
	$(CXX) $(STD) $^ $(LDFLAGS) -o $@
	@echo "Linked: $@"

# ============================================================================
# Compile source files
# ============================================================================

$(BUILD_DIR)/%.o: %.cpp
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) -c $< -o $@

# ============================================================================
# Dependency tracking (auto-generated .d files)
# ============================================================================

DEPS := $(LIB_OBJS:.o=.d) $(TEST_OBJS:.o=.d) $(ORRC_OBJS:.o=.d)

$(BUILD_DIR)/%.d: %.cpp
	@mkdir -p $(dir $@)
	@$(CXX) $(CXXFLAGS) -MM -MT '$(BUILD_DIR)/$*.o' $< > $@

-include $(DEPS)

# ============================================================================
# Clean
# ============================================================================

.PHONY: clean
clean:
	rm -rf $(BUILD_DIR)
	@echo "Cleaned."

# ============================================================================
# Info: print detected configuration
# ============================================================================

.PHONY: info
info:
	@echo "CXX         = $(CXX)"
	@echo "CXXFLAGS    = $(CXXFLAGS)"
	@echo "LDFLAGS     = $(LDFLAGS)"
	@echo "OPENSSL     = $(OPENSSL_PREFIX)"
	@echo "SODIUM      = $(SODIUM_PREFIX)"
	@echo "ORRC_SRCS   = $(ORRC_SRCS)"
	@echo "LIB_SRCS    = $(LIB_SRCS)"
	@echo "TEST_SRCS   = $(TEST_SRCS)"
	@echo "ORRC_LIB    = $(ORRC_LIB)"
	@echo "TEST_BIN    = $(TEST_BIN)"
