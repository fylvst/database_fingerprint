# Portable Make build for the three separated scheme libraries.
CXX ?= c++
STD := -std=c++17
OPENSSL_PREFIX ?= /opt/homebrew/opt/openssl@3
SODIUM_PREFIX ?= /opt/homebrew/opt/libsodium
CXXFLAGS := $(STD) -O2 -g -Wall -Wextra -Wpedantic -Wshadow -Wno-unused-parameter \
  -Ischemes -Ischemes/orrc/include -Itests/common \
  -I$(OPENSSL_PREFIX)/include -I$(SODIUM_PREFIX)/include
LDFLAGS := -L$(OPENSSL_PREFIX)/lib -L$(SODIUM_PREFIX)/lib -lssl -lcrypto -lsodium
BUILD_DIR := build/make

NDSS_SRCS := \
  schemes/ndss/crypto/crypto_utils.cpp \
  schemes/ndss/fingerprint/types.cpp \
  schemes/ndss/fingerprint/fingerprint_generator.cpp \
  schemes/ndss/fingerprint/fingerprint_inserter.cpp \
  schemes/ndss/fingerprint/fingerprint_extractor.cpp \
  schemes/ndss/privacy/LaplaceNoise.cpp \
  schemes/ndss/privacy/PrivacyBudgetManager.cpp
ORRC_SRCS := \
  schemes/orrc/src/scalar.cpp schemes/orrc/src/point.cpp \
  schemes/orrc/src/crypto.cpp schemes/orrc/src/commitscheme.cpp
CLF_SRCS := \
  schemes/clf/params.cpp schemes/clf/setup.cpp schemes/clf/commit_entry.cpp \
  schemes/clf/commit_fingerprint.cpp schemes/clf/derive_indices.cpp \
  schemes/clf/hidden_fp.cpp schemes/clf/open_fp.cpp schemes/clf/extract.cpp
TEST_SRCS := \
  tests/common/test_runner.cpp \
  tests/ndss/test_crypto.cpp tests/ndss/test_types.cpp \
  tests/ndss/test_generator.cpp tests/ndss/test_inserter.cpp \
  tests/ndss/test_extractor.cpp tests/ndss/test_integration.cpp \
  tests/ndss/test_privacy_budget.cpp tests/orrc/test_smoke.cpp \
  tests/clf/test_clf_params.cpp tests/clf/test_clf_setup.cpp \
  tests/clf/test_clf_commit_entry.cpp tests/clf/test_clf_commit_fingerprint.cpp \
  tests/clf/test_clf_derive_indices.cpp tests/clf/test_clf_hidden_fp.cpp \
  tests/clf/test_clf_open_fp.cpp tests/clf/test_clf_extract.cpp \
  tests/clf/test_clf_e2e.cpp

NDSS_OBJS := $(patsubst %.cpp,$(BUILD_DIR)/%.o,$(NDSS_SRCS))
ORRC_OBJS := $(patsubst %.cpp,$(BUILD_DIR)/%.o,$(ORRC_SRCS))
CLF_OBJS := $(patsubst %.cpp,$(BUILD_DIR)/%.o,$(CLF_SRCS))
TEST_OBJS := $(patsubst %.cpp,$(BUILD_DIR)/%.o,$(TEST_SRCS))
NDSS_LIB := $(BUILD_DIR)/libndss.a
ORRC_LIB := $(BUILD_DIR)/liborrc.a
CLF_LIB := $(BUILD_DIR)/libclf.a
TEST_BIN := $(BUILD_DIR)/database_fingerprint
VIDEO_OBJ := $(BUILD_DIR)/experiments/clf/video_games_e2e.o
VIDEO_BIN := $(BUILD_DIR)/clf_video_games_e2e

.PHONY: all test experiment clean info
all: $(TEST_BIN)
test: $(TEST_BIN)
	$(TEST_BIN)
experiment: $(VIDEO_BIN)

$(TEST_BIN): $(TEST_OBJS) $(CLF_LIB) $(NDSS_LIB) $(ORRC_LIB)
	@mkdir -p $(dir $@)
	$(CXX) $(STD) $^ $(LDFLAGS) -o $@

$(VIDEO_BIN): $(VIDEO_OBJ) $(CLF_LIB) $(NDSS_LIB) $(ORRC_LIB)
	@mkdir -p $(dir $@)
	$(CXX) $(STD) $^ $(LDFLAGS) -o $@

$(NDSS_LIB): $(NDSS_OBJS)
	@mkdir -p $(dir $@)
	ar rcs $@ $^
$(ORRC_LIB): $(ORRC_OBJS)
	@mkdir -p $(dir $@)
	ar rcs $@ $^
$(CLF_LIB): $(CLF_OBJS)
	@mkdir -p $(dir $@)
	ar rcs $@ $^

$(BUILD_DIR)/%.o: %.cpp
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) -MMD -MP -c $< -o $@

-include $(NDSS_OBJS:.o=.d) $(ORRC_OBJS:.o=.d) $(CLF_OBJS:.o=.d) $(TEST_OBJS:.o=.d) $(VIDEO_OBJ:.o=.d)

clean:
	rm -rf $(BUILD_DIR)
info:
	@echo "NDSS: schemes/ndss"
	@echo "ORRC: schemes/orrc"
	@echo "CLF:  schemes/clf"
	@echo "Experiments: experiments"
