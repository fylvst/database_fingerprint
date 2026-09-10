#pragma once

#include "types.h"
#include <array>

namespace clf {

// Research baseline described in docs/CLF_HIDDEN_FP_CONSTRUCTION.md.
// This verifies a committed relation, not randomness, DP or receipt of data.
struct HiddenFPContext {
    uint32_t version = 1;
    std::string parameter_set, dataset_version, sp_id, batch;
    uint64_t primary_key = 0;
    uint16_t attribute = 0;
    bool operator==(const HiddenFPContext& other) const;
};

// Contains public data only. Never serialize EntryCommitment/OwnerState here.
struct HiddenFPStatement {
    HiddenFPContext context;
    CLFPublicSetup pp{};
    orrc::Point owner_pk;
    orrc::Commit c;
    orrc::ZeroKnowledgeProofCommit pi_star;
    orrc::Signature signature;
    orrc::Point com_f;
    std::vector<uint8_t> m_hat;
    std::vector<int> indices;
};

struct HiddenFPWitness {
    orrc::Scalar x, rho;
    Fingerprint fingerprint;
    std::vector<uint8_t> s_hat;
};

struct HiddenFPProofV1 {
    orrc::Point T;
    std::vector<orrc::Point> C, U;
    std::array<orrc::Point, 6> V;
    std::vector<std::array<orrc::Point, 2>> multiplication_first;
    std::vector<orrc::Scalar> s, t;
    std::vector<std::array<orrc::Scalar, 3>> multiplication_response;
};

using HiddenFPDigest = std::array<uint8_t, 64>;

// Pin these values through an authenticated channel/registry, NOT from the
// untrusted proof packet. This is an application trust input, not a signature.
struct HiddenFPExpectedRelease {
    HiddenFPContext context;
    HiddenFPDigest statement_digest{};
};

orrc::Point hidden_fp_blinding_generator();
// Throws invalid_argument on malformed public input. Does not authenticate it.
HiddenFPDigest hidden_fp_statement_digest(const HiddenFPStatement& statement);
HiddenFPProofV1 prove_hidden_fp_v1(const HiddenFPStatement&, const HiddenFPWitness&);
// Also validates ORRC commitment and owner signature; no registry authentication.
bool verify_hidden_fp_v1(const HiddenFPStatement&, const HiddenFPProofV1&);
// Application boundary: requires independently trusted release pin.
bool verify_fp(const HiddenFPExpectedRelease&, const HiddenFPStatement&, const HiddenFPProofV1&);

// Fixed-size body for the supplied statement; canonical encodings, no trailing data.
std::size_t hidden_fp_proof_size(const HiddenFPStatement&);
std::vector<uint8_t> encode_hidden_fp_proof(const HiddenFPStatement&, const HiddenFPProofV1&);
// Throws invalid_argument; caller receives no partial proof on failure.
HiddenFPProofV1 decode_hidden_fp_proof(const HiddenFPStatement&, const std::vector<uint8_t>&);

} // namespace clf
