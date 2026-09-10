#pragma once

/**
 * Owner-side CLF.OpenFP orchestration.
 *
 * Derives the private opening selector s_hat and selected fingerprint bits,
 * runs ORRC.OpenLDP, then replaces the witness-bearing ORRC transcript with
 * the M8 HiddenFP joint proof delivered to the service provider.
 */

#include "hidden_fp.h"

namespace clf {

/// HMAC_SHA256(Y, uint64_be(pk_i) || uint16_be(t_attr) || "SHAT"), with
/// the first params.ell1 bits extracted LSB-first within each byte.
std::vector<uint8_t> derive_s_hat(const CLFParams& params,
                                  const std::vector<uint8_t>& Y,
                                  uint64_t pk_i, uint16_t t_attr);

/// Public artifacts produced for one fingerprinted entry. `release` must be
/// conveyed to the verifier through an authenticated, independent channel.
struct OpenFPArtifacts {
    HiddenFPStatement statement;
    HiddenFPProofV1 proof;
    HiddenFPExpectedRelease release;
};

/// Build and prove one fingerprinted release. Owner-private fields in `entry`,
/// `fingerprint`, and Y are consumed here and are absent from the result.
/// Throws std::invalid_argument if inputs are inconsistent or malformed.
OpenFPArtifacts open_fp(const CLFPublicSetup& pp,
                        const std::vector<uint8_t>& Y,
                        const orrc::Point& owner_pk,
                        const EntryCommitment& entry,
                        const FingerprintCommitment& fingerprint,
                        const HiddenFPContext& context);

}  // namespace clf
