#pragma once
/**
 * commit_fingerprint.h — CLF.CommitFingerprint (VF_Print §3.3): Pedersen vector
 * commitment to the L-bit fingerprint f_c.
 *
 *   ρ_c       := orrc::Scalar::random()
 *   com_{f_c} := ρ_c · pp.orrc_set.gen + Σ_{l=0..L-1} f_c.get_bit(l) · pp.h_fp[l]
 *
 * - com_{f_c} is published; SP_c can verify ZKP proofs against it but cannot
 *   open it (perfect hiding under DDH; binding under DL on Ristretto255).
 * - ρ_c, f_c, id_internal are OWNER-PRIVATE; revealed at audit time via
 *   open_fingerprint_commitment (Theorem 7: non-repudiation).
 *
 * Bit ordering: f_c.get_bit(l) follows Fingerprint's MSB-first within each
 * byte (types.h §Fingerprint). The L generators h_fp[l] are produced by
 * CLF.Setup (M2) and are distinct from ORRC's h_ matrix (VF_Print §5.1).
 *
 * Additive homomorphism (useful for M9 extract verification):
 *   commit(f1) + commit(f2) = (ρ1+ρ2)·gen + Σ (f1[l]+f2[l])·h_fp[l]
 *
 * M4 scope: commit_fingerprint / verify_fingerprint_commitment /
 * open_fingerprint_commitment. Depends on M0 (orrc::Scalar, orrc::Point) and
 * M2 (CLFPublicSetup with h_fp). Reuses existing Fingerprint type. No M3+ dep.
 */

#include "types.h"   // CLFPublicSetup, FingerprintCommitment, Fingerprint

#include <string>

namespace clf {

/// Construct a Pedersen vector commitment to `f_c`:
///   com_{f_c} = ρ_c · pp.orrc_set.gen + Σ_{l=0..L-1} f_c.get_bit(l) · pp.h_fp[l]
/// with a fresh random blinding factor ρ_c = orrc::Scalar::random(). The owner
/// retains (ρ_c, f_c) as private state; only com_{f_c} is published.
///
/// Throws std::invalid_argument if pp.h_fp.size() != Fingerprint::LENGTH_BITS.
FingerprintCommitment commit_fingerprint(const CLFPublicSetup& pp,
                                            const Fingerprint& f_c,
                                            const std::string& id_internal);

/// Owner self-check: rebuild com_f from (ρ_c, f_c, h_fp) and compare to
/// `com.com_f`. Returns true iff the commitment is well-formed under pp.
/// Returns false (no throw) if pp.h_fp.size() is wrong.
bool verify_fingerprint_commitment(const CLFPublicSetup& pp,
                                     const FingerprintCommitment& com);

/// Third-party audit: given the opened (f_c, ρ_c) and the published com_f,
/// recompute com_f' = ρ_c·gen + Σ f_c[l]·h_fp[l] and check com_f' == com_f.
/// Returns true iff the opening is consistent with the published commitment.
/// Returns false (no throw) if pp.h_fp.size() is wrong.
bool open_fingerprint_commitment(const CLFPublicSetup& pp,
                                   const orrc::Point& com_f,
                                   const Fingerprint& f_c,
                                   const orrc::Scalar& rho_c);

}  // namespace clf
