/**
 * commit_fingerprint.cpp — Implementation of CLF.CommitFingerprint (VF_Print §3.3).
 *
 * Pedersen vector commitment:
 *   com_{f_c} = ρ_c · gen + Σ_{l=0..L-1} f_c[l] · h_fp[l]
 *
 * - ρ_c is a uniform random scalar (Pedersen blinding factor). Perfect hiding
 *   follows from ρ_c being uniform: for any f_c, the distribution of com_{f_c}
 *   is uniform over the Ristretto255 group (DDH / Pedersen perfect hiding).
 * - Binding follows from the DL assumption on Ristretto255: an adversary who
 *   opens com_{f_c} to two distinct (f_c, ρ_c) pairs solves DL on the group.
 * - The L generators h_fp[l] are produced by CLF.Setup (M2) and are distinct
 *   from ORRC's h_ matrix (VF_Print §5.1 — the two MUST NOT be shared).
 *
 * Bit ordering: f_c.get_bit(l) follows Fingerprint's MSB-first within each
 * byte (types.h §Fingerprint). The additive homomorphism holds:
 *   commit(f1) + commit(f2) = (ρ1+ρ2)·gen + Σ (f1[l]+f2[l])·h_fp[l]
 *
 * Three entry points (no M5+ dependencies):
 *   - commit_fingerprint            → owner produces (com_f, ρ_c, f_c, id)
 *   - verify_fingerprint_commitment → owner self-check (rebuild + compare)
 *   - open_fingerprint_commitment    → third-party audit (rebuild + compare)
 */

#include "commit_fingerprint.h"

#include "orrc/commitscheme.hpp"   // orrc::Set (for pp.orrc_set.gen)
#include "orrc/point.hpp"           // orrc::Point
#include "orrc/scalar.hpp"          // orrc::Scalar

#include <cstddef>
#include <stdexcept>

namespace clf {

namespace {

/// Reconstruct the Pedersen vector commitment from (ρ_c, f_c, pp.h_fp, gen):
///   result = ρ_c · gen + Σ_{l=0..L-1} f_c.get_bit(l) · h_fp[l]
/// Assumes pp.h_fp.size() == Fingerprint::LENGTH_BITS; caller validates.
orrc::Point rebuild_commitment(const CLFPublicSetup& pp,
                                const Fingerprint& f_c,
                                const orrc::Scalar& rho_c) {
    // Start with the blinding factor: ρ_c · gen.
    orrc::Point acc = rho_c * pp.orrc_set.gen;
    // Add Σ_{l=0..L-1} f_c[l] · h_fp[l]. Skip bits that are 0 (no-op).
    for (std::size_t l = 0; l < pp.h_fp.size(); ++l) {
        if (f_c.get_bit(static_cast<int>(l)) == 1) {
            acc = acc + pp.h_fp[l];
        }
    }
    return acc;
}

/// Validate pp.h_fp has exactly L = Fingerprint::LENGTH_BITS generators.
inline bool h_fp_shape_ok(const CLFPublicSetup& pp) {
    return pp.h_fp.size() == static_cast<std::size_t>(Fingerprint::LENGTH_BITS);
}

}  // namespace

// ===========================================================================
// commit_fingerprint: ρ_c random, com_f = ρ_c·gen + Σ f_c[l]·h_fp[l]
// ===========================================================================

FingerprintCommitment commit_fingerprint(const CLFPublicSetup& pp,
                                            const Fingerprint& f_c,
                                            const std::string& id_internal) {
    if (!h_fp_shape_ok(pp)) {
        throw std::invalid_argument(
            "clf::commit_fingerprint: pp.h_fp size must equal "
            "Fingerprint::LENGTH_BITS (128)");
    }

    FingerprintCommitment fc;
    fc.rho_c       = orrc::Scalar::random();
    fc.f_c         = f_c;
    fc.id_internal = id_internal;
    fc.com_f       = rebuild_commitment(pp, f_c, fc.rho_c);
    return fc;
}

// ===========================================================================
// verify_fingerprint_commitment: owner self-check (rebuild + compare).
// ===========================================================================

bool verify_fingerprint_commitment(const CLFPublicSetup& pp,
                                     const FingerprintCommitment& com) {
    if (!h_fp_shape_ok(pp)) {
        return false;
    }
    orrc::Point expected = rebuild_commitment(pp, com.f_c, com.rho_c);
    return expected == com.com_f;
}

// ===========================================================================
// open_fingerprint_commitment: third-party audit (rebuild from published
// (f_c, ρ_c) and compare to the published com_f).
// ===========================================================================

bool open_fingerprint_commitment(const CLFPublicSetup& pp,
                                   const orrc::Point& com_f,
                                   const Fingerprint& f_c,
                                   const orrc::Scalar& rho_c) {
    if (!h_fp_shape_ok(pp)) {
        return false;
    }
    orrc::Point expected = rebuild_commitment(pp, f_c, rho_c);
    return expected == com_f;
}

}  // namespace clf
