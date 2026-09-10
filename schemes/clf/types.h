#pragma once
/**
 * types.h — CLF (Committed LDP Fingerprinting) core data types.
 *
 * Fusion of ORRC (Cryptographic Commitments on Anonymizable Data, EuroS&P 2025)
 * and Fingerprinting (Privacy-Preserving Database Fingerprinting, NDSS 2023).
 * Per docs/VF_Print_Protocol_Design.md §2, this declares the *type vocabulary*
 * shared across all CLF modules. Pure parameter derivation lives in params.h.
 * M1 scope: types only — no algorithm logic.
 */

#include "orrc/commitscheme.hpp"      // orrc::Set, Commit, ZeroKnowledgeProof*, Signature, Scalar, Point
#include "ndss/fingerprint/types.h"   // Fingerprint (128-bit fingerprint bit-string)

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace clf {

// ============================================================================
// CLFParams: all tunable parameters for the CLF protocol
// ============================================================================
// Fuses FP params (ε, Δ, K, p, L, C, D) with ORRC shape params (ℓ₁, ℓ₂).
// Derivation (see params.h):
//   K  = ⌈log₂(Δ)⌉ + 1                          (NDSS 2023 Theorem 1)
//   p  = 1 / (exp(ε/K) + 1)                      (NDSS 2023 Theorem 1)
//   ℓ₂ = K  (per-attribute packing, VF_Print §9.4) — or ell2_override
//   ℓ₁ = ⌈log₂((2^ℓ₂ + e^ε − 1)/(e^ε − 1))⌉       (ORRC §2.2)
//   L  = 128 (MD5, NDSS 2023 footnote 2)
//   D  = detection threshold (NDSS 2023 Appendix C)
struct CLFParams {
    double       epsilon;       ///< ε > 0, privacy budget (entry-level DP)
    int32_t      sensitivity;  ///< Δ, database sensitivity
    int          K;             ///< LSBs per entry = ⌈log₂(Δ)⌉ + 1
    int          L;            ///< Fingerprint length in bits (= 128)
    std::size_t  ell1;          ///< ORRC prefix segment length (s ∈ {0,1}^{ℓ₁})
    std::size_t  ell2;          ///< ORRC perturbation segment length (t ∈ {0,1}^{ℓ₂})
    double       p;             ///< Flip probability = 1 / (exp(ε/K) + 1)
    int          C;            ///< Max number of SPs (used to derive D)
    int          D;            ///< Bit-match threshold for accusation

    bool operator==(const CLFParams& o) const {
        return epsilon == o.epsilon && sensitivity == o.sensitivity && K == o.K &&
               L == o.L && ell1 == o.ell1 && ell2 == o.ell2 && p == o.p &&
               C == o.C && D == o.D;
    }
    bool operator!=(const CLFParams& o) const { return !(*this == o); }
};

// ============================================================================
// CLFPublicSetup: public parameters produced by CLF.Setup (VF_Print §3.1)
// ============================================================================
// Extends ORRC's `Set` (gen, g_, f_, h_, ℓ₁, ℓ₂) with L independent Pedersen
// generators h_fp[0..L-1] used to commit to the fingerprint bit-string f_c:
//   com_{f_c} = ρ_c · gen + Σ_{l=0}^{L-1} f_c[l] · h_fp[l]
// `h_fp` is DISTINCT from the ORRC `h_` matrix (VF_Print §5.1): the former
// commits to the L-bit fingerprint; the latter commits to the K-bit
// perturbation mask t. They MUST NOT be shared.
struct CLFPublicSetup {
    orrc::Set                  orrc_set;   ///< ORRC base params
    std::vector<orrc::Point>   h_fp;       ///< L Pedersen generators for fingerprint commitment
    CLFParams                  params;     ///< Resolved CLF parameters

    bool operator==(const CLFPublicSetup& o) const {
        return orrc_set == o.orrc_set && h_fp == o.h_fp && params == o.params;
    }
    bool operator!=(const CLFPublicSetup& o) const { return !(*this == o); }
};

// ============================================================================
// OwnerState: database owner's persistent state (VF_Print §7 Phase 1)
// ============================================================================
// - Y is the master secret key (HMAC key for fingerprint generation AND the
//   PRNG seed source for deterministic ORRC θ derivation).
// - (sk_O, pk_O) is a Schnorr signing keypair making CommitEntry
//   non-repudiable (Theorem 7 in VF_Print §8).
struct OwnerState {
    std::vector<uint8_t>   Y;       ///< Master secret key (≥16 bytes recommended)
    orrc::Scalar           sk_O;    ///< Schnorr signing private key
    orrc::Point            pk_O;    ///< Schnorr signing public key

    bool operator==(const OwnerState& o) const {
        return Y == o.Y && sk_O == o.sk_O && pk_O == o.pk_O;
    }
    bool operator!=(const OwnerState& o) const { return !(*this == o); }
};

// ============================================================================
// EntryCommitment: per-(i, t) database entry commitment (VF_Print §3.2 / §7 Ph.2)
// ============================================================================
// - c, pi_star, sig are published; verified via VerCommit and Schnorr Ver.
// - s, t_mask are the deterministic ORRC seed θ = (s, t_mask) derived from
//   (Y, PK_i, t_attr). OWNER-PRIVATE; only revealed during Extract (M9) to
//   support fingerprint recovery without the original database.
// - key is the ORRC secret scalar x produced by ORRC.Commit (random per call,
//   see orrc::commit). OWNER-PRIVATE; needed by CLF.OpenFP (M7) to call
//   orrc::openldp. The Owner retrieves `key` from the EntryCommitment they
//   build in CLF.CommitEntry (M3) and passes it back to CLF.OpenFP (M7).
struct EntryCommitment {
    orrc::Commit                       c;        ///< ORRC commitment value
    orrc::ZeroKnowledgeProofCommit     pi_star;  ///< ORRC commitment proof
    orrc::Signature                    sig;      ///< Owner's Schnorr signature on c
    orrc::Scalar                       key;      ///< ORRC secret scalar x (owner-private, for M7 OpenFP)
    std::vector<uint8_t>               s;        ///< θ prefix segment (ℓ₁ bits), owner-private
    std::vector<uint8_t>               t_mask;   ///< θ perturbation segment (ℓ₂ bits), owner-private

    bool operator==(const EntryCommitment& o) const {
        return c == o.c && pi_star == o.pi_star && sig == o.sig &&
               key == o.key && s == o.s && t_mask == o.t_mask;
    }
    bool operator!=(const EntryCommitment& o) const { return !(*this == o); }
};

// ============================================================================
// FingerprintCommitment: per-SP Pedersen commitment to the fingerprint (VF_Print §3.3)
// ============================================================================
// - com_f is published; SP_c can verify proofs against it but cannot open it.
// - rho_c, f_c, id_internal are OWNER-PRIVATE. Revealed only at audit time
//   (Theorem 7: non-repudiation) via CLF.OpenFingerprintCommitment.
//   com_{f_c} = ρ_c · gen + Σ_{l=0}^{L-1} f_c[l] · h_fp[l]   (Pedersen)
struct FingerprintCommitment {
    orrc::Point    com_f;        ///< Pedersen vector commitment to f_c
    orrc::Scalar   rho_c;        ///< Pedersen blinding factor (owner-private)
    Fingerprint    f_c;         ///< 128-bit fingerprint (owner-private)
    std::string    id_internal;  ///< Internal ID assigned by owner (owner-private)

    bool operator==(const FingerprintCommitment& o) const {
        return com_f == o.com_f && rho_c == o.rho_c &&
               f_c == o.f_c && id_internal == o.id_internal;
    }
    bool operator!=(const FingerprintCommitment& o) const { return !(*this == o); }
};

// ============================================================================
// OpenFPResult: output of CLF.OpenFP (VF_Print §3.5)
// ============================================================================
// The fingerprinted database entry delivered to SP_c:
//   - hat_m: the ℓ₂-bit perturbed output (one entry of M_c(R)).
//   - vec_h, vec_y_p, pi_orrc: ORRC OpenLDP auxiliary points and proof.
//   - pi_vbe: VBE proofs (length K) — filled by M8 (ProveHiddenFP);
//     left empty by M7 (OpenFP) as a placeholder.
// SP_c verifies with CLF.VerifyFP, checking (i) ORRC OpenLDP proof, (ii) each
// VBE proof against com_{f_c}, (iii) γ/ŝ consistency. None reveal f_c.
struct OpenFPResult {
    std::vector<uint8_t>                   hat_m;     ///< ℓ₂-bit perturbed output
    std::vector<orrc::Point>               vec_h;     ///< ORRC OpenLDP aux points [h, h1, h3]
    std::vector<orrc::Point>               vec_y_p;   ///< ORRC OpenLDP aux points [y_p, y1_p, y3_p]
    orrc::ZeroKnowledgeProofOpenLDP        pi_orrc;   ///< ORRC OpenLDP main proof
    std::vector<orrc::ZeroKnowledgeProofA> pi_vbe;    ///< VBE×K proofs (filled in M8)

    bool operator==(const OpenFPResult& o) const {
        return hat_m == o.hat_m && vec_h == o.vec_h &&
               vec_y_p == o.vec_y_p && pi_orrc == o.pi_orrc &&
               pi_vbe == o.pi_vbe;
    }
    bool operator!=(const OpenFPResult& o) const { return !(*this == o); }
};

}  // namespace clf
