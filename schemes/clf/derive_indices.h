#pragma once
/**
 * derive_indices.h — CLF.DeriveIndices (VF_Print §3.4): public fingerprint
 * bit-index derivation.
 *
 *   for k in 0..K-1:
 *       seed_k = HMAC_SHA256(key=Y, msg = uint64_be(PK_i) || uint16_be(t_attr)
 *                                    || uint8(k) || "INDEX")
 *       u3_k   = uint32_be(seed_k[0..4))            // first 4 bytes, big-endian
 *       l_k    = u3_k mod L
 *
 * The Owner publishes {l_k} to SP_c, who uses them to verify VBE proofs (M6/M8)
 * and to interpret hat_m's K bits as f_c[l_k] fragments (M7 OpenFP). Without Y,
 * SP_c cannot re-run the HMAC and so cannot pre-select which positions to scrub
 * to defeat the fingerprint. The derivation is deterministic, so any third
 * party with Y can reproduce {l_k} and audit the OpenFP transcript.
 *
 * Domain separation: the trailing "INDEX" tag keeps this HMAC distinct from
 * M3's "ORRC_SEED" (commit θ) and M7's "SHAT" (openfp ŝ). Tagged suffixes
 * (rather than prefixes) avoid ambiguity with the `pk_i || t_attr || k`
 * fixed-width encoding — VF_Print §5.1 recommends domain-separated HMAC for
 * every distinct derivation.
 *
 * M5 scope: derive_indices only. Depends on OpenSSL (HMAC-SHA256, already a
 * project dep). No M0–M4 / M6+ usage.
 */

#include <cstdint>
#include <vector>

namespace clf {

/// Derive K public fingerprint bit-indices {l_k}_{k=0..K-1} from (Y, PK_i,
/// t_attr). Each l_k ∈ [0, L-1]. The output is deterministic in (Y, PK_i,
/// t_attr, K, L), so the Owner and any verifier with Y see the same indices.
///
/// Throws std::invalid_argument if:
///   - Y is empty
///   - K < 1
///   - L < 1
///   - K > 255 (k must fit in a single byte per the encoding above)
std::vector<int> derive_indices(const std::vector<uint8_t>& Y,
                                  uint64_t pk_i, uint16_t t_attr,
                                  int K, int L);

}  // namespace clf
