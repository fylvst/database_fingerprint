#include "open_fp.h"

#include "commit_entry.h"
#include "commit_fingerprint.h"
#include "derive_indices.h"
#include "ndss/crypto/crypto_utils.h"

#include <algorithm>
#include <stdexcept>

namespace clf {
namespace {

constexpr char SHAT_TAG[] = "SHAT";

void append_be64(std::vector<uint8_t>& out, uint64_t value) {
    for (int shift = 56; shift >= 0; shift -= 8)
        out.push_back(static_cast<uint8_t>(value >> shift));
}

void append_be16(std::vector<uint8_t>& out, uint16_t value) {
    out.push_back(static_cast<uint8_t>(value >> 8));
    out.push_back(static_cast<uint8_t>(value));
}

bool bits(const std::vector<uint8_t>& value, std::size_t size) {
    return value.size() == size &&
           std::all_of(value.begin(), value.end(), [](uint8_t bit) { return bit <= 1; });
}

}  // namespace

std::vector<uint8_t> derive_s_hat(const CLFParams& params,
                                  const std::vector<uint8_t>& Y,
                                  uint64_t pk_i, uint16_t t_attr) {
    if (Y.empty())
        throw std::invalid_argument("clf::derive_s_hat: Y must be non-empty");
    if (params.ell1 == 0 || params.ell1 > 256)
        throw std::invalid_argument("clf::derive_s_hat: ell1 must be in [1, 256]");

    std::vector<uint8_t> message;
    message.reserve(8 + 2 + sizeof(SHAT_TAG) - 1);
    append_be64(message, pk_i);
    append_be16(message, t_attr);
    message.insert(message.end(), SHAT_TAG, SHAT_TAG + sizeof(SHAT_TAG) - 1);
    const auto digest = crypto::hmac_sha256(Y, message);

    std::vector<uint8_t> result(params.ell1);
    for (std::size_t i = 0; i < result.size(); ++i)
        result[i] = static_cast<uint8_t>((digest[i / 8] >> (i % 8)) & 1);
    return result;
}

OpenFPArtifacts open_fp(const CLFPublicSetup& pp,
                        const std::vector<uint8_t>& Y,
                        const orrc::Point& owner_pk,
                        const EntryCommitment& entry,
                        const FingerprintCommitment& fingerprint,
                        const HiddenFPContext& context) {
    if (Y.empty()) throw std::invalid_argument("clf::open_fp: Y must be non-empty");
    if (pp.params.L != Fingerprint::LENGTH_BITS || pp.params.K < 1 ||
        pp.params.ell2 != static_cast<std::size_t>(pp.params.K) ||
        pp.orrc_set.l1 != pp.params.ell1 || pp.orrc_set.l2 != pp.params.ell2)
        throw std::invalid_argument("clf::open_fp: inconsistent public parameters");
    if (!bits(entry.s, pp.params.ell1) || !bits(entry.t_mask, pp.params.ell2))
        throw std::invalid_argument("clf::open_fp: malformed private entry state");

    const auto theta = derive_theta(pp.params, Y, context.primary_key, context.attribute);
    if (entry.s != theta.first || entry.t_mask != theta.second)
        throw std::invalid_argument("clf::open_fp: entry does not match Y or context");
    if (entry.key.is_zero() || entry.key * pp.orrc_set.gen != entry.c.pk)
        throw std::invalid_argument("clf::open_fp: entry key does not open commitment");
    if (!verify_entry(pp, owner_pk, entry))
        throw std::invalid_argument("clf::open_fp: invalid commitment or owner signature");
    if (!open_fingerprint_commitment(pp, fingerprint.com_f,
                                     fingerprint.f_c, fingerprint.rho_c))
        throw std::invalid_argument("clf::open_fp: invalid fingerprint commitment opening");

    const auto s_hat = derive_s_hat(pp.params, Y, context.primary_key, context.attribute);
    const auto indices = derive_indices(Y, context.primary_key, context.attribute,
                                        pp.params.K, pp.params.L);
    std::vector<uint8_t> t_hat;
    t_hat.reserve(indices.size());
    for (int index : indices) t_hat.push_back(fingerprint.f_c.get_bit(index));

    const std::vector<std::vector<uint8_t>> hat_theta{s_hat, t_hat};
    const auto opened = orrc::openldp(pp.orrc_set, entry.key, entry.c, hat_theta);
    if (!orrc::ver_openldp(pp.orrc_set, entry.c, opened.hat_m, opened.vec_h,
                           opened.vec_y_p, opened.proof, hat_theta))
        throw std::runtime_error("clf::open_fp: ORRC self-check failed");

    HiddenFPStatement statement;
    statement.context = context;
    statement.pp = pp;
    statement.owner_pk = owner_pk;
    statement.c = entry.c;
    statement.pi_star = entry.pi_star;
    statement.signature = entry.sig;
    statement.com_f = fingerprint.com_f;
    statement.m_hat = opened.hat_m;
    statement.indices = indices;

    HiddenFPWitness witness;
    witness.x = entry.key;
    witness.rho = fingerprint.rho_c;
    witness.fingerprint = fingerprint.f_c;
    witness.s_hat = s_hat;

    OpenFPArtifacts result;
    result.statement = std::move(statement);
    result.proof = prove_hidden_fp_v1(result.statement, witness);
    result.release = {result.statement.context, hidden_fp_statement_digest(result.statement)};
    return result;
}

}  // namespace clf
