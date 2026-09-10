// commitscheme.cpp - Implementation of the ORRC commitment scheme.
//
// A faithful C++ port of `orrcscheme/src/commitscheme.rs` following the
// specification in `docs/ORRC_IMPLEMENTATION.md`. The hash-preimage
// assembly is preserved byte-for-byte with the Rust reference so that
// proofs produced by one implementation can be verified by the other
// (and so that the Fiat-Shamir challenges match).

#include "orrc/commitscheme.hpp"

#include <sodium.h>

#include <fstream>
#include <cstring>
#include <stdexcept>
#include <chrono>
#include <iostream>
#include <iomanip>
#include <sstream>

namespace orrc {

namespace {

// ---- File I/O helpers (32-byte chunk read/write) ---------------------

std::vector<std::array<uint8_t, 32>> read_chunks(const std::string& path) {
    std::ifstream in(path, std::ios::binary);
    if (!in) throw std::runtime_error("cannot open " + path);
    std::vector<std::array<uint8_t, 32>> out;
    std::array<uint8_t, 32> buf{};
    while (in.read(reinterpret_cast<char*>(buf.data()), 32)) {
        out.push_back(buf);
    }
    return out;
}

void write_chunks(const std::string& path,
                  const std::vector<std::array<uint8_t, 32>>& chunks) {
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    if (!out) throw std::runtime_error("cannot open " + path);
    for (const auto& c : chunks) {
        out.write(reinterpret_cast<const char*>(c.data()), 32);
    }
}

// Decode a 32-byte chunk into a Point (decompress).
Point chunk_to_point(const std::array<uint8_t, 32>& c) {
    return Point(c);
}

// Decode a 32-byte chunk into a Scalar (reduce mod order).
Scalar chunk_to_scalar(const std::array<uint8_t, 32>& c) {
    return Scalar::from_bytes_mod_order(c);
}

} // namespace

// ===========================================================================
// Equality operators
// ===========================================================================

bool Set::operator==(const Set& other) const {
    return gen == other.gen && g_ == other.g_ && f_ == other.f_ &&
           h_ == other.h_ && l1 == other.l1 && l2 == other.l2;
}

bool Commit::operator==(const Commit& other) const {
    return pk == other.pk && a1 == other.a1 && a2 == other.a2 &&
           b0 == other.b0 && b1 == other.b1;
}

bool ZeroKnowledgeProofA::operator==(const ZeroKnowledgeProofA& other) const {
    return commitment0 == other.commitment0 && commitments == other.commitments &&
           challenges == other.challenges && responses == other.responses;
}

bool ZeroKnowledgeProofB::operator==(const ZeroKnowledgeProofB& other) const {
    return commitment0 == other.commitment0 && commitments1 == other.commitments1 &&
           challenge1 == other.challenge1 && response1 == other.response1 &&
           commitments2 == other.commitments2 && challenge2 == other.challenge2 &&
           response2 == other.response2;
}

bool ZeroKnowledgeProofCommit::operator==(const ZeroKnowledgeProofCommit& other) const {
    return proofa1 == other.proofa1 && proofa2 == other.proofa2 && proofb == other.proofb;
}

bool ZeroKnowledgeProofOpen::operator==(const ZeroKnowledgeProofOpen& other) const {
    return commitments == other.commitments && response == other.response;
}

bool ZeroKnowledgeProofOpenLDP::operator==(const ZeroKnowledgeProofOpenLDP& other) const {
    return commitments0 == other.commitments0 && challenge0 == other.challenge0 &&
           response0 == other.response0 && commitments1 == other.commitments1 &&
           challenge1 == other.challenge1 && responses1 == other.responses1;
}

bool Signature::operator==(const Signature& other) const {
    return r == other.r && z == other.z;
}

// ===========================================================================
// §6.1  prove_pi_a / verify_pi_a  (2-way OR-Schnorr)
// ===========================================================================

ZeroKnowledgeProofA prove_pi_a(const Point& gen, const Point& pk,
                                const std::vector<Point>& g,
                                const std::vector<Point>& y,
                                const Scalar& sk, int trueinstance) {
    // random = rand_scalar()
    Scalar random = rand_scalar();

    std::vector<Point> com_0(2);
    std::vector<Point> vec_com(2);
    std::vector<Scalar> vec_chal(2);
    std::vector<Scalar> vec_resp(2);

    for (int i = 0; i < 2; ++i) {
        if (i != trueinstance) {
            // Simulated branch: random challenge/response, derive commitments.
            vec_chal[i] = rand_scalar();
            vec_resp[i] = rand_scalar();
            com_0[i]   = vec_resp[i] * gen - vec_chal[i] * pk;
            vec_com[i] = vec_resp[i] * g[i] - vec_chal[i] * y[i];
        } else {
            // Real branch: use the shared random nonce; fill challenge/response later.
            vec_chal[i] = Scalar::zero();
            vec_resp[i] = Scalar::zero();
            com_0[i]   = random * gen;
            vec_com[i] = random * g[trueinstance];
        }
    }

    // Global challenge = H(gen, g[0], g[1], pk, y[0], y[1],
    //                       com_0[0], com_0[1], vec_com[0], vec_com[1]).
    std::vector<std::array<uint8_t, 32>> prehash;
    prehash.push_back(gen.to_bytes());
    prehash.push_back(g[0].to_bytes());
    prehash.push_back(g[1].to_bytes());
    prehash.push_back(pk.to_bytes());
    prehash.push_back(y[0].to_bytes());
    prehash.push_back(y[1].to_bytes());
    prehash.push_back(com_0[0].to_bytes());
    prehash.push_back(com_0[1].to_bytes());
    prehash.push_back(vec_com[0].to_bytes());
    prehash.push_back(vec_com[1].to_bytes());

    Scalar chal_global = hash(prehash);

    // Real-branch challenge/response.
    Scalar sum_sim = (trueinstance == 0) ? vec_chal[1] : vec_chal[0];
    vec_chal[trueinstance] = chal_global - sum_sim;
    vec_resp[trueinstance] = random + sk * vec_chal[trueinstance];

    random.zeroize();

    return ZeroKnowledgeProofA{ std::move(com_0), std::move(vec_com),
                                  std::move(vec_chal), std::move(vec_resp) };
}

bool verify_pi_a(const Point& gen, const Point& pk,
                 const std::vector<Point>& g,
                 const std::vector<Point>& y,
                 const ZeroKnowledgeProofA& proof) {
    const auto& com_0 = proof.commitment0;
    const auto& vec_com = proof.commitments;
    const auto& vec_chal = proof.challenges;
    const auto& vec_resp = proof.responses;

    std::vector<std::array<uint8_t, 32>> prehash;
    prehash.push_back(gen.to_bytes());
    prehash.push_back(g[0].to_bytes());
    prehash.push_back(g[1].to_bytes());
    prehash.push_back(pk.to_bytes());
    prehash.push_back(y[0].to_bytes());
    prehash.push_back(y[1].to_bytes());
    prehash.push_back(com_0[0].to_bytes());
    prehash.push_back(com_0[1].to_bytes());
    prehash.push_back(vec_com[0].to_bytes());
    prehash.push_back(vec_com[1].to_bytes());

    Scalar chal_global = hash(prehash);

    if (chal_global != (vec_chal[0] + vec_chal[1])) return false;
    if (vec_resp[0] * gen != com_0[0] + vec_chal[0] * pk) return false;
    if (vec_resp[1] * gen != com_0[1] + vec_chal[1] * pk) return false;
    for (int i = 0; i < 2; ++i) {
        if (vec_resp[i] * g[i] != vec_com[i] + vec_chal[i] * y[i]) return false;
    }
    return true;
}

// ===========================================================================
// §6.2  prove_pi_b / verify_pi_b  (2-way OR-AND)
// ===========================================================================

namespace {

std::vector<std::array<uint8_t, 32>> make_prehash_pi_b(
    const Point& gen,
    const std::vector<Point>& g1, const std::vector<Point>& g2,
    const Point& pk,
    const std::vector<Point>& y1, const std::vector<Point>& y2,
    const std::vector<Point>& com_0,
    const std::vector<Point>& vec_com1,
    const std::vector<Point>& vec_com2) {
    std::vector<std::array<uint8_t, 32>> prehash;
    prehash.push_back(gen.to_bytes());
    prehash.push_back(g1[0].to_bytes());
    prehash.push_back(g1[1].to_bytes());
    prehash.push_back(g2[0].to_bytes());
    prehash.push_back(g2[1].to_bytes());
    prehash.push_back(pk.to_bytes());
    prehash.push_back(y1[0].to_bytes());
    prehash.push_back(y1[1].to_bytes());
    prehash.push_back(y2[0].to_bytes());
    prehash.push_back(y2[1].to_bytes());
    prehash.push_back(com_0[0].to_bytes());
    prehash.push_back(com_0[1].to_bytes());
    prehash.push_back(vec_com1[0].to_bytes());
    prehash.push_back(vec_com1[1].to_bytes());
    prehash.push_back(vec_com2[0].to_bytes());
    prehash.push_back(vec_com2[1].to_bytes());
    return prehash;
}

} // namespace

ZeroKnowledgeProofB prove_pi_b(const Point& gen, const Point& pk,
                                const std::vector<Point>& g1,
                                const std::vector<Point>& g2,
                                const std::vector<Point>& y1,
                                const std::vector<Point>& y2,
                                const Scalar& sk, int trueinstance) {
    std::vector<Point> com_0(2);
    std::vector<Point> vec_com1(2);
    std::vector<Point> vec_com2(2);
    Scalar chal_1, chal_2, resp_1, resp_2;

    if (trueinstance == 1) {
        // Branch 1 is real; branch 2 is simulated.
        Scalar random = rand_scalar();
        vec_com1[0] = random * g1[0];
        vec_com1[1] = random * g1[1];
        com_0[0]    = random * gen;

        chal_2 = rand_scalar();
        resp_2 = rand_scalar();
        vec_com2[0] = resp_2 * g2[0] - chal_2 * y2[0];
        vec_com2[1] = resp_2 * g2[1] - chal_2 * y2[1];
        com_0[1]    = resp_2 * gen - chal_2 * pk;

        auto prehash = make_prehash_pi_b(gen, g1, g2, pk, y1, y2,
                                        com_0, vec_com1, vec_com2);
        Scalar chal_global = hash(prehash);

        chal_1 = chal_global - chal_2;
        resp_1 = random + sk * chal_1;

        random.zeroize();
    } else {
        // Branch 2 is real; branch 1 is simulated.
        Scalar random = rand_scalar();
        vec_com2[0] = random * g2[0];
        vec_com2[1] = random * g2[1];
        com_0[1]    = random * gen;

        chal_1 = rand_scalar();
        resp_1 = rand_scalar();
        vec_com1[0] = resp_1 * g1[0] - chal_1 * y1[0];
        vec_com1[1] = resp_1 * g1[1] - chal_1 * y1[1];
        com_0[0]    = resp_1 * gen - chal_1 * pk;

        auto prehash = make_prehash_pi_b(gen, g1, g2, pk, y1, y2,
                                        com_0, vec_com1, vec_com2);
        Scalar chal_global = hash(prehash);

        chal_2 = chal_global - chal_1;
        resp_2 = random + sk * chal_2;

        random.zeroize();
    }

    return ZeroKnowledgeProofB{ std::move(com_0), std::move(vec_com1), chal_1, resp_1,
                                std::move(vec_com2), chal_2, resp_2 };
}

bool verify_pi_b(const Point& gen, const Point& pk,
                 const std::vector<Point>& g1,
                 const std::vector<Point>& g2,
                 const std::vector<Point>& y1,
                 const std::vector<Point>& y2,
                 const ZeroKnowledgeProofB& proof) {
    const auto& com_0    = proof.commitment0;
    const auto& vec_com1 = proof.commitments1;
    const Scalar& chal_1 = proof.challenge1;
    const Scalar& resp_1 = proof.response1;
    const auto& vec_com2 = proof.commitments2;
    const Scalar& chal_2 = proof.challenge2;
    const Scalar& resp_2 = proof.response2;

    auto prehash = make_prehash_pi_b(gen, g1, g2, pk, y1, y2,
                                     com_0, vec_com1, vec_com2);
    Scalar chal_global = hash(prehash);

    // Strict "full check" version (recommended by ORRC_IMPLEMENTATION.md §6.2).
    if (chal_global != (chal_1 + chal_2)) return false;
    if (resp_1 * gen != com_0[0] + chal_1 * pk) return false;
    if (resp_2 * gen != com_0[1] + chal_2 * pk) return false;
    for (int i = 0; i < 2; ++i) {
        if (resp_1 * g1[i] != vec_com1[i] + chal_1 * y1[i]) return false;
        if (resp_2 * g2[i] != vec_com2[i] + chal_2 * y2[i]) return false;
    }
    return true;
}

// ===========================================================================
// §6.3  prove_open / verify_open  (AND-DL)
// ===========================================================================

ZeroKnowledgeProofOpen prove_open(const Point& gen, const Point& g,
                                   const Point& pk, const Point& y,
                                   const Scalar& sk) {
    Scalar random = rand_scalar();
    Point com_0 = random * gen;
    Point com   = random * g;

    Scalar chal = hash({ gen.to_bytes(), g.to_bytes(), pk.to_bytes(),
                          y.to_bytes(), com_0.to_bytes(), com.to_bytes() });
    Scalar resp = random + sk * chal;
    random.zeroize();

    return ZeroKnowledgeProofOpen{ {com_0, com}, resp };
}

bool verify_open(const Point& gen, const Point& g,
                 const Point& pk, const Point& y,
                 const ZeroKnowledgeProofOpen& proof) {
    const Point& com_0 = proof.commitments[0];
    const Point& com    = proof.commitments[1];
    const Scalar& resp  = proof.response;

    Scalar chal = hash({ gen.to_bytes(), g.to_bytes(), pk.to_bytes(),
                          y.to_bytes(), com_0.to_bytes(), com.to_bytes() });

    if (resp * gen - chal * pk != com_0) return false;
    if (resp * g   - chal * y  != com)   return false;
    return true;
}

// ===========================================================================
// §6.4  prove_openldp / verify_openldp  (OR with inequality-DL)
// ===========================================================================

namespace {

std::vector<std::array<uint8_t, 32>> make_prehash_openldp(
    const Point& gen, const Point& g1, const Point& g2, const Point& g3,
    const Point& h,  const Point& h1, const Point& h3,
    const Point& pk, const Point& y1, const Point& y2, const Point& y3,
    const Point& y_p, const Point& y1_p, const Point& y3_p,
    const Point& com_00, const Point& com_01, const Point& com_02,
    const Point& r_0, const Point& r_1, const Point& r_3,
    const Point& s_0, const Point& s_1, const Point& s_3) {
    std::vector<std::array<uint8_t, 32>> prehash;
    prehash.push_back(gen.to_bytes());
    prehash.push_back(g1.to_bytes());
    prehash.push_back(g2.to_bytes());
    prehash.push_back(g3.to_bytes());
    prehash.push_back(h.to_bytes());
    prehash.push_back(h1.to_bytes());
    prehash.push_back(h3.to_bytes());
    prehash.push_back(pk.to_bytes());   // pk #1
    prehash.push_back(y1.to_bytes());   // y1 #1
    prehash.push_back(y2.to_bytes());
    prehash.push_back(pk.to_bytes());   // pk #2 (duplicated, matches Rust)
    prehash.push_back(y1.to_bytes());   // y1 #2 (duplicated, matches Rust)
    prehash.push_back(y3.to_bytes());
    prehash.push_back(y_p.to_bytes());
    prehash.push_back(y1_p.to_bytes());
    prehash.push_back(y3_p.to_bytes());
    prehash.push_back(com_00.to_bytes());
    prehash.push_back(com_01.to_bytes());
    prehash.push_back(com_02.to_bytes());
    prehash.push_back(r_0.to_bytes());
    prehash.push_back(r_1.to_bytes());
    prehash.push_back(r_3.to_bytes());
    prehash.push_back(s_0.to_bytes());
    prehash.push_back(s_1.to_bytes());
    prehash.push_back(s_3.to_bytes());
    return prehash;
}

} // namespace

OpenLDPProofResult prove_openldp(const Point& gen, const Point& pk,
                                  const Point& g1, const Point& y1,
                                  const Point& g2, const Point& y2,
                                  const Point& g3, const Point& y3,
                                  const Scalar& sk, int trueinstance) {
    // Auxiliary points: h_i = Identity - y_i.
    Point h  = Point::identity() - pk;
    Point h1 = Point::identity() - y1;
    Point h3 = Point::identity() - y3;

    OpenLDPProofResult result;
    result.vec_h = { h, h1, h3 };

    if (trueinstance == 0) {
        // ---- Path 0 (s == s-hat): standard AND-DL real branch. ----
        Scalar random_0 = rand_scalar();
        Point com_00 = random_0 * gen;
        Point com_01 = random_0 * g1;
        Point com_02 = random_0 * g2;

        // Path 1 simulation: y_p == identity, y3_p == identity, y1_p != identity.
        Point y_p  = Point::identity();
        Point y3_p = Point::identity();
        Point y1_p = rand_element();
        while (y1_p.is_identity()) y1_p = rand_element();

        Scalar chal_1 = rand_scalar();
        Scalar resp_u = rand_scalar();
        Scalar resp_v = rand_scalar();
        Point s_0 = rand_element();
        Point s_1 = rand_element();
        Point s_3 = rand_element();

        // Reverse-engineer path-1 commitments so the verification equations hold.
        Point r_0 = resp_u * gen + resp_v * h  - s_0 - chal_1 * y_p;
        Point r_1 = resp_u * g1  + resp_v * h1 - s_1 - chal_1 * y1_p;
        Point r_3 = resp_u * g3  + resp_v * h3 - s_3 - chal_1 * y3_p;

        auto prehash = make_prehash_openldp(gen, g1, g2, g3, h, h1, h3,
                                            pk, y1, y2, y3,
                                            y_p, y1_p, y3_p,
                                            com_00, com_01, com_02,
                                            r_0, r_1, r_3, s_0, s_1, s_3);
        Scalar chal = hash(prehash);
        Scalar chal_0 = chal - chal_1;
        Scalar resp_0 = random_0 + chal_0 * sk;

        random_0.zeroize();

        result.vec_y_p = { y_p, y1_p, y3_p };
        result.proof = ZeroKnowledgeProofOpenLDP{
            { com_00, com_01, com_02 }, chal_0, resp_0,
            { r_0, r_1, r_3, s_0, s_1, s_3 }, chal_1,
            { resp_u, resp_v }
        };
        return result;
    } else {
        // ---- Path 1 (s != s-hat): inequality-DL real branch. ----
        // Trick: take b = random, a = sk * b. Then
        //   a*gen + b*h = sk*b*gen + b*(id - pk) = b*pk - b*pk = 0.
        // So y_p, y1_p, y3_p are all the identity (verifier uses this to
        // recognise the real path 1).
        Scalar b = rand_scalar();
        Scalar a = sk * b;
        Point y_p  = a * gen + b * h;
        Point y1_p = a * g1  + b * h1;
        Point y3_p = a * g3  + b * h3;

        Scalar random_r = rand_scalar();
        Scalar random_s = rand_scalar();
        Point r_0 = random_r * gen;
        Point s_0 = random_s * h;
        Point r_1 = random_r * g1;
        Point s_1 = random_s * h1;
        Point r_3 = random_r * g3;
        Point s_3 = random_s * h3;

        // Path 0 simulation.
        Scalar chal_0 = rand_scalar();
        Scalar resp_0 = rand_scalar();
        Point com_00 = resp_0 * gen - chal_0 * pk;
        Point com_01 = resp_0 * g1  - chal_0 * y1;
        Point com_02 = resp_0 * g2  - chal_0 * y2;

        auto prehash = make_prehash_openldp(gen, g1, g2, g3, h, h1, h3,
                                            pk, y1, y2, y3,
                                            y_p, y1_p, y3_p,
                                            com_00, com_01, com_02,
                                            r_0, r_1, r_3, s_0, s_1, s_3);
        Scalar chal = hash(prehash);
        Scalar chal_1 = chal - chal_0;
        Scalar resp_u = random_r + chal_1 * a;
        Scalar resp_v = random_s + chal_1 * b;

        b.zeroize();
        random_r.zeroize();
        random_s.zeroize();

        result.vec_y_p = { y_p, y1_p, y3_p };
        result.proof = ZeroKnowledgeProofOpenLDP{
            { com_00, com_01, com_02 }, chal_0, resp_0,
            { r_0, r_1, r_3, s_0, s_1, s_3 }, chal_1,
            { resp_u, resp_v }
        };
        return result;
    }
}

bool verify_openldp(const Point& gen, const Point& pk,
                    const Point& g1, const Point& y1,
                    const Point& g2, const Point& y2,
                    const Point& g3, const Point& y3,
                    const Point& h,  const Point& h1, const Point& h3,
                    const Point& y_p, const Point& y1_p, const Point& y3_p,
                    const ZeroKnowledgeProofOpenLDP& proof) {
    const Point& com_00 = proof.commitments0[0];
    const Point& com_01 = proof.commitments0[1];
    const Point& com_02 = proof.commitments0[2];
    const Scalar& chal_0 = proof.challenge0;
    const Scalar& resp_0 = proof.response0;
    const Point& r_0 = proof.commitments1[0];
    const Point& r_1 = proof.commitments1[1];
    const Point& r_3 = proof.commitments1[2];
    const Point& s_0 = proof.commitments1[3];
    const Point& s_1 = proof.commitments1[4];
    const Point& s_3 = proof.commitments1[5];
    const Scalar& chal_1 = proof.challenge1;
    const Scalar& resp_u = proof.responses1[0];
    const Scalar& resp_v = proof.responses1[1];

    auto prehash = make_prehash_openldp(gen, g1, g2, g3, h, h1, h3,
                                        pk, y1, y2, y3,
                                        y_p, y1_p, y3_p,
                                        com_00, com_01, com_02,
                                        r_0, r_1, r_3, s_0, s_1, s_3);
    Scalar chal = hash(prehash);

    // Constraint that distinguishes the two OR paths' "shape":
    //   y_p == identity  AND  y1_p != identity  AND  y3_p == identity.
    if (!y_p.is_identity() || y1_p.is_identity() || !y3_p.is_identity()) return false;
    if (chal != (chal_0 + chal_1)) return false;

    // Path 0 (Schnorr) verification.
    if (com_00 != resp_0 * gen - chal_0 * pk) return false;
    if (com_01 != resp_0 * g1  - chal_0 * y1) return false;
    if (com_02 != resp_0 * g2  - chal_0 * y2) return false;

    // Path 1 (inequality-DL) verification.
    if (r_0 != resp_u * gen + resp_v * h  - s_0 - chal_1 * y_p)  return false;
    if (r_1 != resp_u * g1  + resp_v * h1 - s_1 - chal_1 * y1_p) return false;
    if (r_3 != resp_u * g3  + resp_v * h3 - s_3 - chal_1 * y3_p) return false;
    return true;
}

// ===========================================================================
// §5.1  Setup
// ===========================================================================

Set setup(std::size_t l1, std::size_t l2) {
    Set set;
    set.gen = Point::base();
    set.l1 = l1;
    set.l2 = l2;

    set.g_.assign(2, {});
    set.f_.assign(2, {});
    set.h_.assign(2, {});
    for (std::size_t i = 0; i < l1; ++i) {
        set.g_[0].push_back(rand_element());
        set.g_[1].push_back(rand_element());
    }
    for (std::size_t i = 0; i < l2; ++i) {
        set.f_[0].push_back(rand_element());
        set.f_[1].push_back(rand_element());
        set.h_[0].push_back(rand_element());
        set.h_[1].push_back(rand_element());
    }
    return set;
}

// ===========================================================================
// §5.2  Commit
// ===========================================================================

CommitResult commit(const Set& set,
                    const std::vector<uint8_t>& m,
                    const std::vector<std::vector<uint8_t>>& theta) {
    const auto& g = set.g_;
    const auto& f = set.f_;
    const auto& h = set.h_;
    std::size_t l1 = set.l1, l2 = set.l2;

    const auto& s = theta[0];
    const auto& t = theta[1];

    Scalar x = rand_scalar();
    Point y = x * set.gen;

    std::vector<Point> a1(l1), a2(l2), b0(l2), b1(l2);
    for (std::size_t i = 0; i < l1; ++i) {
        a1[i] = x * g[s[i]][i];
    }
    for (std::size_t i = 0; i < l2; ++i) {
        a2[i] = x * f[m[i]][i];
        b0[i] = x * h[t[i]][i];
        b1[i] = x * h[1 - t[i]][i];
    }

    Commit c{ y, a1, a2, b0, b1 };

    // pi_{A1}: for each a1[i], prove OR(a1[i] = x*g[0][i], a1[i] = x*g[1][i]).
    std::vector<ZeroKnowledgeProofA> proofa1;
    proofa1.reserve(l1);
    for (std::size_t i = 0; i < l1; ++i) {
        int trueinstance = 0;
        if (a1[i] == x * g[1][i]) trueinstance = 1;
        proofa1.push_back(prove_pi_a(set.gen, y,
                                       { g[0][i], g[1][i] },
                                       { a1[i],   a1[i]   },
                                       x, trueinstance));
    }

    // pi_{A2}: for each a2[i], prove OR(a2[i] = x*f[0][i], a2[i] = x*f[1][i]).
    std::vector<ZeroKnowledgeProofA> proofa2;
    proofa2.reserve(l2);
    for (std::size_t i = 0; i < l2; ++i) {
        int trueinstance = 0;
        if (a2[i] == x * f[1][i]) trueinstance = 1;
        proofa2.push_back(prove_pi_a(set.gen, y,
                                       { f[0][i], f[1][i] },
                                       { a2[i],   a2[i]   },
                                       x, trueinstance));
    }

    // pi_B: for each (b0[i], b1[i]), prove one of the two orderings.
    std::vector<ZeroKnowledgeProofB> proofb;
    proofb.reserve(l2);
    for (std::size_t i = 0; i < l2; ++i) {
        int trueinstance = 2;
        if (b0[i] == x * h[0][i] && b1[i] == x * h[1][i]) trueinstance = 1;
        proofb.push_back(prove_pi_b(set.gen, y,
                                     { h[0][i], h[1][i] },
                                     { h[1][i], h[0][i] },
                                     { b0[i],   b1[i]   },
                                     { b0[i],   b1[i]   },
                                     x, trueinstance));
    }

    return CommitResult{ x, std::move(c),
                          ZeroKnowledgeProofCommit{ std::move(proofa1),
                                                     std::move(proofa2),
                                                     std::move(proofb) } };
}

// ===========================================================================
// §5.3  VerCommit
// ===========================================================================

bool ver_commit(const Set& set, const Commit& c, const ZeroKnowledgeProofCommit& proof) {
    const auto& g = set.g_;
    const auto& f = set.f_;
    const auto& h = set.h_;
    std::size_t l1 = set.l1, l2 = set.l2;

    for (std::size_t i = 0; i < l1; ++i) {
        if (!verify_pi_a(set.gen, c.pk,
                         { g[0][i], g[1][i] },
                         { c.a1[i], c.a1[i] },
                         proof.proofa1[i])) {
            return false;
        }
    }
    for (std::size_t i = 0; i < l2; ++i) {
        if (!verify_pi_a(set.gen, c.pk,
                         { f[0][i], f[1][i] },
                         { c.a2[i], c.a2[i] },
                         proof.proofa2[i])) {
            return false;
        }
    }
    for (std::size_t i = 0; i < l2; ++i) {
        if (!verify_pi_b(set.gen, c.pk,
                         { h[0][i], h[1][i] },
                         { h[1][i], h[0][i] },
                         { c.b0[i], c.b1[i] },
                         { c.b0[i], c.b1[i] },
                         proof.proofb[i])) {
            return false;
        }
    }
    return true;
}

// ===========================================================================
// §5.4  Open
// ===========================================================================

OpenResult open(const Set& set, const Scalar& k, const Commit& c) {
    const auto& f = set.f_;
    std::size_t l2 = set.l2;
    const Scalar& x = k;

    std::vector<Point> alpha_2;
    std::vector<uint8_t> m;
    m.reserve(l2);
    alpha_2.reserve(l2);
    for (std::size_t i = 0; i < l2; ++i) {
        if (c.a2[i] == x * f[0][i]) {
            m.push_back(0);
            alpha_2.push_back(f[0][i]);
        } else if (c.a2[i] == x * f[1][i]) {
            m.push_back(1);
            alpha_2.push_back(f[1][i]);
        } else {
            throw std::runtime_error("Open: malformed commitment (a2[i] not a valid x-multiple)");
        }
    }

    Point prod_a_2     = sum_point(c.a2);
    Point prod_alpha_2 = sum_point(alpha_2);
    auto proof = prove_open(set.gen, prod_alpha_2, c.pk, prod_a_2, x);
    return OpenResult{ std::move(m), std::move(proof) };
}

// ===========================================================================
// §5.5  VerOpen
// ===========================================================================

bool ver_open(const Set& set, const Commit& c,
              const std::vector<uint8_t>& m,
              const ZeroKnowledgeProofOpen& proof) {
    const auto& f = set.f_;
    std::size_t l2 = set.l2;

    if (m.size() != l2) return false;

    std::vector<Point> alpha_2;
    alpha_2.reserve(l2);
    for (std::size_t i = 0; i < l2; ++i) {
        alpha_2.push_back(f[m[i]][i]);
    }
    Point prod_a_2     = sum_point(c.a2);
    Point prod_alpha_2 = sum_point(alpha_2);
    return verify_open(set.gen, prod_alpha_2, c.pk, prod_a_2, proof);
}

// ===========================================================================
// §5.6  OpenLDP
// ===========================================================================

OpenLDPResult openldp(const Set& set, const Scalar& k, const Commit& c,
                       const std::vector<std::vector<uint8_t>>& hat_theta) {
    const auto& g = set.g_;
    const auto& f = set.f_;
    const auto& h = set.h_;
    std::size_t l1 = set.l1, l2 = set.l2;
    const Scalar& x = k;
    const auto& hat_s = hat_theta[0];
    const auto& hat_t = hat_theta[1];

    Point prod_a_1     = Point::identity();
    Point prod_alpha_1 = Point::identity();
    Point prod_a_2     = Point::identity();
    Point prod_alpha_2 = Point::identity();
    Point prod_beta    = Point::identity();
    Point prod_gamma   = Point::identity();
    std::vector<uint8_t> hat_m;
    int trueinstance = 0;

    // Aggregate A1 and alpha1 (always needed for both paths).
    for (std::size_t i = 0; i < l1; ++i) {
        prod_a_1     = prod_a_1 + c.a1[i];
        prod_alpha_1 = prod_alpha_1 + g[hat_s[i]][i];
    }

    if (prod_a_1 == x * prod_alpha_1) {
        // Path 0: s == s-hat  =>  hat_m = m.
        trueinstance = 0;
        for (std::size_t i = 0; i < l2; ++i) {
            prod_a_2 = prod_a_2 + c.a2[i];
            if (c.a2[i] == x * f[0][i]) {
                hat_m.push_back(0);
                prod_alpha_2 = prod_alpha_2 + f[0][i];
                prod_beta    = prod_beta    + c.b0[i];
            } else if (c.a2[i] == x * f[1][i]) {
                hat_m.push_back(1);
                prod_alpha_2 = prod_alpha_2 + f[1][i];
                prod_beta    = prod_beta    + c.b1[i];
            }
            if (hat_t[i] == 0) prod_gamma = prod_gamma + h[0][i];
            else               prod_gamma = prod_gamma + h[1][i];
        }
    } else {
        // Path 1: s != s-hat  =>  hat_m = t XOR hat_t.
        trueinstance = 1;
        for (std::size_t i = 0; i < l2; ++i) {
            prod_a_2 = prod_a_2 + c.a2[i];
            if (hat_t[i] == 0) {
                prod_gamma = prod_gamma + h[0][i];
                if (c.b0[i] == x * h[0][i]) {  // t[i] = 0
                    hat_m.push_back(0);
                    prod_alpha_2 = prod_alpha_2 + f[0][i];
                    prod_beta    = prod_beta    + c.b0[i];
                } else {                        // t[i] = 1
                    hat_m.push_back(1);
                    prod_alpha_2 = prod_alpha_2 + f[1][i];
                    prod_beta    = prod_beta    + c.b1[i];
                }
            } else {  // hat_t[i] == 1
                prod_gamma = prod_gamma + h[1][i];
                if (c.b0[i] == x * h[0][i]) {  // t[i] = 0
                    hat_m.push_back(1);
                    prod_alpha_2 = prod_alpha_2 + f[1][i];
                    prod_beta    = prod_beta    + c.b1[i];
                } else {                        // t[i] = 1
                    hat_m.push_back(0);
                    prod_alpha_2 = prod_alpha_2 + f[0][i];
                    prod_beta    = prod_beta    + c.b0[i];
                }
            }
        }
    }

    auto resp = prove_openldp(set.gen, c.pk,
                              prod_alpha_1, prod_a_1,
                              prod_alpha_2, prod_a_2,
                              prod_gamma,   prod_beta,
                              x, trueinstance);
    return OpenLDPResult{ std::move(hat_m), std::move(resp.vec_h),
                           std::move(resp.vec_y_p), std::move(resp.proof) };
}

// ===========================================================================
// §5.7  VerOpenLDP
// ===========================================================================

bool ver_openldp(const Set& set, const Commit& c,
                 const std::vector<uint8_t>& hat_m,
                 const std::vector<Point>& vec_h,
                 const std::vector<Point>& vec_y_p,
                 const ZeroKnowledgeProofOpenLDP& proof,
                 const std::vector<std::vector<uint8_t>>& hat_theta) {
    const auto& g = set.g_;
    const auto& f = set.f_;
    const auto& h = set.h_;
    std::size_t l1 = set.l1, l2 = set.l2;
    const auto& hat_s = hat_theta[0];
    const auto& hat_t = hat_theta[1];

    if (hat_m.size() != l2) return false;

    Point prod_a_1     = Point::identity();
    Point prod_alpha_1 = Point::identity();
    for (std::size_t i = 0; i < l1; ++i) {
        prod_a_1     = prod_a_1 + c.a1[i];
        prod_alpha_1 = prod_alpha_1 + g[hat_s[i]][i];
    }

    Point prod_a_2     = Point::identity();
    Point prod_alpha_2 = Point::identity();
    Point prod_beta    = Point::identity();
    Point prod_gamma   = Point::identity();
    for (std::size_t i = 0; i < l2; ++i) {
        prod_a_2     = prod_a_2 + c.a2[i];
        prod_alpha_2 = prod_alpha_2 + f[hat_m[i]][i];
        if (hat_m[i] == 0) prod_beta = prod_beta + c.b0[i];
        else               prod_beta = prod_beta + c.b1[i];
        prod_gamma = prod_gamma + h[hat_t[i]][i];
    }

    return verify_openldp(set.gen, c.pk,
                          prod_alpha_1, prod_a_1,
                          prod_alpha_2, prod_a_2,
                          prod_gamma,   prod_beta,
                          vec_h[0], vec_h[1], vec_h[2],
                          vec_y_p[0], vec_y_p[1], vec_y_p[2],
                          proof);
}

// ===========================================================================
// §5.8 / §5.9 / §5.10  Gen / Sign / Ver  (Schnorr signature)
// ===========================================================================

GenResult gen(const Point& g) {
    Scalar sk = rand_scalar();
    Point pk = sk * g;
    return GenResult{ sk, pk };
}

Signature sign(const Commit& c, const Point& g, const Point& pubk, const Scalar& secretk) {
    Scalar rand = rand_scalar();
    Point r_ = rand * g;

    std::vector<std::array<uint8_t, 32>> prehash;
    prehash.push_back(g.to_bytes());
    prehash.push_back(pubk.to_bytes());
    prehash.push_back(r_.to_bytes());
    prehash.push_back(c.pk.to_bytes());
    for (const auto& p : c.a1) prehash.push_back(p.to_bytes());
    for (const auto& p : c.a2) prehash.push_back(p.to_bytes());
    for (const auto& p : c.b0) prehash.push_back(p.to_bytes());
    for (const auto& p : c.b1) prehash.push_back(p.to_bytes());

    Scalar chal = hash(prehash);
    Scalar z_ = rand + chal * secretk;
    rand.zeroize();
    return Signature{ r_, z_ };
}

bool ver(const Commit& c, const Point& g, const Point& pubk, const Signature& s) {
    const Point& r_ = s.r;
    const Scalar& z_ = s.z;

    std::vector<std::array<uint8_t, 32>> prehash;
    prehash.push_back(g.to_bytes());
    prehash.push_back(pubk.to_bytes());
    prehash.push_back(r_.to_bytes());
    prehash.push_back(c.pk.to_bytes());
    for (const auto& p : c.a1) prehash.push_back(p.to_bytes());
    for (const auto& p : c.a2) prehash.push_back(p.to_bytes());
    for (const auto& p : c.b0) prehash.push_back(p.to_bytes());
    for (const auto& p : c.b1) prehash.push_back(p.to_bytes());

    Scalar chal = hash(prehash);
    return r_ == z_ * g - chal * pubk;
}

// ===========================================================================
// Serialization
// ===========================================================================

void writesetup(const Set& set, const std::string& path) {
    std::vector<std::array<uint8_t, 32>> chunks;
    chunks.push_back(set.gen.to_bytes());
    for (std::size_t b = 0; b < 2; ++b)
        for (std::size_t j = 0; j < set.l1; ++j)
            chunks.push_back(set.g_[b][j].to_bytes());
    for (std::size_t b = 0; b < 2; ++b)
        for (std::size_t j = 0; j < set.l2; ++j)
            chunks.push_back(set.f_[b][j].to_bytes());
    for (std::size_t b = 0; b < 2; ++b)
        for (std::size_t j = 0; j < set.l2; ++j)
            chunks.push_back(set.h_[b][j].to_bytes());
    chunks.push_back(usize_to_u8_array(set.l1));
    chunks.push_back(usize_to_u8_array(set.l2));
    write_chunks(path, chunks);
}

Set exportsetup(const std::string& path) {
    auto p = read_chunks(path);
    std::size_t l = p.size();
    std::size_t l1 = u8_array_to_usize(p[l - 2]);
    std::size_t l2 = u8_array_to_usize(p[l - 1]);

    Set set;
    set.l1 = l1;
    set.l2 = l2;
    set.gen = chunk_to_point(p[0]);

    std::size_t compt = 1;
    set.g_.assign(2, {});
    set.f_.assign(2, {});
    set.h_.assign(2, {});
    for (std::size_t j = 0; j < l1; ++j) set.g_[0].push_back(chunk_to_point(p[compt + j]));
    compt += l1;
    for (std::size_t j = 0; j < l1; ++j) set.g_[1].push_back(chunk_to_point(p[compt + j]));
    compt += l1;
    for (std::size_t j = 0; j < l2; ++j) set.f_[0].push_back(chunk_to_point(p[compt + j]));
    compt += l2;
    for (std::size_t j = 0; j < l2; ++j) set.f_[1].push_back(chunk_to_point(p[compt + j]));
    compt += l2;
    for (std::size_t j = 0; j < l2; ++j) set.h_[0].push_back(chunk_to_point(p[compt + j]));
    compt += l2;
    for (std::size_t j = 0; j < l2; ++j) set.h_[1].push_back(chunk_to_point(p[compt + j]));
    return set;
}

void writecommit(const Commit& c, const std::string& path) {
    std::vector<std::array<uint8_t, 32>> chunks;
    chunks.push_back(c.pk.to_bytes());
    for (const auto& p : c.a1) chunks.push_back(p.to_bytes());
    for (const auto& p : c.a2) chunks.push_back(p.to_bytes());
    for (const auto& p : c.b0) chunks.push_back(p.to_bytes());
    for (const auto& p : c.b1) chunks.push_back(p.to_bytes());
    write_chunks(path, chunks);
}

Commit exportcommit(const std::string& path, std::size_t l1, std::size_t l2) {
    auto p = read_chunks(path);
    Commit c;
    c.pk = chunk_to_point(p[0]);
    std::size_t compt = 1;
    for (std::size_t i = 0; i < l1; ++i) c.a1.push_back(chunk_to_point(p[compt + i]));
    compt += l1;
    for (std::size_t i = 0; i < l2; ++i) c.a2.push_back(chunk_to_point(p[compt + i]));
    compt += l2;
    for (std::size_t i = 0; i < l2; ++i) c.b0.push_back(chunk_to_point(p[compt + i]));
    compt += l2;
    for (std::size_t i = 0; i < l2; ++i) c.b1.push_back(chunk_to_point(p[compt + i]));
    return c;
}

namespace {

std::vector<std::array<uint8_t, 32>> proof_a_to_chunks(const ZeroKnowledgeProofA& p) {
    std::vector<std::array<uint8_t, 32>> chunks;
    for (int j = 0; j < 2; ++j) chunks.push_back(p.commitment0[j].to_bytes());
    for (int j = 0; j < 2; ++j) chunks.push_back(p.commitments[j].to_bytes());
    for (int j = 0; j < 2; ++j) chunks.push_back(p.challenges[j].to_bytes());
    for (int j = 0; j < 2; ++j) chunks.push_back(p.responses[j].to_bytes());
    return chunks;
}

ZeroKnowledgeProofA chunks_to_proof_a(std::size_t& compt, const std::vector<std::array<uint8_t, 32>>& p) {
    ZeroKnowledgeProofA out;
    out.commitment0.push_back(chunk_to_point(p[compt]));     out.commitment0.push_back(chunk_to_point(p[compt + 1])); compt += 2;
    out.commitments.push_back(chunk_to_point(p[compt]));       out.commitments.push_back(chunk_to_point(p[compt + 1])); compt += 2;
    out.challenges.push_back(chunk_to_scalar(p[compt]));       out.challenges.push_back(chunk_to_scalar(p[compt + 1])); compt += 2;
    out.responses.push_back(chunk_to_scalar(p[compt]));        out.responses.push_back(chunk_to_scalar(p[compt + 1])); compt += 2;
    return out;
}

} // namespace

void writeproofcommit(const ZeroKnowledgeProofCommit& p,
                      std::size_t l1, std::size_t l2, const std::string& path) {
    std::vector<std::array<uint8_t, 32>> chunks;
    for (std::size_t i = 0; i < l1; ++i) {
        auto c = proof_a_to_chunks(p.proofa1[i]);
        chunks.insert(chunks.end(), c.begin(), c.end());
    }
    for (std::size_t i = 0; i < l2; ++i) {
        auto c = proof_a_to_chunks(p.proofa2[i]);
        chunks.insert(chunks.end(), c.begin(), c.end());
    }
    for (std::size_t i = 0; i < l2; ++i) {
        const auto& b = p.proofb[i];
        for (int j = 0; j < 2; ++j) chunks.push_back(b.commitment0[j].to_bytes());
        for (int j = 0; j < 2; ++j) chunks.push_back(b.commitments1[j].to_bytes());
        chunks.push_back(b.challenge1.to_bytes());
        chunks.push_back(b.response1.to_bytes());
        for (int j = 0; j < 2; ++j) chunks.push_back(b.commitments2[j].to_bytes());
        chunks.push_back(b.challenge2.to_bytes());
        chunks.push_back(b.response2.to_bytes());
    }
    write_chunks(path, chunks);
}

ZeroKnowledgeProofCommit exportproofcommit(std::size_t l1, std::size_t l2, const std::string& path) {
    auto p = read_chunks(path);
    std::size_t compt = 0;
    ZeroKnowledgeProofCommit out;
    for (std::size_t i = 0; i < l1; ++i)
        out.proofa1.push_back(chunks_to_proof_a(compt, p));
    for (std::size_t i = 0; i < l2; ++i)
        out.proofa2.push_back(chunks_to_proof_a(compt, p));
    for (std::size_t i = 0; i < l2; ++i) {
        ZeroKnowledgeProofB b;
        b.commitment0.push_back(chunk_to_point(p[compt]));     b.commitment0.push_back(chunk_to_point(p[compt + 1])); compt += 2;
        b.commitments1.push_back(chunk_to_point(p[compt]));    b.commitments1.push_back(chunk_to_point(p[compt + 1])); compt += 2;
        b.challenge1 = chunk_to_scalar(p[compt]);               b.response1 = chunk_to_scalar(p[compt + 1]); compt += 2;
        b.commitments2.push_back(chunk_to_point(p[compt]));    b.commitments2.push_back(chunk_to_point(p[compt + 1])); compt += 2;
        b.challenge2 = chunk_to_scalar(p[compt]);               b.response2 = chunk_to_scalar(p[compt + 1]); compt += 2;
        out.proofb.push_back(std::move(b));
    }
    return out;
}

void writeproofopen(const ZeroKnowledgeProofOpen& p, const std::string& path) {
    std::vector<std::array<uint8_t, 32>> chunks;
    for (const auto& pt : p.commitments) chunks.push_back(pt.to_bytes());
    chunks.push_back(p.response.to_bytes());
    write_chunks(path, chunks);
}

ZeroKnowledgeProofOpen exportproofopen(const std::string& path) {
    auto p = read_chunks(path);
    ZeroKnowledgeProofOpen out;
    out.commitments.push_back(chunk_to_point(p[0]));
    out.commitments.push_back(chunk_to_point(p[1]));
    out.response = chunk_to_scalar(p[2]);
    return out;
}

void writeproofopenldp(const ZeroKnowledgeProofOpenLDP& p, const std::string& path) {
    std::vector<std::array<uint8_t, 32>> chunks;
    for (const auto& pt : p.commitments0) chunks.push_back(pt.to_bytes());
    chunks.push_back(p.challenge0.to_bytes());
    chunks.push_back(p.response0.to_bytes());
    for (const auto& pt : p.commitments1) chunks.push_back(pt.to_bytes());
    chunks.push_back(p.challenge1.to_bytes());
    for (const auto& s : p.responses1) chunks.push_back(s.to_bytes());
    write_chunks(path, chunks);
}

ZeroKnowledgeProofOpenLDP exportproofopenldp(const std::string& path) {
    auto p = read_chunks(path);
    std::size_t compt = 0;
    ZeroKnowledgeProofOpenLDP out;
    for (int j = 0; j < 3; ++j) out.commitments0.push_back(chunk_to_point(p[compt + j]));
    compt += 3;
    out.challenge0 = chunk_to_scalar(p[compt]); compt += 1;
    out.response0  = chunk_to_scalar(p[compt]); compt += 1;
    for (int j = 0; j < 6; ++j) out.commitments1.push_back(chunk_to_point(p[compt + j]));
    compt += 6;
    out.challenge1 = chunk_to_scalar(p[compt]); compt += 1;
    for (int j = 0; j < 2; ++j) { out.responses1.push_back(chunk_to_scalar(p[compt + j])); }
    compt += 2;
    return out;
}

// ===========================================================================
// Benchmark helper (mirrors Rust `measure_time`)
// ===========================================================================

namespace {

double ms_from_ns(long long ns) {
    return static_cast<double>(ns) / 1.0e6;
}

} // namespace

void measure_time(int iter, std::size_t l1, std::size_t l2) {
    using clock = std::chrono::steady_clock;
    long long t_setup = 0, t_commit = 0, t_ver_commit = 0;
    long long t_open = 0, t_ver_open = 0;
    long long t_openldp = 0, t_ver_openldp = 0;
    long long t_gen = 0, t_sig = 0, t_ver_sig = 0;
    std::size_t setsize = 0, comsize = 0, pcomsize = 0, popensize = 0, popenldpsize = 0;

    Point base = Point::base();

    for (int i = 0; i < iter; ++i) {
        auto s0 = clock::now();
        Set set = setup(l1, l2);
        t_setup += std::chrono::duration_cast<std::chrono::nanoseconds>(clock::now() - s0).count();

        writesetup(set, "setup.txt");
        Set newset = exportsetup("setup.txt");
        if (newset != set) throw std::runtime_error("setup round-trip mismatch");
        std::ifstream in("setup.txt", std::ios::binary | std::ios::ate);
        setsize += static_cast<std::size_t>(in.tellg());
        in.close();

        std::vector<std::vector<uint8_t>> theta = { rand_bitstring(l1), rand_bitstring(l2) };
        std::vector<uint8_t> m = rand_bitstring(l2);

        auto s1 = clock::now();
        CommitResult cr = commit(set, m, theta);
        t_commit += std::chrono::duration_cast<std::chrono::nanoseconds>(clock::now() - s1).count();

        writecommit(cr.c, "commitment.txt");
        Commit newc = exportcommit("commitment.txt", l1, l2);
        if (newc != cr.c) throw std::runtime_error("commitment round-trip mismatch");
        in.open("commitment.txt", std::ios::binary | std::ios::ate);
        comsize += static_cast<std::size_t>(in.tellg());
        in.close();

        writeproofcommit(cr.proof, l1, l2, "proofcommitment.txt");
        auto npc = exportproofcommit(l1, l2, "proofcommitment.txt");
        if (npc != cr.proof) throw std::runtime_error("proof-commit round-trip mismatch");
        in.open("proofcommitment.txt", std::ios::binary | std::ios::ate);
        pcomsize += static_cast<std::size_t>(in.tellg());
        in.close();

        auto s2 = clock::now();
        bool b_comm = ver_commit(set, cr.c, cr.proof);
        t_ver_commit += std::chrono::duration_cast<std::chrono::nanoseconds>(clock::now() - s2).count();
        if (!b_comm) throw std::runtime_error("Ver_Commit failed");

        auto s3 = clock::now();
        OpenResult op = open(set, cr.k, cr.c);
        t_open += std::chrono::duration_cast<std::chrono::nanoseconds>(clock::now() - s3).count();

        writeproofopen(op.proof, "proofopening.txt");
        auto npo = exportproofopen("proofopening.txt");
        if (npo != op.proof) throw std::runtime_error("proof-open round-trip mismatch");
        in.open("proofopening.txt", std::ios::binary | std::ios::ate);
        popensize += static_cast<std::size_t>(in.tellg());
        in.close();

        auto s4 = clock::now();
        bool b_open = ver_open(set, cr.c, m, op.proof);
        t_ver_open += std::chrono::duration_cast<std::chrono::nanoseconds>(clock::now() - s4).count();
        if (m != op.m) throw std::runtime_error("opened message != original");
        if (!b_open) throw std::runtime_error("Ver_Open failed");

        std::vector<std::vector<uint8_t>> hat_theta = { rand_bitstring(l1), rand_bitstring(l2) };
        auto s5 = clock::now();
        OpenLDPResult ldp = openldp(set, cr.k, cr.c, hat_theta);
        t_openldp += std::chrono::duration_cast<std::chrono::nanoseconds>(clock::now() - s5).count();

        writeproofopenldp(ldp.proof, "proofopeningldp.txt");
        auto npl = exportproofopenldp("proofopeningldp.txt");
        if (npl != ldp.proof) throw std::runtime_error("proof-openldp round-trip mismatch");
        in.open("proofopeningldp.txt", std::ios::binary | std::ios::ate);
        popenldpsize += static_cast<std::size_t>(in.tellg());
        in.close();

        auto s6 = clock::now();
        bool b_openldp = ver_openldp(set, cr.c, ldp.hat_m, ldp.vec_h, ldp.vec_y_p,
                                      ldp.proof, hat_theta);
        t_ver_openldp += std::chrono::duration_cast<std::chrono::nanoseconds>(clock::now() - s6).count();
        if (!b_openldp) throw std::runtime_error("Ver_OpenLDP failed");

        auto s7 = clock::now();
        GenResult gr = gen(base);
        t_gen += std::chrono::duration_cast<std::chrono::nanoseconds>(clock::now() - s7).count();

        auto s8 = clock::now();
        Signature sig = sign(cr.c, base, gr.pk, gr.sk);
        t_sig += std::chrono::duration_cast<std::chrono::nanoseconds>(clock::now() - s8).count();

        auto s9 = clock::now();
        bool b_sig = ver(cr.c, base, gr.pk, sig);
        t_ver_sig += std::chrono::duration_cast<std::chrono::nanoseconds>(clock::now() - s9).count();
        if (!b_sig) throw std::runtime_error("Ver (signature) failed");
    }

    std::cout << "Average running time over " << iter
              << " iterations with l1 = " << l1 << " and l2 = " << l2 << ":\n";
    std::cout << "LDP Commitment scheme:\n";
    std::cout << "Setup:       " << ms_from_ns(t_setup / iter) << " ms\n";
    std::cout << "Commit:      " << ms_from_ns(t_commit / iter) << " ms\n";
    std::cout << "Ver_Commit:  " << ms_from_ns(t_ver_commit / iter) << " ms\n";
    std::cout << "Open:        " << ms_from_ns(t_open / iter) << " ms\n";
    std::cout << "Ver_Open:    " << ms_from_ns(t_ver_open / iter) << " ms\n";
    std::cout << "OpenLDP:     " << ms_from_ns(t_openldp / iter) << " ms\n";
    std::cout << "Ver_OpenLDP: " << ms_from_ns(t_ver_openldp / iter) << " ms\n";
    std::cout << "Size of setup:                       " << (setsize / iter) << " bytes\n";
    std::cout << "Size of commitment:                  " << (comsize / iter) << " bytes\n";
    std::cout << "Size of proof of commitment:         " << (pcomsize / iter) << " bytes\n";
    std::cout << "Size of proof of opening:            " << (popensize / iter) << " bytes\n";
    std::cout << "Size of proof of opening with ldp:   " << (popenldpsize / iter) << " bytes\n";
    std::cout << "Schnorr signature of commitment:\n";
    std::cout << "Gen:   " << ms_from_ns(t_gen / iter) << " ms\n";
    std::cout << "Sign:  " << ms_from_ns(t_sig / iter) << " ms\n";
    std::cout << "Ver:   " << ms_from_ns(t_ver_sig / iter) << " ms\n";
}

} // namespace orrc
