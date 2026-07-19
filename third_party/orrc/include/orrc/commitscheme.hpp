// commitscheme.hpp - ORRC (Optimized Randomized Response Commitment) scheme.
//
// A faithful C++ port of the Rust reference implementation in
// `orrcscheme/src/commitscheme.rs`, following the language-agnostic
// specification in `docs/ORRC_IMPLEMENTATION.md`. The scheme provides:
//
//   Setup, Commit, VerCommit, Open, VerOpen, OpenLDP, VerOpenLDP
//   Gen, Sign, Ver  (Schnorr signature on a commitment)
//
// All algorithms are non-interactive (Fiat-Shamir) and run on the
// Ristretto255 prime-order group via libsodium.
//
// Notation (matches ORRC_IMPLEMENTATION.md §3.1): we use additive group
// notation throughout, so `x * P` is scalar multiplication, `P + Q` is
// group addition, and `Identity()` is the group identity (point at
// infinity, encoded as 32 zero bytes).

#ifndef ORRC_COMMITSCHEME_HPP
#define ORRC_COMMITSCHEME_HPP

#include "orrc/scalar.hpp"
#include "orrc/point.hpp"
#include "orrc/crypto.hpp"

#include <cstdint>
#include <vector>
#include <string>

namespace orrc {

// ---------------------------------------------------------------------------
// §4.1  Set (public parameters, output of Setup)
// ---------------------------------------------------------------------------
struct Set {
    Point gen;                           // global base point g (Ristretto255 base)
    std::vector<std::vector<Point>> g_;  // shape [2][l1]: g_[b][i]
    std::vector<std::vector<Point>> f_;  // shape [2][l2]: f_[b][i]
    std::vector<std::vector<Point>> h_;  // shape [2][l2]: h_[b][i]
    std::size_t l1 = 0;                  // bit-length of s
    std::size_t l2 = 0;                  // bit-length of m and t

    bool operator==(const Set& other) const;
    bool operator!=(const Set& other) const { return !(*this == other); }
};

// ---------------------------------------------------------------------------
// §4.2  Commit (commitment value)
// ---------------------------------------------------------------------------
struct Commit {
    Point pk;                            // public key  pk = x * gen
    std::vector<Point> a1;               // length l1: commitments to s
    std::vector<Point> a2;               // length l2: commitments to m
    std::vector<Point> b0;               // length l2: commitments to t
    std::vector<Point> b1;               // length l2: commitments to 1-t

    bool operator==(const Commit& other) const;
    bool operator!=(const Commit& other) const { return !(*this == other); }
};

// ---------------------------------------------------------------------------
// §4.3  ZeroKnowledgeProofA  (pi_A: 2-way OR-Schnorr)
// ---------------------------------------------------------------------------
struct ZeroKnowledgeProofA {
    std::vector<Point> commitment0;      // [R_0^pk, R_1^pk]
    std::vector<Point> commitments;      // [R_0, R_1]  (on g[i])
    std::vector<Scalar> challenges;      // [c_0, c_1], sum = c_global
    std::vector<Scalar> responses;       // [z_0, z_1]

    bool operator==(const ZeroKnowledgeProofA& other) const;
    bool operator!=(const ZeroKnowledgeProofA& other) const { return !(*this == other); }
};

// ---------------------------------------------------------------------------
// §4.4  ZeroKnowledgeProofB  (pi_B: 2-way OR-AND)
// ---------------------------------------------------------------------------
struct ZeroKnowledgeProofB {
    std::vector<Point> commitment0;      // [com_0 branch 1, com_0 branch 2]
    std::vector<Point> commitments1;     // [R1_0, R1_1]  (branch 1)
    Scalar challenge1;
    Scalar response1;
    std::vector<Point> commitments2;     // [R2_0, R2_1]  (branch 2)
    Scalar challenge2;
    Scalar response2;

    bool operator==(const ZeroKnowledgeProofB& other) const;
    bool operator!=(const ZeroKnowledgeProofB& other) const { return !(*this == other); }
};

// ---------------------------------------------------------------------------
// §4.5  ZeroKnowledgeProofCommit  (Commit's full proof pi*)
// ---------------------------------------------------------------------------
struct ZeroKnowledgeProofCommit {
    std::vector<ZeroKnowledgeProofA> proofa1;  // length l1
    std::vector<ZeroKnowledgeProofA> proofa2;  // length l2
    std::vector<ZeroKnowledgeProofB> proofb;   // length l2

    bool operator==(const ZeroKnowledgeProofCommit& other) const;
    bool operator!=(const ZeroKnowledgeProofCommit& other) const { return !(*this == other); }
};

// ---------------------------------------------------------------------------
// §4.6  ZeroKnowledgeProofOpen  (pi: AND-DL proof)
// ---------------------------------------------------------------------------
struct ZeroKnowledgeProofOpen {
    std::vector<Point> commitments;      // [com_0 = r*gen, com = r*g]
    Scalar response;                    // z = r + x*c

    bool operator==(const ZeroKnowledgeProofOpen& other) const;
    bool operator!=(const ZeroKnowledgeProofOpen& other) const { return !(*this == other); }
};

// ---------------------------------------------------------------------------
// §4.7  ZeroKnowledgeProofOpenLDP  (pi-hat: OR with inequality-DL)
// ---------------------------------------------------------------------------
struct ZeroKnowledgeProofOpenLDP {
    std::vector<Point> commitments0;     // [com_00, com_01, com_02]  (path 0)
    Scalar challenge0;
    Scalar response0;
    std::vector<Point> commitments1;     // [r_0, r_1, r_3, s_0, s_1, s_3]  (path 1)
    Scalar challenge1;
    std::vector<Scalar> responses1;     // [u, v]

    bool operator==(const ZeroKnowledgeProofOpenLDP& other) const;
    bool operator!=(const ZeroKnowledgeProofOpenLDP& other) const { return !(*this == other); }
};

// ---------------------------------------------------------------------------
// §4.8  Signature  (Schnorr)
// ---------------------------------------------------------------------------
struct Signature {
    Point r;                            // R = rand * g
    Scalar z;                           // z = rand + c * sk

    bool operator==(const Signature& other) const;
    bool operator!=(const Signature& other) const { return !(*this == other); }
};

// ---------------------------------------------------------------------------
// Output of OpenLDP: (hat_m, vec_h, vec_y_p, proof_hat)
// ---------------------------------------------------------------------------
struct OpenLDPResult {
    std::vector<uint8_t> hat_m;          // hat_m
    std::vector<Point> vec_h;            // [h, h1, h3]
    std::vector<Point> vec_y_p;          // [y_p, y1_p, y3_p]
    ZeroKnowledgeProofOpenLDP proof;
};

// ---------------------------------------------------------------------------
// Output of Commit: (k, c, pi*)
// ---------------------------------------------------------------------------
struct CommitResult {
    Scalar k;                            // secret key x
    Commit c;
    ZeroKnowledgeProofCommit proof;
};

// ---------------------------------------------------------------------------
// Output of Open: (m, pi)
// ---------------------------------------------------------------------------
struct OpenResult {
    std::vector<uint8_t> m;
    ZeroKnowledgeProofOpen proof;
};

// ---------------------------------------------------------------------------
// §5.1  Setup
// ---------------------------------------------------------------------------
Set setup(std::size_t l1, std::size_t l2);

// ---------------------------------------------------------------------------
// §5.2 / §5.3  Commit / VerCommit
// ---------------------------------------------------------------------------
CommitResult commit(const Set& set,
                    const std::vector<uint8_t>& m,
                    const std::vector<std::vector<uint8_t>>& theta);

bool ver_commit(const Set& set, const Commit& c, const ZeroKnowledgeProofCommit& proof);

// ---------------------------------------------------------------------------
// §5.4 / §5.5  Open / VerOpen
// ---------------------------------------------------------------------------
OpenResult open(const Set& set, const Scalar& k, const Commit& c);

bool ver_open(const Set& set, const Commit& c,
              const std::vector<uint8_t>& m,
              const ZeroKnowledgeProofOpen& proof);

// ---------------------------------------------------------------------------
// §5.6 / §5.7  OpenLDP / VerOpenLDP
// ---------------------------------------------------------------------------
OpenLDPResult openldp(const Set& set, const Scalar& k, const Commit& c,
                       const std::vector<std::vector<uint8_t>>& hat_theta);

bool ver_openldp(const Set& set, const Commit& c,
                 const std::vector<uint8_t>& hat_m,
                 const std::vector<Point>& vec_h,
                 const std::vector<Point>& vec_y_p,
                 const ZeroKnowledgeProofOpenLDP& proof,
                 const std::vector<std::vector<uint8_t>>& hat_theta);

// ---------------------------------------------------------------------------
// §5.8 / §5.9 / §5.10  Gen / Sign / Ver  (Schnorr signature)
// ---------------------------------------------------------------------------
struct GenResult { Scalar sk; Point pk; };

GenResult gen(const Point& g);
Signature sign(const Commit& c, const Point& g, const Point& pubk, const Scalar& secretk);
bool      ver(const Commit& c, const Point& g, const Point& pubk, const Signature& s);

// ---------------------------------------------------------------------------
// §6  Zero-knowledge proof sub-protocols.
//
// These are exposed (not in an anonymous namespace) so they can be unit
// tested directly and reused by the main algorithms.
// ---------------------------------------------------------------------------

// §6.1  prove_pi_a / verify_pi_a  (2-way OR-Schnorr).
//   Statement: "I know x s.t. pk = x*gen AND (y[0] = x*g[0] OR y[1] = x*g[1])".
//   trueinstance selects which OR branch is the real one (0 or 1).
ZeroKnowledgeProofA prove_pi_a(const Point& gen, const Point& pk,
                                const std::vector<Point>& g,
                                const std::vector<Point>& y,
                                const Scalar& sk, int trueinstance);

bool verify_pi_a(const Point& gen, const Point& pk,
                 const std::vector<Point>& g,
                 const std::vector<Point>& y,
                 const ZeroKnowledgeProofA& proof);

// §6.2  prove_pi_b / verify_pi_b  (2-way OR-AND).
//   Statement: "I know x s.t.
//     (pk = x*gen AND y1[0] = x*g1[0] AND y1[1] = x*g1[1])
//   OR
//     (pk = x*gen AND y2[0] = x*g2[0] AND y2[1] = x*g2[1])".
//   trueinstance = 1 selects branch 1; trueinstance = 2 selects branch 2.
ZeroKnowledgeProofB prove_pi_b(const Point& gen, const Point& pk,
                                const std::vector<Point>& g1,
                                const std::vector<Point>& g2,
                                const std::vector<Point>& y1,
                                const std::vector<Point>& y2,
                                const Scalar& sk, int trueinstance);

bool verify_pi_b(const Point& gen, const Point& pk,
                 const std::vector<Point>& g1,
                 const std::vector<Point>& g2,
                 const std::vector<Point>& y1,
                 const std::vector<Point>& y2,
                 const ZeroKnowledgeProofB& proof);

// §6.3  prove_open / verify_open  (AND-DL).
//   Statement: "pk = x*gen AND y = x*g".
ZeroKnowledgeProofOpen prove_open(const Point& gen, const Point& g,
                                   const Point& pk, const Point& y,
                                   const Scalar& sk);

bool verify_open(const Point& gen, const Point& g,
                 const Point& pk, const Point& y,
                 const ZeroKnowledgeProofOpen& proof);

// §6.4  prove_openldp / verify_openldp  (OR with inequality-DL).
//   Statement:
//     (pk = x*gen AND y1 = x*g1 AND y2 = x*g2)            // path 0
//   OR
//     (pk = x*gen AND y1 != x*g1 AND y3 = x*g3)            // path 1
//   trueinstance = 0 selects path 0; trueinstance = 1 selects path 1.
//   Returns (vec_h, vec_y_p, proof).
struct OpenLDPProofResult {
    std::vector<Point> vec_h;
    std::vector<Point> vec_y_p;
    ZeroKnowledgeProofOpenLDP proof;
};

OpenLDPProofResult prove_openldp(const Point& gen, const Point& pk,
                                  const Point& g1, const Point& y1,
                                  const Point& g2, const Point& y2,
                                  const Point& g3, const Point& y3,
                                  const Scalar& sk, int trueinstance);

bool verify_openldp(const Point& gen, const Point& pk,
                    const Point& g1, const Point& y1,
                    const Point& g2, const Point& y2,
                    const Point& g3, const Point& y3,
                    const Point& h,  const Point& h1, const Point& h3,
                    const Point& y_p, const Point& y1_p, const Point& y3_p,
                    const ZeroKnowledgeProofOpenLDP& proof);

// ---------------------------------------------------------------------------
// Serialization (file I/O, matches Rust write/export functions).
// All artifacts are written as a concatenation of 32-byte chunks, mirroring
// the Rust layout in setup.txt / commitment.txt / proofcommitment.txt /
// proofopening.txt / proofopeningldp.txt.
// ---------------------------------------------------------------------------
void writesetup(const Set& set, const std::string& path);
Set  exportsetup(const std::string& path);

void writecommit(const Commit& c, const std::string& path);
Commit exportcommit(const std::string& path, std::size_t l1, std::size_t l2);

void writeproofcommit(const ZeroKnowledgeProofCommit& p,
                      std::size_t l1, std::size_t l2, const std::string& path);
ZeroKnowledgeProofCommit exportproofcommit(std::size_t l1, std::size_t l2,
                                            const std::string& path);

void writeproofopen(const ZeroKnowledgeProofOpen& p, const std::string& path);
ZeroKnowledgeProofOpen exportproofopen(const std::string& path);

void writeproofopenldp(const ZeroKnowledgeProofOpenLDP& p, const std::string& path);
ZeroKnowledgeProofOpenLDP exportproofopenldp(const std::string& path);

// ---------------------------------------------------------------------------
// Benchmark helper (mirrors Rust `measure_time`).
// ---------------------------------------------------------------------------
void measure_time(int iter, std::size_t l1, std::size_t l2);

} // namespace orrc

#endif // ORRC_COMMITSCHEME_HPP
