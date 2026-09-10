#pragma once

// Internal algebra engine and white-box test access. Applications use hidden_fp.h.
// Never expose nonce state or a caller-chosen challenge through a network API.
#include "hidden_fp.h"

namespace clf::hidden_detail {
using orrc::Point;
using orrc::Scalar;
using Gate = std::array<std::size_t, 3>;
struct Row {
    Point target;
    std::vector<std::pair<std::size_t, Point>> terms;
};
struct Layout {
    std::size_t L, ell1, J, rho, x, shat, d, tau, u, v, p, q, r, a, z, n;
    std::vector<int> unique;
    explicit Layout(const HiddenFPStatement&);
};
struct Relation {
    Layout slots;
    std::vector<Gate> gates;
    std::array<Row, 6> rows;
};
Relation make_relation(const HiddenFPStatement&, const Point& T);
Point evaluate(const Row&, const std::vector<Scalar>&);

// Noncopyable buffers clear witness-derived scalars and nonces on all exits.
struct SecretScalars {
    std::vector<Scalar> values;
    explicit SecretScalars(std::size_t n) : values(n) {}
    ~SecretScalars();
    SecretScalars(const SecretScalars&) = delete;
    SecretScalars& operator=(const SecretScalars&) = delete;
};
struct Nonces {
    SecretScalars blind, alpha, beta, multiplication;
    Nonces(std::size_t n, std::size_t m) : blind(n), alpha(n), beta(n), multiplication(3*m) {}
};
void first_move(const Relation&, const std::vector<Scalar>&, HiddenFPProofV1&, Nonces&);
void respond(const Relation&, const std::vector<Scalar>&, const Nonces&, const Scalar&, HiddenFPProofV1&);
Scalar challenge(const HiddenFPStatement&, const HiddenFPProofV1&);
bool verify_algebra(const Relation&, const HiddenFPProofV1&, const Scalar&);
bool canonical(const Scalar&);
} // namespace clf::hidden_detail
