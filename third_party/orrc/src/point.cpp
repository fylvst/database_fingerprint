// point.cpp - Implementation of the Point wrapper.

#include "orrc/point.hpp"

#include <sodium.h>

#include <cstring>
#include <sstream>
#include <iomanip>

namespace orrc {

// The Ristretto255 identity is encoded as 32 zero bytes.
static const std::array<uint8_t, 32> kIdentity{};

Point::Point() : m_bytes{} {}

Point::Point(const std::array<uint8_t, 32>& bytes) : m_bytes(bytes) {}

Point Point::identity() {
    Point p;
    p.m_bytes.fill(0);
    return p;
}

Point Point::base() {
    // libsodium does not expose the basepoint as a static symbol, but
    // crypto_scalarmult_ristretto255_base(q, n) computes q = n * B.
    // Setting n = 1 recovers B itself.
    Scalar one = Scalar::one();
    Point p;
    crypto_scalarmult_ristretto255_base(p.m_bytes.data(), one.to_bytes().data());
    return p;
}
Point Point::random() {
    // Equivalent to the Rust `rand_element`: draw a uniform scalar r and
    // return r * base. This is uniform in the group because base generates
    // the whole group of order l.
    Scalar r = Scalar::random();
    Point p;
    crypto_scalarmult_ristretto255_base(p.m_bytes.data(), r.to_bytes().data());
    r.zeroize();
    return p;
}


Point Point::from_hash(const std::array<uint8_t, 64>& h) {
    Point p;
    crypto_core_ristretto255_from_hash(p.m_bytes.data(), h.data());
    return p;
}

bool Point::is_identity() const {
    // Constant-time all-zero check.
    uint8_t acc = 0;
    for (uint8_t b : m_bytes) acc |= b;
    return acc == 0;
}

bool Point::is_valid() const {
    if (is_identity()) return true;            // identity is a valid group element
    return crypto_core_ristretto255_is_valid_point(m_bytes.data()) == 1;
}

Point Point::operator+(const Point& rhs) const {
    // libsodium's add handles the identity (all-zeros) correctly.
    if (is_identity()) return rhs;
    if (rhs.is_identity()) return *this;
    Point out;
    crypto_core_ristretto255_add(out.m_bytes.data(), m_bytes.data(), rhs.m_bytes.data());
    return out;
}

Point Point::operator-(const Point& rhs) const {
    if (rhs.is_identity()) return *this;
    Point out;
    crypto_core_ristretto255_sub(out.m_bytes.data(), m_bytes.data(), rhs.m_bytes.data());
    return out;
}

Point Point::operator-() const {
    // Negation in a prime-order group: -P = identity - P.
    if (is_identity()) return *this;
    Point out;
    crypto_core_ristretto255_sub(out.m_bytes.data(), kIdentity.data(), m_bytes.data());
    return out;
}

Point Point::operator*(const Scalar& s) const {
    if (is_identity() || s.is_zero()) return identity();
    Point out;
    // crypto_scalarmult_ristretto255(q, n, p) computes q = n * p.
    // Returns -1 on invalid input; our callers ensure p is a valid point and
    // n is a reduced scalar, so success is guaranteed in normal use.
    if (crypto_scalarmult_ristretto255(out.m_bytes.data(),
                                        s.to_bytes().data(),
                                        m_bytes.data()) != 0) {
        // Fallback: treat invalid inputs as the identity (defensive).
        return identity();
    }
    return out;
}

Point operator*(const Scalar& s, const Point& p) {
    return p * s;
}

std::string Point::to_hex() const {
    std::ostringstream oss;
    oss << std::hex << std::setfill('0');
    for (int i = 31; i >= 0; --i) {
        oss << std::setw(2) << static_cast<int>(m_bytes[i]);
    }
    return oss.str();
}

} // namespace orrc
