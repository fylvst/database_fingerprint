// scalar.cpp - Implementation of the Scalar wrapper.

#include "orrc/scalar.hpp"

#include <sodium.h>

#include <cstring>
#include <sstream>
#include <iomanip>

namespace orrc {

Scalar::Scalar() : m_bytes{} {}

Scalar::Scalar(const std::array<uint8_t, 32>& bytes) : m_bytes(bytes) {}

Scalar Scalar::zero() {
    Scalar s;
    s.m_bytes.fill(0);
    return s;
}

Scalar Scalar::one() {
    // The scalar "1" is little-endian [0x01, 0x00, ..., 0x00].
    Scalar s;
    s.m_bytes.fill(0);
    s.m_bytes[0] = 1;
    return s;
}

Scalar Scalar::from_bytes_mod_order(const std::array<uint8_t, 32>& b) {
    // libsodium's scalar_reduce accepts a 64-byte input and produces a 32-byte
    // reduced scalar. For 32-byte input we copy into the lower half and reduce.
    std::array<uint8_t, 64> wide{};
    std::memcpy(wide.data(), b.data(), 32);
    Scalar out;
    crypto_core_ristretto255_scalar_reduce(out.m_bytes.data(), wide.data());
    return out;
}

Scalar Scalar::from_bytes_mod_order_wide(const std::array<uint8_t, 64>& b) {
    Scalar out;
    crypto_core_ristretto255_scalar_reduce(out.m_bytes.data(), b.data());
    return out;
}

Scalar Scalar::random() {
    // libsodium's scalar_random draws a uniform scalar in [0, l).
    Scalar out;
    crypto_core_ristretto255_scalar_random(out.m_bytes.data());
    return out;
}

Scalar Scalar::negate(const Scalar& s) {
    Scalar out;
    crypto_core_ristretto255_scalar_negate(out.m_bytes.data(), s.m_bytes.data());
    return out;
}

Scalar Scalar::invert(const Scalar& s) {
    Scalar out;
    crypto_core_ristretto255_scalar_invert(out.m_bytes.data(), s.m_bytes.data());
    return out;
}

bool Scalar::is_zero() const {
    // Constant-time comparison: a scalar is zero iff all 32 bytes are zero.
    uint8_t acc = 0;
    for (uint8_t b : m_bytes) {
        acc |= b;
    }
    return acc == 0;
}

Scalar Scalar::operator+(const Scalar& rhs) const {
    Scalar out;
    crypto_core_ristretto255_scalar_add(out.m_bytes.data(),
                                         m_bytes.data(), rhs.m_bytes.data());
    return out;
}

Scalar Scalar::operator-(const Scalar& rhs) const {
    Scalar out;
    crypto_core_ristretto255_scalar_sub(out.m_bytes.data(),
                                         m_bytes.data(), rhs.m_bytes.data());
    return out;
}

Scalar Scalar::operator*(const Scalar& rhs) const {
    Scalar out;
    crypto_core_ristretto255_scalar_mul(out.m_bytes.data(),
                                         m_bytes.data(), rhs.m_bytes.data());
    return out;
}

Scalar Scalar::operator-() const {
    return negate(*this);
}

Scalar& Scalar::operator+=(const Scalar& rhs) { *this = *this + rhs; return *this; }
Scalar& Scalar::operator-=(const Scalar& rhs) { *this = *this - rhs; return *this; }
Scalar& Scalar::operator*=(const Scalar& rhs) { *this = *this * rhs; return *this; }

std::string Scalar::to_hex() const {
    std::ostringstream oss;
    oss << std::hex << std::setfill('0');
    // Print in big-endian (reverse) for readability.
    for (int i = 31; i >= 0; --i) {
        oss << std::setw(2) << static_cast<int>(m_bytes[i]);
    }
    return oss.str();
}

void Scalar::zeroize() {
    sodium_memzero(m_bytes.data(), m_bytes.size());
}

} // namespace orrc
