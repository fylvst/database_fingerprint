// scalar.hpp - Scalar (Z_l) wrapper around libsodium's Ristretto255 scalar API.
//
// Ristretto255 scalars are elements of Z_l where
//   l = 2^252 + 27742317777372353535851937790883648493
// is the prime order of the Ristretto255 group. Scalars are encoded as
// 32-byte little-endian integers reduced modulo l.
//
// This wrapper provides value semantics (copy/move are byte-wise) and
// arithmetic operators that map 1:1 to the Rust `curve25519_dalek::Scalar`
// operations used in the reference ORRC implementation.

#ifndef ORRC_SCALAR_HPP
#define ORRC_SCALAR_HPP

#include <array>
#include <cstdint>
#include <cstddef>
#include <string>

namespace orrc {

class Scalar {
public:
    Scalar();                                   // zero
    explicit Scalar(const std::array<uint8_t, 32>& bytes); // from raw little-endian (NOT reduced)
    Scalar(const Scalar&) = default;
    Scalar(Scalar&&) = default;
    Scalar& operator=(const Scalar&) = default;
    Scalar& operator=(Scalar&&) = default;

    // ---- Factory constructors ----
    static Scalar zero();
    static Scalar one();
    static Scalar from_bytes_mod_order(const std::array<uint8_t, 32>& b); // 32B -> reduce mod l
    static Scalar from_bytes_mod_order_wide(const std::array<uint8_t, 64>& b); // 64B -> reduce mod l
    static Scalar random();                     // CSPRNG uniform scalar
    static Scalar negate(const Scalar& s);
    static Scalar invert(const Scalar& s);      // multiplicative inverse mod l

    // ---- Accessors ----
    const std::array<uint8_t, 32>& to_bytes() const { return m_bytes; }
    bool is_zero() const;
    bool operator==(const Scalar& other) const { return m_bytes == other.m_bytes; }
    bool operator!=(const Scalar& other) const { return !(*this == other); }

    // ---- Arithmetic (mod l) ----
    Scalar operator+(const Scalar& rhs) const;
    Scalar operator-(const Scalar& rhs) const;
    Scalar operator*(const Scalar& rhs) const;
    Scalar operator-() const;                    // negation
    Scalar& operator+=(const Scalar& rhs);
    Scalar& operator-=(const Scalar& rhs);
    Scalar& operator*=(const Scalar& rhs);

    // ---- Debugging ----
    std::string to_hex() const;

    // Securely zeroize the scalar.
    void zeroize();

private:
    std::array<uint8_t, 32> m_bytes;
};

} // namespace orrc

#endif // ORRC_SCALAR_HPP
