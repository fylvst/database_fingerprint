// point.hpp - Point (Ristretto255 group element) wrapper around libsodium.
//
// Ristretto255 points are encoded as 32-byte compressed representations. The
// identity element is the all-zero encoding. All arithmetic is performed in
// the Ristretto255 group of prime order l, giving us a clean DDH-hard group
// without cofactor concerns.
//
// Arithmetic follows the additive notation used throughout ORRC_IMPLEMENTATION.md:
//   P + Q  group addition
//   P - Q  group subtraction
//   s * P  scalar multiplication (s is a Scalar)

#ifndef ORRC_POINT_HPP
#define ORRC_POINT_HPP

#include "orrc/scalar.hpp"

#include <array>
#include <cstdint>
#include <string>

namespace orrc {

class Point {
public:
    Point();                                    // identity
    explicit Point(const std::array<uint8_t, 32>& bytes); // from compressed encoding
    Point(const Point&) = default;
    Point(Point&&) = default;
    Point& operator=(const Point&) = default;
    Point& operator=(Point&&) = default;

    // ---- Factory constructors ----
    static Point identity();
    static Point base();                        // Ristretto255 standard base point
    static Point random();                      // random group element (r * base, r uniform)
    static Point from_hash(const std::array<uint8_t, 64>& h); // map-to-curve

    // ---- Accessors / comparisons ----
    const std::array<uint8_t, 32>& to_bytes() const { return m_bytes; }
    bool is_identity() const;
    bool is_valid() const;
    bool operator==(const Point& other) const { return m_bytes == other.m_bytes; }
    bool operator!=(const Point& other) const { return !(*this == other); }

    // ---- Arithmetic ----
    Point operator+(const Point& rhs) const;
    Point operator-(const Point& rhs) const;
    Point operator-() const;                     // group negation

    // Scalar multiplication: s * this.
    Point operator*(const Scalar& s) const;

    // friend so we can write scalar * point as well.
    friend Point operator*(const Scalar& s, const Point& p);

    // ---- Debugging ----
    std::string to_hex() const;

private:
    std::array<uint8_t, 32> m_bytes;
};

// s * P  (commutative with P * s).
Point operator*(const Scalar& s, const Point& p);

} // namespace orrc

#endif // ORRC_POINT_HPP
