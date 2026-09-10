// crypto.hpp - Cryptographic helpers shared by the ORRC scheme.
//
// Provides the Fiat-Shamir hash (Random Oracle), the CSPRNG-backed random
// scalar/element/bitstring generators, and small utility helpers used to
// keep the hash-preimage assembly readable.

#ifndef ORRC_CRYPTO_HPP
#define ORRC_CRYPTO_HPP

#include "orrc/scalar.hpp"
#include "orrc/point.hpp"

#include <array>
#include <cstdint>
#include <cstddef>
#include <vector>

namespace orrc {

// Fiat-Shamir hash over a list of 32-byte digests (compressed points or
// scalar encodings). Computes SHA-512 of the concatenation and reduces the
// 64-byte digest modulo the Ristretto255 group order to obtain a Scalar.
// Mirrors Rust `hash(digest: Vec<[u8;32]>) -> Scalar`.
Scalar hash(const std::vector<std::array<uint8_t, 32>>& digest);

// Hash taking a mix of points and scalars: each Point contributes its
// compressed encoding, each Scalar contributes its 32-byte little-endian
// representation.
Scalar hash_points_and_scalars(const std::vector<Point>& pts,
                               const std::vector<Scalar>& scalars = {});

// Convert a usize-sized integer to a 32-byte little-endian array (high bytes
// zero-padded), matching Rust `usize_to_u8_array`.
std::array<uint8_t, 32> usize_to_u8_array(std::size_t u);

// Inverse of `usize_to_u8_array` for the first 8 bytes (usize on 64-bit).
std::size_t u8_array_to_usize(const std::array<uint8_t, 32>& a);

// CSPRNG helpers (OsRng-equivalent).
Scalar rand_scalar();
Point   rand_element();

// Uniform bitstring of length l, each bit 0/1 with probability 1/2.
// Mirrors Rust `rand_bitstring`.
std::vector<uint8_t> rand_bitstring(std::size_t l);

// Sum helpers used by the Open / OpenLDP algorithms.
Scalar sum_scalar(const std::vector<Scalar>& v);
Point   sum_point(const std::vector<Point>& v);

} // namespace orrc

#endif // ORRC_CRYPTO_HPP
