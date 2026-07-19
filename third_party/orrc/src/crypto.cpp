// crypto.cpp - Implementation of cryptographic helpers.

#include "orrc/crypto.hpp"

#include <sodium.h>

#include <cstring>

namespace orrc {

Scalar hash(const std::vector<std::array<uint8_t, 32>>& digest) {
    std::array<uint8_t, 64> out{};
    crypto_hash_sha512_state state;
    crypto_hash_sha512_init(&state);
    for (const auto& chunk : digest) {
        crypto_hash_sha512_update(&state, chunk.data(), chunk.size());
    }
    crypto_hash_sha512_final(&state, out.data());
    return Scalar::from_bytes_mod_order_wide(out);
}

Scalar hash_points_and_scalars(const std::vector<Point>& pts,
                               const std::vector<Scalar>& scalars) {
    std::vector<std::array<uint8_t, 32>> digest;
    digest.reserve(pts.size() + scalars.size());
    for (const auto& p : pts) digest.push_back(p.to_bytes());
    for (const auto& s : scalars) digest.push_back(s.to_bytes());
    return hash(digest);
}

std::array<uint8_t, 32> usize_to_u8_array(std::size_t u) {
    std::array<uint8_t, 32> arr{};
    // Little-endian, high bytes zero-padded (matches Rust `u.to_le_bytes()`).
    for (std::size_t i = 0; i < sizeof(std::size_t) && i < 32; ++i) {
        arr[i] = static_cast<uint8_t>((u >> (8 * i)) & 0xFF);
    }
    return arr;
}

std::size_t u8_array_to_usize(const std::array<uint8_t, 32>& a) {
    std::size_t u = 0;
    for (std::size_t i = 0; i < sizeof(std::size_t) && i < 8; ++i) {
        u |= static_cast<std::size_t>(a[i]) << (8 * i);
    }
    return u;
}

Scalar rand_scalar() {
    // Draw 64 bytes of OS entropy and reduce mod l to avoid modular bias.
    std::array<uint8_t, 64> buf{};
    randombytes_buf(buf.data(), buf.size());
    return Scalar::from_bytes_mod_order_wide(buf);
}

Point rand_element() {
    Scalar r = rand_scalar();
    Point p = r * Point::base();
    r.zeroize();
    return p;
}

std::vector<uint8_t> rand_bitstring(std::size_t l) {
    // Generate one random byte and use its bits to draw l fair coin flips.
    std::vector<uint8_t> v;
    v.reserve(l);
    std::size_t bit_pos = 0;
    uint8_t buf = 0;
    for (std::size_t i = 0; i < l; ++i) {
        if (bit_pos == 0) {
            randombytes_buf(&buf, 1);
            bit_pos = 8;
        }
        v.push_back(static_cast<uint8_t>(buf & 1));
        buf >>= 1;
        --bit_pos;
    }
    return v;
}

Scalar sum_scalar(const std::vector<Scalar>& v) {
    Scalar acc = Scalar::zero();
    for (const auto& s : v) acc += s;
    return acc;
}

Point sum_point(const std::vector<Point>& v) {
    Point acc = Point::identity();
    for (const auto& p : v) acc = acc + p;
    return acc;
}

} // namespace orrc
