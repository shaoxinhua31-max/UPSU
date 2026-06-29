#pragma once
/**
 * @file common.hpp
 * @brief Shared types, configuration struct, and constants for Eclipse-PSU.
 *
 * Eclipse-PSU: FHE-based Unbalanced Private Set Union
 * Reference: NDSS 2026 cwPSU ("Efficient Unbalanced Private Set Union
 *            via Constant-weight Codes")
 */

#include <cstdint>
#include <vector>
#include <array>
#include <string>
#include <memory>

namespace eclipse {

// ============================================================================
// Forward declarations (OpenFHE types resolved at compile time via templates)
// ============================================================================
// We use forward declarations to avoid heavy OpenFHE includes in headers.
// Actual types are resolved in .cpp files.

// ============================================================================
// Fundamental Types
// ============================================================================

/// 128-bit element (16 bytes)
using Element = std::array<uint8_t, 16>;

/// Binary vector for constant-weight codeword
using BinaryVector = std::vector<uint8_t>;

/// 64-bit block (for hashing / PRNG)
using Block = uint64_t;

/// Permutation index vector
using Permutation = std::vector<uint32_t>;

// ============================================================================
// PayloadCiphertext: 9-chunk atomic bundle
// ============================================================================
// Each element's payload (168-bit = 128-bit element + 40-bit padding) is
// split into 9 chunks of 19 bits. These are encrypted as 9 independent
// ciphertexts that must be shuffled and collapsed atomically.
//
// Forward-declared; actual type uses OpenFHE Ciphertext<DCRTPoly>.
// In .cpp files: using PayloadCiphertext = std::vector<Ciphertext<DCRTPoly>>;

// ============================================================================
// Configuration
// ============================================================================

struct Config {
    // ---- FHE Parameters ----
    uint32_t ring_dim             = 16384;   // 16384 (128-bit) or 8192 (32-bit)
    uint32_t plaintext_modulus    = 1048573; // ~20-bit prime (1,048,573)
    uint32_t multiplicative_depth = 8;       // EvalPoly≈6 + FLEXIBLEAUTO + collapse=1

    // ---- Multiparty ----
    uint32_t num_parties = 3;     // 1 BigHolder + (N-1) SmallHolders
    uint32_t my_party_id = 0;     // 0 = BigHolder, 1..N-1 = SmallHolders

    // ---- Constant-Weight Code Parameters ----
    uint32_t cw_length = 1024;    // L: codeword length
    uint32_t cw_weight = 64;      // w: Hamming weight (number of 1s)
    // Derived: centering offset = w/2 - 1 = 31
    // Match squared value: (w - (w/2 - 1))^2 = (33)^2 = 1089
    // Non-match max squared: (w/2)^2 = 32^2 = 1024

    // ---- Element & Payload Sizes ----
    uint32_t element_bits  = 128; // Element size
    uint32_t padding_bits  = 40;  // 0^40 integrity check padding
    uint32_t payload_bits  = 168; // 128 + 40
    uint32_t payload_chunks = 9;  // ceil(168 / 19), 19-bit per chunk
    uint32_t chunk_bits     = 19; // Per-chunk bit width (< log2(plaintext_modulus))

    // ---- Hash Table Parameters ----
    uint32_t small_set_size = 1000;    // m: small holder set size
    uint32_t global_num_bins = 1300;   // μ = 1.3 * m (derived automatically)
    uint32_t num_hash_funcs  = 3;      // k: hash functions for Cuckoo/Simple

    // ---- Derived (computed in init()) ----
    uint32_t big_bin_max_load = 0;     // ≈ 3 * N / μ
    uint32_t cw_centering_offset = 31; // w/2 - 1 = 31

    // ---- Benchmark / Test ----
    uint32_t num_threads = 4;
    bool     verbose     = false;

    /**
     * Initialize derived parameters.
     * Must be called after setting small_set_size, big_set_size, etc.
     */
    void init(uint32_t big_set_size) {
        global_num_bins = static_cast<uint32_t>(1.3 * small_set_size);
        // Power-of-2 rounding for efficient modulo
        uint32_t pow2 = 1;
        while (pow2 < global_num_bins) pow2 <<= 1;
        global_num_bins = pow2;

        big_bin_max_load = (3 * big_set_size) / global_num_bins + 1;
        cw_centering_offset = cw_weight / 2 - 1; // 31 for w=64
        payload_chunks = (payload_bits + chunk_bits - 1) / chunk_bits;
    }

    /// Equality polynomial: P(s) where s is the squared centered inner product.
    /// P(1089) = 1 (match), P(s) = 0 for all s <= 1024 (no match).
    static constexpr uint32_t match_sq_value() { return (cw_weight - (cw_weight / 2 - 1)) *
                                                         (cw_weight - (cw_weight / 2 - 1)); }
    static constexpr uint32_t max_nomatch_sq_value() { return (cw_weight / 2) * (cw_weight / 2); }
};

// ============================================================================
// Padding Constants
// ============================================================================

/// Valid padding for real elements: 40 bits of zero
constexpr uint64_t VALID_PADDING = 0x0000000000ULL;  // 0^40

/// Dummy padding for empty buckets: 40 bits of one
constexpr uint64_t DUMMY_PADDING = 0xFFFFFFFFFFULL;  // 1^40

/// Dummy element marker for empty Cuckoo hash slots
constexpr Element DUMMY_ELEMENT = {
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF
};

// ============================================================================
// Utility Functions
// ============================================================================

/// Extract 40-bit padding from reconstructed 168-bit payload.
/// Padding occupies the lower 40 bits.
inline uint64_t extract_padding(const std::array<uint8_t, 21>& payload) {
    uint64_t pad = 0;
    for (int i = 0; i < 5; i++) {  // 5 bytes = 40 bits
        pad |= (static_cast<uint64_t>(payload[i]) << (8 * i));
    }
    return pad & 0xFFFFFFFFFFULL;
}

/// Extract 128-bit element from reconstructed 168-bit payload.
/// Element occupies the upper 128 bits (bytes 5..20).
inline Element extract_element(const std::array<uint8_t, 21>& payload) {
    Element elem{};
    for (int i = 0; i < 16; i++) {
        elem[i] = payload[5 + i];
    }
    return elem;
}

/// Build 168-bit payload from element (128-bit) and padding (40-bit).
inline std::array<uint8_t, 21> build_payload(const Element& elem, uint64_t padding) {
    std::array<uint8_t, 21> payload{};
    // Lower 40 bits: padding
    for (int i = 0; i < 5; i++) {
        payload[i] = static_cast<uint8_t>((padding >> (8 * i)) & 0xFF);
    }
    // Upper 128 bits: element
    for (int i = 0; i < 16; i++) {
        payload[5 + i] = elem[i];
    }
    return payload;
}

} // namespace eclipse
