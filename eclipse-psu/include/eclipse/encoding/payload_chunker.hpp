#pragma once
/**
 * @file payload_chunker.hpp
 * @brief Splits 168-bit payload into 9×19-bit chunks for FHE plaintext encoding.
 *
 * PROBLEM: A 168-bit payload (128-bit element + 40-bit padding) cannot fit into
 * a 20-bit plaintext modulus slot. OpenFHE's MakePackedPlaintext will silently
 * truncate the upper 148 bits.
 *
 * SOLUTION: Split the 168-bit payload into 9 chunks of 19 bits each.
 * Each chunk independently encoded into one plaintext slot.
 * The 9 ciphertexts form an atomic bundle (PayloadCiphertext) that must be
 * shuffled and collapsed together.
 */

#include "eclipse/common.hpp"
#include <array>
#include <vector>

namespace eclipse {

class PayloadChunker {
public:
    /**
     * Construct with chunk parameters.
     * @param total_bits  Total payload bits (168)
     * @param chunk_bits  Bits per chunk (19, must be < log2(plaintext_modulus))
     */
    explicit PayloadChunker(uint32_t total_bits = 168, uint32_t chunk_bits = 19);

    /**
     * Split a payload into chunk_count_ chunks.
     * Each chunk is a uint64_t value of chunk_bits_ bits.
     *
     * @param elem    128-bit element
     * @param padding 40-bit padding (0^40 for valid, 1^40 for dummy)
     * @return        Array of chunk_count_ values, each in [0, 2^chunk_bits_)
     */
    std::vector<uint64_t> chunk(const Element& elem, uint64_t padding) const;

    /**
     * Split a pre-built payload array into chunks.
     * @param payload 21-byte payload (lower 5 bytes = padding, upper 16 = element)
     */
    std::vector<uint64_t> chunk(const std::array<uint8_t, 21>& payload) const;

    /**
     * Reconstruct a 21-byte payload from decrypted chunks.
     * @param chunks  Array of chunk_count_ decrypted values
     * @return        21-byte reconstructed payload
     */
    std::array<uint8_t, 21> reconstruct(const std::vector<uint64_t>& chunks) const;

    /**
     * Reconstruct just the 128-bit element from decrypted chunks.
     */
    Element reconstruct_element(const std::vector<uint64_t>& chunks) const;

    // ---- Accessors ----
    uint32_t chunk_count() const { return chunk_count_; }
    uint32_t chunk_bits() const  { return chunk_bits_; }
    uint32_t total_bits() const  { return total_bits_; }

private:
    uint32_t total_bits_;
    uint32_t chunk_bits_;
    uint32_t chunk_count_;
};

} // namespace eclipse
