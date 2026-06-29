/**
 * @file payload_chunker.cpp
 * @brief Payload chunking: 168-bit ↔ 9×19-bit for FHE plaintext compatibility.
 */

#include "eclipse/encoding/payload_chunker.hpp"
#include <cstring>
#include <stdexcept>
#include <algorithm>

namespace eclipse {

// ============================================================================
// Construction
// ============================================================================

PayloadChunker::PayloadChunker(uint32_t total_bits, uint32_t chunk_bits)
    : total_bits_(total_bits)
    , chunk_bits_(chunk_bits)
{
    chunk_count_ = (total_bits_ + chunk_bits_ - 1) / chunk_bits_;

    // Ensure total capacity (chunk_count_ * chunk_bits_) >= total_bits_
    if (chunk_count_ * chunk_bits_ < total_bits_) {
        throw std::invalid_argument("PayloadChunker: chunk capacity insufficient");
    }
}

// ============================================================================
// Chunking
// ============================================================================

std::vector<uint64_t> PayloadChunker::chunk(const Element& elem, uint64_t padding) const {
    auto payload = build_payload(elem, padding);
    return chunk(payload);
}

std::vector<uint64_t> PayloadChunker::chunk(const std::array<uint8_t, 21>& payload) const {
    std::vector<uint64_t> chunks(chunk_count_, 0);

    // Bit-level splitting: 168 bits → chunk_count_ × chunk_bits_ bits
    // Represent the 168-bit payload as a big integer, then slice.
    //
    // For portability, process byte by byte.
    uint64_t bit_buffer = 0;
    uint32_t bits_in_buffer = 0;
    uint32_t chunk_idx = 0;

    for (uint32_t byte_idx = 0; byte_idx < 21; byte_idx++) {
        uint8_t byte_val = payload[byte_idx];

        for (int bit = 0; bit < 8; bit++) {
            uint64_t bit_val = (byte_val >> bit) & 1ULL;
            bit_buffer |= (bit_val << bits_in_buffer);
            bits_in_buffer++;

            if (bits_in_buffer == chunk_bits_) {
                chunks[chunk_idx] = bit_buffer & ((1ULL << chunk_bits_) - 1);
                chunk_idx++;
                bit_buffer = 0;
                bits_in_buffer = 0;

                if (chunk_idx >= chunk_count_) break;
            }
        }
        if (chunk_idx >= chunk_count_) break;
    }

    // Handle remaining bits in buffer (shouldn't happen with correct sizing)
    if (bits_in_buffer > 0 && chunk_idx < chunk_count_) {
        chunks[chunk_idx] = bit_buffer & ((1ULL << chunk_bits_) - 1);
    }

    return chunks;
}

// ============================================================================
// Reconstruction
// ============================================================================

std::array<uint8_t, 21> PayloadChunker::reconstruct(const std::vector<uint64_t>& chunks) const {
    if (chunks.size() < chunk_count_) {
        throw std::invalid_argument("PayloadChunker::reconstruct: insufficient chunks");
    }

    std::array<uint8_t, 21> payload{};

    uint64_t bit_buffer = 0;
    uint32_t bits_in_buffer = 0;
    uint32_t chunk_idx = 0;
    uint32_t byte_idx = 0;

    // Consume bits from chunks and pack into bytes
    for (uint32_t b = 0; b < 21 * 8 && chunk_idx < chunk_count_; ) {
        // Load more bits if buffer is low
        if (bits_in_buffer < 8 && chunk_idx < chunk_count_) {
            bit_buffer |= (chunks[chunk_idx] << bits_in_buffer);
            bits_in_buffer += chunk_bits_;
            chunk_idx++;
        }

        // Extract 8 bits at a time into output bytes
        while (bits_in_buffer >= 8 && byte_idx < 21) {
            payload[byte_idx] = static_cast<uint8_t>(bit_buffer & 0xFF);
            bit_buffer >>= 8;
            bits_in_buffer -= 8;
            byte_idx++;
        }
    }

    return payload;
}

Element PayloadChunker::reconstruct_element(const std::vector<uint64_t>& chunks) const {
    auto payload = reconstruct(chunks);
    return extract_element(payload);
}

} // namespace eclipse
