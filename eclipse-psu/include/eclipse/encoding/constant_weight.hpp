#pragma once
/**
 * @file constant_weight.hpp
 * @brief Constant-Weight (CW) encoding for Eclipse-PSU.
 *
 * Encodes a 128-bit element into a binary vector of length L with exactly w
 * bits set to 1. Two equal elements produce identical codewords.
 * Two different elements have inner product < w with overwhelming probability
 * (by constant-weight code collision resistance).
 *
 * Parameters: L = 1024, w = 64
 * Encoding uses SHAKE256 to expand the element hash into deterministically
 * selected bit positions.
 */

#include "eclipse/common.hpp"
#include <random>
#include <functional>

namespace eclipse {

class ConstantWeightCode {
public:
    /**
     * Construct a CW codec with given parameters.
     * @param L  Codeword length (default 1024)
     * @param w  Hamming weight (default 64)
     */
    explicit ConstantWeightCode(uint32_t L = 1024, uint32_t w = 64);

    /**
     * Encode a 128-bit element into a fixed-weight binary vector.
     * Deterministic: same element always produces the same codeword.
     *
     * Uses SHAKE256-based deterministic sampling:
     *  1. hash = SHAKE256(element)
     *  2. Use hash to seed a deterministic RNG
     *  3. Generate random positions via rejection sampling until w bits are set
     *
     * @param elem  128-bit input element
     * @return      Binary vector of length L with exactly w ones
     */
    BinaryVector encode(const Element& elem) const;

    /**
     * Encode a 128-bit element into a packed bit representation.
     * @return Packed representation (ceil(L/64) uint64_t words)
     */
    std::vector<uint64_t> encode_packed(const Element& elem) const;

    /**
     * Compute inner product of two binary codewords (plaintext).
     * For equal elements, returns w; for different elements, returns < w.
     *
     * @param a  First codeword
     * @param b  Second codeword
     * @return   Inner product (number of positions where both are 1)
     */
    static uint32_t inner_product(const BinaryVector& a, const BinaryVector& b);

    /**
     * Compute inner product of packed codewords.
     */
    static uint32_t inner_product_packed(const std::vector<uint64_t>& a,
                                          const std::vector<uint64_t>& b);

    // ---- Accessors ----
    uint32_t length() const { return L_; }
    uint32_t weight() const { return w_; }
    uint32_t centering_offset() const { return w_ / 2 - 1; }

private:
    uint32_t L_;  // Codeword length
    uint32_t w_;  // Hamming weight

    /// Deterministically select w distinct positions from [0, L) based on element.
    std::vector<uint32_t> select_positions(const Element& elem) const;
};

} // namespace eclipse
