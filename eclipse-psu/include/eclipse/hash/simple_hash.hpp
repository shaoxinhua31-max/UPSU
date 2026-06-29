#pragma once
/**
 * @file simple_hash.hpp
 * @brief Simple hashing for BigHolder.
 *
 * Parameters:
 *   - num_bins = global_num_bins = 1.3 * m (SAME as CuckooHash for SIMD alignment!)
 *   - k = 3 hash functions
 *   - Each element placed in ALL k bins
 *   - max_load = 3 * N / num_bins (BigHolder fits massive dataset via deep bins)
 */

#include "eclipse/common.hpp"
#include <vector>

namespace eclipse {

class SimpleHash {
public:
    /**
     * @param num_bins   Number of hash bins (must equal global_num_bins)
     * @param num_hashes Number of hash functions (3)
     */
    SimpleHash(uint32_t num_bins, uint32_t num_hashes = 3);

    /**
     * Insert all elements from a set.
     * Each element is placed in ALL num_hashes_ bins.
     */
    void insert_all(const ElementSet& elements);

    /**
     * Get all elements in a specific bin.
     * @param bin_idx  Bin index [0, num_bins_)
     * @return         Vector of elements in that bin (may be empty)
     */
    const std::vector<Element>& get_bin(uint32_t bin_idx) const;

    /**
     * Get the maximum number of elements in any bin.
     */
    uint32_t max_load() const { return max_load_; }

    // ---- Accessors ----
    uint32_t num_bins() const { return num_bins_; }
    uint32_t num_hashes() const { return num_hashes_; }
    uint32_t total_elements() const { return total_elements_; }

private:
    uint32_t num_bins_;
    uint32_t num_hashes_;
    uint32_t total_elements_ = 0;
    uint32_t max_load_ = 0;

    std::vector<std::vector<Element>> bins_;

    /// Hash an element to a bin index for hash function h
    uint32_t hash_to_bin(const Element& elem, uint32_t hash_idx) const;
};

} // namespace eclipse
