#pragma once
/**
 * @file cuckoo_hash.hpp
 * @brief Cuckoo hashing for SmallHolders.
 *
 * Parameters:
 *   - num_bins = global_num_bins = 1.3 * m (UNIFIED across all parties!)
 *   - 3 hash functions
 *   - At most 1 element per bin
 *   - ~30% bins are empty (filled with DUMMY_ELEMENT)
 */

#include "eclipse/common.hpp"
#include <vector>
#include <array>
#include <functional>

namespace eclipse {

class CuckooHash {
public:
    /**
     * @param num_bins   Number of hash bins (power of 2)
     * @param num_hashes Number of hash functions (3)
     */
    CuckooHash(uint32_t num_bins, uint32_t num_hashes = 3);

    /**
     * Insert all elements from a set.
     * Empty bins are automatically filled with DUMMY_ELEMENT.
     *
     * @param elements  Set of elements to insert
     * @return          true if insertion succeeded, false if failed (resize needed)
     */
    bool insert_all(const ElementSet& elements);

    /**
     * Insert a single element.
     */
    bool insert(const Element& elem);

    /**
     * Get all bins (including dummy-filled empty bins).
     * @return vector of size num_bins_
     */
    const std::vector<Element>& get_bins() const { return bins_; }

    /**
     * Get element in a specific bin.
     */
    Element get_bin(uint32_t idx) const;

    /**
     * Check if bin contains a valid element (not dummy).
     */
    bool is_valid_bin(uint32_t idx) const;

    // ---- Accessors ----
    uint32_t num_bins() const { return num_bins_; }
    uint32_t num_hashes() const { return num_hashes_; }
    uint32_t size() const { return size_; }
    float    load_factor() const { return static_cast<float>(size_) / num_bins_; }

private:
    uint32_t num_bins_;
    uint32_t num_hashes_;
    uint32_t size_ = 0;

    std::vector<Element> bins_;         // Hash table bins
    std::vector<bool>    bin_occupied_; // Whether bin has a real element

    /// Hash an element to a bin index for hash function h
    uint32_t hash_to_bin(const Element& elem, uint32_t hash_idx) const;
};

} // namespace eclipse
