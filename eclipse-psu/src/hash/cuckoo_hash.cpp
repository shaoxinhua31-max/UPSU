/**
 * @file cuckoo_hash.cpp
 * @brief Cuckoo hashing implementation for SmallHolders.
 */

#include "eclipse/hash/cuckoo_hash.hpp"

#include <cstring>
#include <stdexcept>
#include <iostream>

// Simple 64-bit hash function (SipHash-like mixing)
namespace {

uint64_t hash_bytes(const uint8_t* data, size_t len, uint64_t seed) {
    uint64_t h = seed ^ (len * 0x9e3779b97f4a7c15ULL);

    for (size_t i = 0; i < len; i++) {
        h ^= static_cast<uint64_t>(data[i]) << ((i % 8) * 8);
        if (i % 8 == 7 || i == len - 1) {
            h *= 0x9e3779b97f4a7c15ULL;
            h ^= h >> 33;
            h *= 0xc6a4a7935bd1e995ULL;
            h ^= h >> 29;
        }
    }
    return h;
}

} // anonymous namespace

namespace eclipse {

CuckooHash::CuckooHash(uint32_t num_bins, uint32_t num_hashes)
    : num_bins_(num_bins)
    , num_hashes_(num_hashes)
{
    // Ensure power-of-2 for efficient masking
    if ((num_bins_ & (num_bins_ - 1)) != 0) {
        throw std::invalid_argument("CuckooHash: num_bins must be power of 2");
    }

    bins_.resize(num_bins_, DUMMY_ELEMENT);
    bin_occupied_.resize(num_bins_, false);
}

uint32_t CuckooHash::hash_to_bin(const Element& elem, uint32_t hash_idx) const {
    // Use different seeds for each hash function
    uint64_t seeds[3] = {
        0x0123456789ABCDEFULL,
        0xFEDCBA9876543210ULL,
        0xA1B2C3D4E5F60718ULL
    };

    uint64_t h = hash_bytes(elem.data(), elem.size(), seeds[hash_idx % 3]);
    return static_cast<uint32_t>(h & (num_bins_ - 1));
}

bool CuckooHash::insert(const Element& elem) {
    Element current = elem;
    uint32_t kick_count = 0;
    constexpr uint32_t MAX_KICKS = 500;

    while (kick_count < MAX_KICKS) {
        // Try each of the 3 candidate bins
        for (uint32_t h = 0; h < num_hashes_; h++) {
            uint32_t bin = hash_to_bin(current, h);
            if (!bin_occupied_[bin]) {
                bins_[bin] = current;
                bin_occupied_[bin] = true;
                size_++;
                return true;
            }
        }

        // All 3 filled — randomly evict one
        uint32_t evict_hash = kick_count % num_hashes_;
        uint32_t bin = hash_to_bin(current, evict_hash);

        // But don't evict from the bin we just came from (if possible)
        // Simple approach: randomly pick and kick
        std::swap(current, bins_[bin]);
        kick_count++;
    }

    // Failed to insert — need to resize table
    return false;
}

bool CuckooHash::insert_all(const ElementSet& elements) {
    for (auto& elem : elements) {
        if (!insert(elem)) {
            std::cerr << "[CuckooHash] Insertion failed for element after "
                      << size_ << " insertions. Need larger table." << std::endl;
            return false;
        }
    }

    // Empty bins already contain DUMMY_ELEMENT by construction
    return true;
}

Element CuckooHash::get_bin(uint32_t idx) const {
    if (idx >= num_bins_) {
        throw std::out_of_range("CuckooHash::get_bin: index out of range");
    }
    return bins_[idx];
}

bool CuckooHash::is_valid_bin(uint32_t idx) const {
    if (idx >= num_bins_) return false;
    return bin_occupied_[idx];
}

} // namespace eclipse
