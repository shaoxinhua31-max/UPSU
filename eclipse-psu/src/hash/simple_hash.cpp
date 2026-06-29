/**
 * @file simple_hash.cpp
 * @brief Simple hashing implementation for BigHolder.
 */

#include "eclipse/hash/simple_hash.hpp"

#include <cstring>
#include <stdexcept>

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

SimpleHash::SimpleHash(uint32_t num_bins, uint32_t num_hashes)
    : num_bins_(num_bins)
    , num_hashes_(num_hashes)
{
    bins_.resize(num_bins_);
}

uint32_t SimpleHash::hash_to_bin(const Element& elem, uint32_t hash_idx) const {
    uint64_t seeds[3] = {
        0x0123456789ABCDEFULL,
        0xFEDCBA9876543210ULL,
        0xA1B2C3D4E5F60718ULL
    };

    uint64_t h = hash_bytes(elem.data(), elem.size(), seeds[hash_idx % 3]);
    return static_cast<uint32_t>(h % num_bins_); // Note: mod, not bit-mask (num_bins may not be power of 2)
}

void SimpleHash::insert_all(const ElementSet& elements) {
    total_elements_ = static_cast<uint32_t>(elements.size());

    // Place each element in ALL num_hashes_ bins
    for (auto& elem : elements) {
        for (uint32_t h = 0; h < num_hashes_; h++) {
            uint32_t bin = hash_to_bin(elem, h);
            bins_[bin].push_back(elem);
        }
    }

    // Compute max load
    max_load_ = 0;
    for (uint32_t i = 0; i < num_bins_; i++) {
        if (bins_[i].size() > max_load_) {
            max_load_ = static_cast<uint32_t>(bins_[i].size());
        }
    }
}

const std::vector<Element>& SimpleHash::get_bin(uint32_t bin_idx) const {
    if (bin_idx >= num_bins_) {
        throw std::out_of_range("SimpleHash::get_bin: index out of range");
    }
    return bins_[bin_idx];
}

} // namespace eclipse
