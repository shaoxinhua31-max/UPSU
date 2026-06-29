/**
 * @file data_generator.hpp
 * @brief Test data generator with high-entropy random elements and forced intersection.
 *
 * CRITICAL: In 128-bit random space, intersection probability between independently
 * generated sets is effectively zero. We MUST inject a controlled ratio of common
 * elements to verify EEQ match + collapse logic.
 *
 * Also generates full-entropy random blocks (not low-entropy small integers) to
 * expose slicing/ordering bugs.
 */

#pragma once

#include "eclipse/common.hpp"
#include <vector>
#include <random>
#include <algorithm>
#include <unordered_set>
#include <cstdint>
#include <cstring>

namespace eclipse {
namespace test {

struct TestData {
    ElementSet big_set;                         // BigHolder's elements
    std::vector<ElementSet> small_sets;         // Each SmallHolder's elements
    ElementSet ground_truth_union;              // Expected union (for verification)
    float        intersection_ratio = 0.0f;     // Actual intersection ratio
};

// Hash for Element to use in unordered_set
struct ElementHash {
    size_t operator()(const Element& e) const {
        size_t h = 0;
        for (size_t i = 0; i < sizeof(Element); i += sizeof(size_t)) {
            size_t chunk = 0;
            std::memcpy(&chunk, e.data() + i, std::min(sizeof(size_t), sizeof(Element) - i));
            h ^= chunk + 0x9e3779b9 + (h << 6) + (h >> 2);
        }
        return h;
    }
};

using ElementSet = std::unordered_set<Element, ElementHash>;

class DataGenerator {
public:
    /**
     * Generate test data with forced intersection.
     *
     * @param big_size            Number of elements in BigHolder's set
     * @param small_size          Number of elements in each SmallHolder's set
     * @param num_small_holders   Number of SmallHolders
     * @param intersection_ratio  Fraction of SmallHolder elements also in BigHolder
     * @param seed                RNG seed for reproducibility
     * @return                    TestData with sets and ground truth union
     */
    static TestData generate(size_t big_size,
                             size_t small_size,
                             size_t num_small_holders,
                             float intersection_ratio,
                             uint32_t seed = 0);

    /**
     * Generate a single high-entropy random element.
     * Uses mt19937_64 to fill all 16 bytes — NO low-entropy small integers!
     */
    static Element random_element(std::mt19937_64& rng);

    /**
     * Generate a set of n high-entropy random elements.
     */
    static ElementSet random_set(size_t n, std::mt19937_64& rng);

private:
    /**
     * Sample `count` elements from `source` without replacement.
     */
    static ElementSet sample(const ElementSet& source, size_t count, std::mt19937_64& rng);
};

// ============================================================================
// Implementation (inline for header-only test utility)
// ============================================================================

inline TestData DataGenerator::generate(
    size_t big_size, size_t small_size, size_t num_small_holders,
    float intersection_ratio, uint32_t seed)
{
    std::mt19937_64 rng(seed);

    TestData data;
    data.intersection_ratio = intersection_ratio;

    // Step 1: Generate BigHolder's full-entropy random elements
    data.big_set = random_set(big_size, rng);

    // Step 2: Initialize ground truth union = BigHolder's set
    data.ground_truth_union = data.big_set;

    // Step 3: For each SmallHolder, generate set with forced intersection
    size_t intersect_count = static_cast<size_t>(small_size * intersection_ratio);
    size_t unique_count = small_size - intersect_count;

    data.small_sets.resize(num_small_holders);

    for (size_t i = 0; i < num_small_holders; i++) {
        ElementSet small_set;

        // Sample intersection elements from BigHolder's set
        if (intersect_count > 0) {
            ElementSet common = sample(data.big_set, intersect_count, rng);
            for (auto& elem : common) {
                small_set.insert(elem);
            }
        }

        // Generate unique elements (high-entropy)
        ElementSet unique = random_set(unique_count, rng);
        for (auto& elem : unique) {
            small_set.insert(elem);
            // Also add to ground truth union
            data.ground_truth_union.insert(elem);
        }

        data.small_sets[i] = std::move(small_set);
    }

    return data;
}

inline Element DataGenerator::random_element(std::mt19937_64& rng) {
    Element elem{};
    // Fill ALL 16 bytes with random data — every byte, every bit
    // This ensures all 9 payload chunks contain non-zero data,
    // exposing any slicing/reconstruction bugs.
    for (auto& byte : elem) {
        byte = static_cast<uint8_t>(rng() & 0xFF);
    }
    return elem;
}

inline ElementSet DataGenerator::random_set(size_t n, std::mt19937_64& rng) {
    ElementSet s;
    s.reserve(n);
    for (size_t i = 0; i < n; i++) {
        s.insert(random_element(rng));
    }
    return s;
}

inline ElementSet DataGenerator::sample(const ElementSet& source,
                                         size_t count, std::mt19937_64& rng) {
    std::vector<Element> elements(source.begin(), source.end());
    std::shuffle(elements.begin(), elements.end(), rng);

    ElementSet result;
    for (size_t i = 0; i < std::min(count, elements.size()); i++) {
        result.insert(elements[i]);
    }
    return result;
}

} // namespace test
} // namespace eclipse
