/**
 * @file test_empty_bucket.cpp
 * @brief Empty bucket pollution prevention test.
 *
 * Verifies that empty CuckooHash bins (filled with DUMMY_ELEMENT + 1^40 padding)
 * are correctly filtered by the 0^40 padding integrity check.
 *
 * BS-1: ~30% of CuckooHash bins are empty. Without 0^40 check, their payloads
 *       pollute the union with garbage data.
 */

#include "eclipse/common.hpp"
#include "eclipse/encoding/payload_chunker.hpp"
#include "eclipse/hash/cuckoo_hash.hpp"
#include "test/data_generator.hpp"

#include <iostream>
#include <cassert>

using namespace eclipse;
using namespace eclipse::test;

int main() {
    std::cout << "=== test_empty_bucket: Empty Bucket Pollution Prevention ===" << std::endl;

    Config cfg;
    cfg.cw_length = 1024;
    cfg.cw_weight = 64;
    cfg.small_set_size = 100;
    cfg.init(1);

    PayloadChunker chunker(cfg.payload_bits, cfg.chunk_bits);
    std::mt19937_64 rng(42);

    int passed = 0, failed = 0;

    // Test 1: Valid elements have 0^40 padding
    std::cout << "\n[Test 1] Valid elements → 0^40 padding..." << std::endl;
    {
        Element elem = DataGenerator::random_element(rng);
        auto chunks = chunker.chunk(elem, VALID_PADDING);
        auto payload = chunker.reconstruct(chunks);
        uint64_t pad = extract_padding(payload);

        assert(pad == VALID_PADDING);
        std::cout << "  Valid element: padding = 0x" << std::hex << pad
                  << std::dec << " (0^40) → INSERT ✓" << std::endl;
        passed++;
    }

    // Test 2: Dummy elements have 1^40 padding
    std::cout << "\n[Test 2] Dummy elements → 1^40 padding..." << std::endl;
    {
        auto chunks = chunker.chunk(DUMMY_ELEMENT, DUMMY_PADDING);
        auto payload = chunker.reconstruct(chunks);
        uint64_t pad = extract_padding(payload);

        assert(pad == DUMMY_PADDING);
        std::cout << "  Dummy element: padding = 0x" << std::hex << pad
                  << std::dec << " (1^40) → DISCARD ✓" << std::endl;
        passed++;
    }

    // Test 3: CuckooHash empty bins get DUMMY_ELEMENT
    std::cout << "\n[Test 3] CuckooHash empty bins filled with DUMMY_ELEMENT..." << std::endl;
    {
        ElementSet elements;
        for (int i = 0; i < 10; i++) {
            elements.insert(DataGenerator::random_element(rng));
        }

        CuckooHash ch(32, 3); // 32 bins for 10 elements → ~22 empty
        ch.insert_all(elements);

        uint32_t empty_count = 0;
        for (uint32_t b = 0; b < 32; b++) {
            if (!ch.is_valid_bin(b)) {
                empty_count++;
                Element bin_elem = ch.get_bin(b);
                assert(bin_elem == DUMMY_ELEMENT);
            }
        }

        std::cout << "  Empty bins: " << empty_count << " / 32" << std::endl;
        std::cout << "  All empty bins contain DUMMY_ELEMENT ✓" << std::endl;
        passed++;
    }

    // Test 4: Filtering: only valid elements survive 0^40 check
    std::cout << "\n[Test 4] Filtering simulation: 0^40 check discards dummies..." << std::endl;
    {
        // Simulate the decryption + filtering pipeline
        ElementSet valid_set;
        ElementSet filtered_set;
        uint32_t dummy_inserted = 0;

        // Generate valid elements
        for (int i = 0; i < 10; i++) {
            Element e = DataGenerator::random_element(rng);
            auto chunks = chunker.chunk(e, VALID_PADDING);
            auto payload = chunker.reconstruct(chunks);
            uint64_t pad = extract_padding(payload);

            if (pad == VALID_PADDING) {
                valid_set.insert(extract_element(payload));
            }
            filtered_set.insert(extract_element(payload)); // Always insert for comparison
        }

        // Generate dummy elements (simulating empty buckets)
        for (int i = 0; i < 5; i++) {
            auto chunks = chunker.chunk(DUMMY_ELEMENT, DUMMY_PADDING);
            auto payload = chunker.reconstruct(chunks);
            uint64_t pad = extract_padding(payload);

            if (pad == VALID_PADDING) {
                dummy_inserted++; // Should NEVER happen
            }
        }

        std::cout << "  Valid elements: " << valid_set.size() << std::endl;
        std::cout << "  Dummy elements with 0^40 padding: " << dummy_inserted
                  << " (should be 0)" << std::endl;

        assert(dummy_inserted == 0);
        std::cout << "  0^40 filter correctly discards all dummy elements ✓" << std::endl;
        passed++;
    }

    std::cout << "\n=== test_empty_bucket: " << passed << " passed, " << failed << " failed ==="
              << std::endl;
    return (failed > 0) ? 1 : 0;
}
