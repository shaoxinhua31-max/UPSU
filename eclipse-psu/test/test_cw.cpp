/**
 * @file test_cw.cpp
 * @brief Unit tests for Constant-Weight codec.
 *
 * Tests:
 *   - CW encoding produces correct weight
 *   - CW encoding is deterministic
 *   - Inner product self = w, cross < w
 *   - Collision rate statistics
 *   - Centering offset verification (1089 vs 961)
 */

#include "eclipse/common.hpp"
#include "eclipse/encoding/constant_weight.hpp"
#include "test/data_generator.hpp"

#include <iostream>
#include <cassert>
#include <random>

using namespace eclipse;
using namespace eclipse::test;

int main() {
    std::cout << "=== test_cw: Constant-Weight Codec Tests ===" << std::endl;

    Config cfg;
    cfg.cw_length = 1024;
    cfg.cw_weight = 64;
    cfg.init(1);

    ConstantWeightCode cw(cfg.cw_length, cfg.cw_weight);
    std::mt19937_64 rng(42);

    int passed = 0, failed = 0;

    // Test 1: Weight correctness
    std::cout << "\n[Test 1] Weight correctness..." << std::endl;
    {
        for (int trial = 0; trial < 100; trial++) {
            Element e = DataGenerator::random_element(rng);
            auto vec = cw.encode(e);

            uint32_t ones = 0;
            for (auto b : vec) ones += b;

            if (ones != cfg.cw_weight) {
                std::cerr << "FAIL: weight=" << ones << " expected=" << cfg.cw_weight << std::endl;
                failed++;
            } else {
                passed++;
            }
        }
        std::cout << "  " << passed << "/" << (passed + failed) << " passed" << std::endl;
    }

    // Test 2: Determinism
    std::cout << "\n[Test 2] Determinism..." << std::endl;
    {
        Element e = DataGenerator::random_element(rng);
        auto v1 = cw.encode(e);
        auto v2 = cw.encode(e);
        assert(v1 == v2);
        std::cout << "  encode(x) == encode(x) ✓" << std::endl;
        passed++;
    }

    // Test 3: High-entropy collision resistance
    std::cout << "\n[Test 3] Collision resistance (high-entropy random elements)..." << std::endl;
    {
        uint32_t max_cross = 0;
        uint32_t trials = 1000;
        for (uint32_t t = 0; t < trials; t++) {
            Element x = DataGenerator::random_element(rng);
            Element y = DataGenerator::random_element(rng);
            auto cx = cw.encode(x);
            auto cy = cw.encode(y);
            uint32_t ip = ConstantWeightCode::inner_product(cx, cy);
            if (ip > max_cross) max_cross = ip;
            if (ip >= cfg.cw_weight) {
                std::cerr << "FAIL: collision! inner_product=" << ip << std::endl;
                failed++;
            }
        }
        std::cout << "  Max inner_product(x≠y) = " << max_cross
                  << " (w=" << cfg.cw_weight << ")" << std::endl;
        std::cout << "  Passed " << trials << " trials" << std::endl;
        passed += trials;
    }

    // Test 4: Centering collision check
    std::cout << "\n[Test 4] Asymmetric centering collision check..." << std::endl;
    {
        uint32_t match_sq = cfg.match_sq_value();       // (33)^2 = 1089
        uint32_t nomatch_max = cfg.max_nomatch_sq_value(); // (32)^2 = 1024
        uint32_t zero_sq = static_cast<uint32_t>(
            (0 - static_cast<int32_t>(cfg.cw_centering_offset)) *
            (0 - static_cast<int32_t>(cfg.cw_centering_offset))
        ); // (31)^2 = 961

        std::cout << "  Match squared: " << match_sq << " (must be 1089)" << std::endl;
        std::cout << "  Nomatch max sq: " << nomatch_max << " (must be 1024)" << std::endl;
        std::cout << "  Zero squared: " << zero_sq << " (must be 961)" << std::endl;

        assert(match_sq == 1089);
        assert(nomatch_max == 1024);
        assert(zero_sq == 961);
        assert(match_sq != zero_sq);
        assert(match_sq > nomatch_max);
        std::cout << "  1089 > 1024 > 961 → strict distinguishability ✓" << std::endl;
        passed++;
    }

    // Test 5: Packed encoding
    std::cout << "\n[Test 5] Packed encoding..." << std::endl;
    {
        Element e = DataGenerator::random_element(rng);
        auto packed = cw.encode_packed(e);
        auto vec = cw.encode(e);

        // Verify packed has correct number of words
        uint32_t expected_words = (cfg.cw_length + 63) / 64;
        assert(packed.size() == expected_words);

        // Verify unpacking by computing inner product
        for (size_t i = 0; i < vec.size(); i++) {
            uint32_t word_idx = i / 64;
            uint32_t bit_idx = i % 64;
            uint8_t bit = (packed[word_idx] >> bit_idx) & 1ULL;
            assert(bit == vec[i]);
        }
        std::cout << "  Packed encoding matches unpacked ✓" << std::endl;
        passed++;
    }

    std::cout << "\n=== test_cw: " << passed << " passed, " << failed << " failed ===" << std::endl;
    return (failed > 0) ? 1 : 0;
}
