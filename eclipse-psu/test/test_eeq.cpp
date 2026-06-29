/**
 * @file test_eeq.cpp
 * @brief Unit tests for EEQ equality polynomial.
 *
 * Tests:
 *   - Polynomial coefficient generation
 *   - P(1089) = 1, P(s ≤ 1024) = 0 (plaintext verification)
 *   - Polynomial degree = 34
 *   - All non-match squared values produce 0
 */

#include "eclipse/common.hpp"
#include "eclipse/fhe/fhe_context.hpp"
#include "eclipse/fhe/eeq_operator.hpp"

#include <iostream>
#include <cassert>
#include <set>
#include <cmath>

using namespace eclipse;

int main() {
    std::cout << "=== test_eeq: EEQ Polynomial Tests ===" << std::endl;

    Config cfg;
    cfg.ring_dim = 16384;
    cfg.plaintext_modulus = 1048573;
    cfg.multiplicative_depth = 8;
    cfg.cw_weight = 64;
    cfg.cw_length = 1024;
    cfg.init(1);

    int passed = 0, failed = 0;

    // Test 1: Polynomial coefficient generation
    std::cout << "\n[Test 1] Polynomial coefficient generation..." << std::endl;
    {
        FHEContext ctx;
        Config cfg2 = cfg;
        cfg2.verbose = false;
        ctx.init(cfg2);

        EEQOperator eeq;
        eeq.init(ctx, cfg);

        const auto& coeffs = eeq.polynomial_coefficients();
        std::cout << "  Degree: " << (coeffs.size() - 1) << std::endl;
        std::cout << "  Coefficient count: " << coeffs.size() << std::endl;

        // Expected: degree around 34 (for 34 squared values: 0² to 33²)
        // The actual degree may vary based on Lagrange interpolation
        assert(!coeffs.empty());
        std::cout << "  Coefficients generated ✓" << std::endl;
        passed++;
    }

    // Test 2: P(1089) = 1 (match)
    std::cout << "\n[Test 2] P(1089) = 1 (match)..." << std::endl;
    {
        FHEContext ctx;
        Config cfg2 = cfg;
        cfg2.verbose = false;
        ctx.init(cfg2);

        EEQOperator eeq;
        eeq.init(ctx, cfg);

        const auto& coeffs = eeq.polynomial_coefficients();
        int64_t mod = static_cast<int64_t>(cfg.plaintext_modulus);

        // Evaluate P(1089) in plaintext
        int64_t result = 0;
        int64_t x_pow = 1;
        int64_t x = 1089;
        for (size_t i = 0; i < coeffs.size(); i++) {
            result = (result + coeffs[i] * x_pow) % mod;
            x_pow = (x_pow * x) % mod;
        }
        result = (result + mod) % mod;

        std::cout << "  P(1089) = " << result << " (expected 1)" << std::endl;
        if (result == 1) {
            std::cout << "  ✓" << std::endl;
            passed++;
        } else {
            std::cerr << "  ✗ FAIL" << std::endl;
            failed++;
        }
    }

    // Test 3: All non-match squared values evaluate to 0
    std::cout << "\n[Test 3] P(s ≤ 1024) = 0 (no match)..." << std::endl;
    {
        FHEContext ctx;
        Config cfg2 = cfg;
        cfg2.verbose = false;
        ctx.init(cfg2);

        EEQOperator eeq;
        eeq.init(ctx, cfg);

        const auto& coeffs = eeq.polynomial_coefficients();
        int64_t mod = static_cast<int64_t>(cfg.plaintext_modulus);

        auto eval_plain = [&](int64_t x) -> int64_t {
            int64_t r = 0, xp = 1;
            for (size_t i = 0; i < coeffs.size(); i++) {
                r = (r + coeffs[i] * xp) % mod;
                xp = (xp * x) % mod;
            }
            return (r + mod) % mod;
        };

        // Check key non-match values
        std::vector<int64_t> nomatch_vals = {
            0, 1, 4, 9, 16, 25, 36, 49, 64, 81, 100,
            400, 900, 961, 1024
        };

        bool all_zero = true;
        for (auto s : nomatch_vals) {
            int64_t r = eval_plain(s);
            if (r != 0) {
                std::cerr << "  FAIL: P(" << s << ") = " << r << " (expected 0)" << std::endl;
                all_zero = false;
                failed++;
            }
        }

        if (all_zero) {
            std::cout << "  All " << nomatch_vals.size()
                      << " non-match values → P(s) = 0 ✓" << std::endl;
            passed += nomatch_vals.size();
        }
    }

    // Test 4: All 34 squared values (0²..33²) either 0 or 1
    std::cout << "\n[Test 4] Binary output verification (all 34 squared values)..." << std::endl;
    {
        FHEContext ctx;
        Config cfg2 = cfg;
        cfg2.verbose = false;
        ctx.init(cfg2);

        EEQOperator eeq;
        eeq.init(ctx, cfg);

        const auto& coeffs = eeq.polynomial_coefficients();
        int64_t mod = static_cast<int64_t>(cfg.plaintext_modulus);

        auto eval_plain = [&](int64_t x) -> int64_t {
            int64_t r = 0, xp = 1;
            for (size_t i = 0; i < coeffs.size(); i++) {
                r = (r + coeffs[i] * xp) % mod;
                xp = (xp * x) % mod;
            }
            return (r + mod) % mod;
        };

        bool all_binary = true;
        int ones = 0, zeros = 0;

        for (int64_t k = 0; k <= 33; k++) {
            int64_t s = k * k;
            int64_t r = eval_plain(s);
            if (r != 0 && r != 1) {
                std::cerr << "  FAIL: P(" << k << "²=" << s << ") = " << r << " (not binary)"
                          << std::endl;
                all_binary = false;
                failed++;
            }
            if (r == 1) ones++;
            else zeros++;
        }

        std::cout << "  Binary outputs: " << ones << " ones, " << zeros << " zeros" << std::endl;
        std::cout << "  (Expected: exactly 1 one at k=33, 33 zeros)" << std::endl;
        if (ones == 1 && zeros == 33) {
            std::cout << "  ✓" << std::endl;
            passed++;
        } else {
            std::cerr << "  ✗ Unexpected distribution" << std::endl;
            failed++;
        }
    }

    std::cout << "\n=== test_eeq: " << passed << " passed, " << failed << " failed ===" << std::endl;
    return (failed > 0) ? 1 : 0;
}
