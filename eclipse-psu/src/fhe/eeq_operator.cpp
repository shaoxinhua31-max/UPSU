/**
 * @file eeq_operator.cpp
 * @brief EEQ (Efficient Arithmetic Constant-weight Equality) operator implementation.
 *
 * Core cryptographic primitive:
 *   1. Inner product (pt×ct, zero depth)
 *   2. Asymmetric centering (offset = w/2 - 1)
 *   3. Squaring (1 mult depth)
 *   4. Equality polynomial via EvalPoly (Paterson-Stockmeyer, ~6 mult depth)
 *
 * P(1089) = 1 (match), P(s) = 0 for all s ≤ 1024 (no match)
 */

#include "eclipse/fhe/eeq_operator.hpp"
#include "eclipse/fhe/fhe_context.hpp"
#include "eclipse/encoding/constant_weight.hpp"

#include "openfhe.h"

#include <stdexcept>
#include <iostream>
#include <set>
#include <algorithm>
#include <cmath>

namespace eclipse {

using DCRTPoly    = lbcrypto::DCRTPoly;
using Ciphertext  = lbcrypto::Ciphertext<DCRTPoly>;

// ============================================================================
// init()
// ============================================================================

void EEQOperator::init(const FHEContext& ctx, const Config& cfg) {
    ctx_ = &ctx;
    config_ = cfg;
    centering_offset_ = cfg.cw_centering_offset; // w/2 - 1 = 31

    // Pre-compute the equality polynomial coefficients
    poly_coeffs_ = generate_equality_polynomial(cfg.cw_weight, cfg.plaintext_modulus);

    if (cfg.verbose) {
        std::cout << "[EEQOperator] Initialized." << std::endl;
        std::cout << "  w = " << cfg.cw_weight
                  << ", centering offset = " << centering_offset_ << std::endl;
        std::cout << "  Match squared value = " << cfg.match_sq_value()
                  << ", No-match max squared = " << cfg.max_nomatch_sq_value() << std::endl;
        std::cout << "  Polynomial degree = " << (poly_coeffs_.size() - 1) << std::endl;
    }
}

// ============================================================================
// compute() — Full EEQ pipeline
// ============================================================================

void* EEQOperator::compute(const BinaryVector& small_cw_plain,
                            const std::vector<void*>& big_ct_vec) const {
    if (!ctx_) throw std::runtime_error("EEQOperator::compute: not initialized");
    if (small_cw_plain.size() != big_ct_vec.size()) {
        throw std::invalid_argument("EEQOperator::compute: CW length mismatch");
    }

    const FHEContext& ctx = *ctx_;

    // ---- Algorithm 1: Masked Inner Product ----
    // ct_sum = Σ small_cw[i] * big_ct[i]
    uint32_t batch_size = config_.ring_dim / 2;
    void* ct_sum = ctx.encrypt_zero();

    for (size_t i = 0; i < small_cw_plain.size(); i++) {
        if (small_cw_plain[i] == 0) continue;

        // pt×ct multiplication (zero depth cost)
        void* ct_masked = ctx.eval_mult_plain(big_ct_vec[i],
                            std::vector<int64_t>(batch_size, small_cw_plain[i]));
        void* ct_new_sum = ctx.eval_add(ct_sum, ct_masked);

        delete static_cast<Ciphertext*>(ct_masked);
        delete static_cast<Ciphertext*>(ct_sum);
        ct_sum = ct_new_sum;
    }

    // ---- Algorithm 2: Asymmetric Centering ----
    // ct_centered = ct_sum - (w/2 - 1)
    // offset = 31, centering via adding -(offset)
    void* ct_centered = ctx.eval_sub_plain_scalar(ct_sum, centering_offset_);
    delete static_cast<Ciphertext*>(ct_sum);

    // ---- Algorithm 3: Squaring ----
    // ct_sq = ct_centered * ct_centered (consumes 1 mult depth)
    void* ct_sq = ctx.eval_mult(ct_centered, ct_centered);
    delete static_cast<Ciphertext*>(ct_centered);

    // ---- Level Monitoring (BS-3) ----
    if (config_.verbose) {
        uint32_t level_before = ctx.get_level(ct_sq);
        std::cout << "[EEQ] Level before EvalPoly: " << level_before << std::endl;
    }

    // ---- Algorithm 4: Equality Polynomial via EvalPoly ----
    void* ct_match = ctx.eval_poly(ct_sq, poly_coeffs_);
    delete static_cast<Ciphertext*>(ct_sq);

    if (config_.verbose) {
        uint32_t level_after = ctx.get_level(ct_match);
        std::cout << "[EEQ] Level after EvalPoly: " << level_after;
        // Calculate consumption
        std::cout << " (EvalPoly consumed ≈" << (config_.multiplicative_depth - level_after)
                  << " levels)" << std::endl;
    }

    return ct_match;
}

// ============================================================================
// compute_packed() — SIMD batch EEQ
// ============================================================================

void* EEQOperator::compute_packed(const std::vector<uint64_t>& small_cw_packed,
                                   const std::vector<void*>& big_ct_vec) const {
    if (!ctx_) throw std::runtime_error("EEQOperator::compute_packed: not initialized");

    // Unpack the constant-weight codeword from packed representation
    uint32_t L = config_.cw_length;
    BinaryVector small_cw(L, 0);

    for (uint32_t i = 0; i < L; i++) {
        uint32_t word_idx = i / 64;
        uint32_t bit_idx  = i % 64;
        if (word_idx < small_cw_packed.size()) {
            small_cw[i] = (small_cw_packed[word_idx] >> bit_idx) & 1ULL;
        }
    }

    return compute(small_cw, big_ct_vec);
}

// ============================================================================
// generate_equality_polynomial() — Lagrange interpolation
// ============================================================================

std::vector<int64_t> EEQOperator::generate_equality_polynomial(
    uint32_t w, uint32_t plaintext_modulus) const
{
    // Domain: squared values of centered inner products
    //   Match:    (w - (w/2 - 1))^2 = (w/2 + 1)^2 = (33)^2 = 1089
    //   NoMatch:  k ∈ [0, w-1], k' = k - (w/2 - 1), s = k'^2
    //             max no-match = (w/2)^2 = 32^2 = 1024
    //
    // All possible squared values: {0², 1², 2², ..., 33²}
    //   = {0, 1, 4, 9, 16, 25, 36, 49, 64, 81, 100, 121, 144, 169, 196,
    //      225, 256, 289, 324, 361, 400, 441, 484, 529, 576, 625, 676,
    //      729, 784, 841, 900, 961, 1024, 1089}
    //
    // Target: P(1089) = 1, P(s) = 0 for all other s

    int64_t mod = static_cast<int64_t>(plaintext_modulus);
    int64_t match_val = static_cast<int64_t>((w - (w / 2 - 1)) * (w - (w / 2 - 1)));
    int64_t max_nomatch = static_cast<int64_t>((w / 2) * (w / 2));

    // Collect all distinct squared values
    std::set<int64_t> squared_values;
    int64_t half_w = static_cast<int64_t>(w / 2);
    for (int64_t k = -half_w; k <= half_w + 1; k++) {
        squared_values.insert((k * k) % mod);
    }

    // Build Lagrange interpolation
    std::vector<int64_t> x_vals(squared_values.begin(), squared_values.end());
    size_t degree = x_vals.size();
    // Polynomial degree = degree - 1 (e.g., 34 points → degree 33)

    // Compute Lagrange coefficients for:
    //   P(x) = Σ target[i] * L_i(x)
    // where L_i(x) = Π_{j≠i} (x - x_j) / (x_i - x_j)
    //
    // For each x_i, compute L_i fully expanded as coefficient vector.

    // Start with zero polynomial
    std::vector<int64_t> poly(degree, 0);

    for (size_t i = 0; i < degree; i++) {
        int64_t target = (x_vals[i] == match_val) ? 1 : 0;
        if (target == 0) continue; // Skip zero terms

        // Build L_i(x) = Π_{j≠i} (x - x_j) / Π_{j≠i} (x_i - x_j)
        // numerator polynomial: Π_{j≠i} (x - x_j)
        std::vector<int64_t> numerator = {1}; // Start with constant 1

        for (size_t j = 0; j < degree; j++) {
            if (j == i) continue;

            // Multiply numerator by (x - x_j)
            // Current numerator: a_0 + a_1*x + a_2*x^2 + ...
            // Multiply by (x - x_j): new_k = old_{k-1} - x_j * old_k
            std::vector<int64_t> new_num(numerator.size() + 1, 0);
            for (size_t k = 0; k < numerator.size(); k++) {
                int64_t val = numerator[k];
                // x * a_k → new_num[k+1] += a_k
                new_num[k + 1] = (new_num[k + 1] + val) % mod;
                // -x_j * a_k → new_num[k] += -x_j * a_k
                int64_t sub = ((-x_vals[j] % mod) + mod) % mod;
                new_num[k] = (new_num[k] + (sub * val) % mod) % mod;
            }
            numerator = std::move(new_num);
        }

        // denominator: d_i = Π_{j≠i} (x_i - x_j)
        int64_t denominator = 1;
        for (size_t j = 0; j < degree; j++) {
            if (j == i) continue;
            int64_t diff = (x_vals[i] - x_vals[j]) % mod;
            if (diff < 0) diff += mod;
            denominator = (denominator * diff) % mod;
        }

        // Modular inverse of denominator (Fermat's little theorem)
        int64_t denom_inv = 1;
        {
            int64_t base = denominator;
            int64_t exp = mod - 2; // mod is prime
            while (exp > 0) {
                if (exp & 1) denom_inv = (denom_inv * base) % mod;
                base = (base * base) % mod;
                exp >>= 1;
            }
        }

        // L_i(x) = numerator / denominator = numerator * denom_inv
        for (size_t k = 0; k < numerator.size(); k++) {
            numerator[k] = (numerator[k] * denom_inv) % mod;
            if (numerator[k] < 0) numerator[k] += mod;
        }

        // Add L_i(x) to the polynomial: P(x) = Σ target[i] * L_i(x)
        // target[i] = 1 for match_val, so just add
        for (size_t k = 0; k < numerator.size(); k++) {
            if (k < poly.size()) {
                poly[k] = (poly[k] + numerator[k]) % mod;
            } else {
                poly.push_back(numerator[k] % mod);
            }
        }
    }

    // Trim trailing zeros
    while (poly.size() > 1 && poly.back() == 0) {
        poly.pop_back();
    }

    // Ensure all coefficients are in [0, mod-1]
    for (auto& c : poly) {
        if (c < 0) c += mod;
        c %= mod;
    }

    return poly;
}

} // namespace eclipse
