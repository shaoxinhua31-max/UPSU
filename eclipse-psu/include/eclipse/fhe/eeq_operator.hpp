#pragma once
/**
 * @file eeq_operator.hpp
 * @brief Efficient Arithmetic Constant-weight Equality (EEQ) operator.
 *
 * The core cryptographic primitive of Eclipse-PSU.
 *
 * Protocol (per Algorithm in NDSS 2026 cwPSU Section V):
 *   Algorithm 1: Masked Inner Product
 *     ct_masked[i] = small_cw[i] * big_ct[i]    (pt×ct, zero depth)
 *     ct_sum = Σ ct_masked[i]                   (homomorphic add, zero depth)
 *     ct_sum encrypts value in [0, w]
 *
 *   Algorithm 2: Asymmetric Centering
 *     offset = w/2 - 1 = 31                     (NOT w/2 = 32!)
 *     ct_centered = ct_sum - offset             (pt subtraction, zero depth)
 *     Match:   k=64 → k'=33
 *     NoMatch: k∈[0,63] → k'∈[-31, 32]
 *
 *   Algorithm 3: Squaring
 *     ct_sq = ct_centered * ct_centered         (1 multiplication depth)
 *     Match:   (33)² = 1089
 *     NoMatch: max = (32)² = 1024
 *     1089 > 1024 ⇒ strictly distinguishable!
 *
 *   Algorithm 4: Equality Polynomial via EvalPoly
 *     P(1089) = 1 (match/intersection)
 *     P(s) = 0 for all s ≤ 1024 (no match)
 *     Degree = 34, Paterson-Stockmeyer ≈ √34 ≈ 6 non-scalar mults
 *     Uses cryptoContext->EvalPoly(ct_sq, coefficients)
 *
 * Output: ct_match encrypts 1 (intersection) or 0 (new element)
 */

#include "eclipse/common.hpp"
#include <vector>

namespace eclipse {

class FHEContext; // forward

class EEQOperator {
public:
    EEQOperator() = default;

    /**
     * Initialize the EEQ operator.
     * Pre-computes the equality polynomial coefficients.
     *
     * @param ctx  Initialized FHE context
     * @param cfg  Protocol configuration (for w, plaintext_modulus)
     */
    void init(const FHEContext& ctx, const Config& cfg);

    /**
     * Execute the full EEQ pipeline on a single bin.
     *
     * @param small_cw_plain  SmallHolder's plaintext CW (length L, values 0/1)
     * @param big_ct_vec      BigHolder's encrypted CW vector (length L ciphertexts)
     * @return                ct_match: encrypts 1 (match) or 0 (no match)
     */
    void* compute(const BinaryVector& small_cw_plain,
                  const std::vector<void*>& big_ct_vec) const;

    /**
     * Execute EEQ using packed codewords (for SIMD batch processing).
     *
     * @param small_cw_packed  SmallHolder's packed CW bits
     * @param big_ct_vec       BigHolder's encrypted CW bits (L ciphertexts)
     * @return                 ct_match ciphertext
     */
    void* compute_packed(const std::vector<uint64_t>& small_cw_packed,
                         const std::vector<void*>& big_ct_vec) const;

    /**
     * Get the pre-computed polynomial coefficients.
     * P(s): P(1089)=1, P(s≤1024)=0, degree=34.
     */
    const std::vector<int64_t>& polynomial_coefficients() const { return poly_coeffs_; }

    /**
     * Get the centering offset (w/2 - 1).
     */
    uint32_t centering_offset() const { return centering_offset_; }

private:
    const FHEContext* ctx_ = nullptr;
    Config            config_;
    uint32_t          centering_offset_ = 31;
    std::vector<int64_t> poly_coeffs_;  // Pre-computed equality polynomial coefficients

    /**
     * Generate the equality polynomial coefficients.
     *
     * Domain: squared centered inner product values
     *   {0², 1², 2², ..., 33²} = {0, 1, 4, 9, ..., 1089}
     *
     * Target:
     *   P(1089) = 1  (match)
     *   P(s) = 0     for all s ∈ {0, 1, 4, ..., 1024} (no match)
     *
     * Uses Lagrange interpolation over the 34 distinct squared values,
     * modulo plaintext_modulus.
     */
    std::vector<int64_t> generate_equality_polynomial(uint32_t w,
                                                       uint32_t plaintext_modulus) const;
};

} // namespace eclipse
