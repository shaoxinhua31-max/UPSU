#pragma once
/**
 * @file fhe_context.hpp
 * @brief OpenFHE CryptoContext wrapper for Eclipse-PSU.
 *
 * Configures BGV with:
 *   - FLEXIBLEAUTO scaling technique (auto noise control)
 *   - NOISE_FLOODING_MULTIPARTY mode (prevent decryption side-channel)
 *   - HYBRID key switching
 *
 * CRITICAL: Without FLEXIBLEAUTO and NOISE_FLOODING_MULTIPARTY,
 * decryption results will be garbled.
 */

#include "eclipse/common.hpp"

// OpenFHE forward declarations
// (actual includes in .cpp to keep headers lightweight)

namespace eclipse {

class FHEContext {
public:
    FHEContext() = default;
    ~FHEContext() = default;

    /**
     * Initialize BGV CryptoContext with the given configuration.
     *
     * Sets up:
     *   - CCParams<CryptoContextBGVRNS>
     *   - MULTIPARTY mode with NOISE_FLOODING
     *   - FLEXIBLEAUTO scaling
     *   - HYBRID key switching
     *
     * @param config  Eclipse-PSU configuration
     */
    void init(const Config& config);

    /**
     * Generate a key pair.
     * In threshold mode, use DKGManager instead.
     */
    void keygen();

    /**
     * Encrypt a plaintext vector.
     * @param plain  Vector of integer values (one per SIMD slot)
     * @return       Fresh ciphertext
     */
    void* encrypt(const std::vector<int64_t>& plain) const;

    /**
     * Encrypt a single plaintext value into all SIMD slots.
     */
    void* encrypt_scalar(int64_t value) const;

    /**
     * Decrypt a ciphertext to plaintext vector.
     */
    std::vector<int64_t> decrypt(void* ciphertext) const;

    /**
     * Encrypt zero (for Mix-Net noise injection).
     */
    void* encrypt_zero() const;

    /**
     * Add two ciphertexts: ct_a + ct_b (homomorphic addition).
     */
    void* eval_add(void* ct_a, void* ct_b) const;

    /**
     * Add a plaintext to a ciphertext: ct + pt.
     */
    void* eval_add_plain(void* ct, const std::vector<int64_t>& pt) const;

    /**
     * Multiply ciphertext by plaintext: ct * pt (no depth cost).
     */
    void* eval_mult_plain(void* ct, const std::vector<int64_t>& pt) const;

    /**
     * Multiply two ciphertexts: ct_a * ct_b (consumes 1 depth level).
     */
    void* eval_mult(void* ct_a, void* ct_b) const;

    /**
     * Evaluate a polynomial on a ciphertext using Paterson-Stockmeyer.
     * @param ct            Input ciphertext
     * @param coefficients  Polynomial coefficients [c0, c1, ..., cd]
     * @return              P(ct)
     */
    void* eval_poly(void* ct, const std::vector<int64_t>& coefficients) const;

    /**
     * Compute inner product of plaintext and ciphertext vectors.
     * ct_sum = Σ pt[i] * ct[i]  (homomorphic dot product, zero depth cost)
     *
     * @param pt_vec  Plaintext values (size L)
     * @param ct_vec  Ciphertexts (size L)
     * @return        Ciphertext encrypting inner product
     */
    void* eval_inner_product(const std::vector<int64_t>& pt_vec,
                              const std::vector<void*>& ct_vec) const;

    /**
     * Subtract a plaintext from a ciphertext: ct - pt_scalar (scalar value).
     */
    void* eval_sub_plain_scalar(void* ct, int64_t scalar) const;

    /**
     * Add a plaintext scalar to a ciphertext.
     */
    void* eval_add_plain_scalar(void* ct, int64_t scalar) const;

    /**
     * Get the current noise estimate (for monitoring).
     */
    double get_noise_estimate(void* ct) const;

    /**
     * Get the current multiplicative level (for EvalPoly monitoring).
     */
    uint32_t get_level(void* ct) const;

    // ---- Accessors ----
    const Config& config() const { return config_; }

private:
    Config config_;
    // Internal OpenFHE context is stored as void* to avoid heavy includes
    // in headers. Actual type: lbcrypto::CryptoContext<lbcrypto::DCRTPoly>
    void* cc_ = nullptr; // CryptoContext<DCRTPoly>*
    void* pk_ = nullptr; // PublicKey<DCRTPoly>*
    void* sk_ = nullptr; // PrivateKey<DCRTPoly>*

    void* get_cc() const { return cc_; }
};

} // namespace eclipse
