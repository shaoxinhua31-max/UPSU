/**
 * @file fhe_context.cpp
 * @brief OpenFHE BGV CryptoContext wrapper implementation.
 *
 * Configures BGV with FLEXIBLEAUTO scaling and NOISE_FLOODING_MULTIPARTY.
 */

#include "eclipse/fhe/fhe_context.hpp"

// OpenFHE includes
#include "openfhe.h"

#include <stdexcept>
#include <iostream>
#include <cstring>

namespace eclipse {

// Type aliases for clarity (only in .cpp, not exposed to headers)
using DCRTPoly    = lbcrypto::DCRTPoly;
using CryptoContext = lbcrypto::CryptoContext<DCRTPoly>;
using CCParams     = lbcrypto::CCParams<lbcrypto::CryptoContextBGVRNS>;
using PublicKey    = lbcrypto::PublicKey<DCRTPoly>;
using PrivateKey   = lbcrypto::PrivateKey<DCRTPoly>;
using Ciphertext   = lbcrypto::Ciphertext<DCRTPoly>;
using Plaintext    = lbcrypto::Plaintext;
using KeyPair      = lbcrypto::KeyPair<DCRTPoly>;

// ============================================================================
// init()
// ============================================================================

void FHEContext::init(const Config& config) {
    config_ = config;

    CCParams parameters;

    // ---- Core Parameters ----
    parameters.SetRingDim(config_.ring_dim);
    parameters.SetPlaintextModulus(config_.plaintext_modulus);
    parameters.SetMultiplicativeDepth(config_.multiplicative_depth);

    // ---- CRITICAL: Scaling Technique ----
    // FLEXIBLEAUTO automatically controls noise growth and rescaling.
    // Without this, decryption results will be garbled after >2-3 multiplications.
    parameters.SetScalingTechnique(lbcrypto::FLEXIBLEAUTO);

    // ---- CRITICAL: Multiparty Mode ----
    // NOISE_FLOODING_MULTIPARTY adds noise flooding to prevent
    // side-channel leakage during threshold decryption.
    // Without this, an attacker can recover the secret key from
    // decryption shares.
    parameters.SetMultipartyMode(lbcrypto::NOISE_FLOODING_MULTIPARTY);

    // ---- Key Switching ----
    parameters.SetKeySwitchTechnique(lbcrypto::HYBRID);

    // ---- Batch Size ----
    // Must divide ring_dim. For ring_dim=16384, batch_size=16384/2
    parameters.SetBatchSize(config_.ring_dim / 2);

    // ---- Security Level ----
    parameters.SetSecurityLevel(lbcrypto::HEStd_128_classic);

    if (config_.verbose) {
        std::cout << "[FHEContext] Generating BGV CryptoContext..." << std::endl;
        std::cout << "  RingDim=" << config_.ring_dim
                  << " PlaintextModulus=" << config_.plaintext_modulus
                  << " MultDepth=" << config_.multiplicative_depth
                  << " Scaling=FLEXIBLEAUTO"
                  << " Multiparty=NOISE_FLOODING" << std::endl;
    }

    // Generate the CryptoContext
    auto cc = lbcrypto::GenCryptoContext(parameters);

    // Enable features
    cc->Enable(lbcrypto::PKE);
    cc->Enable(lbcrypto::KEYSWITCH);
    cc->Enable(lbcrypto::LEVELEDSHE);
    cc->Enable(lbcrypto::ADVANCEDSHE);
    cc->Enable(lbcrypto::MULTIPARTY);
    cc->Enable(lbcrypto::FHE); // for EvalPoly

    // Store as void* to keep header OpenFHE-free
    cc_ = new CryptoContext(cc);

    if (config_.verbose) {
        std::cout << "[FHEContext] CryptoContext initialized successfully." << std::endl;
    }
}

// ============================================================================
// keygen()
// ============================================================================

void FHEContext::keygen() {
    if (!cc_) throw std::runtime_error("FHEContext::keygen: call init() first");

    auto& cc = *static_cast<CryptoContext*>(cc_);
    KeyPair kp = cc.KeyGen();

    pk_ = new PublicKey(kp.publicKey);
    sk_ = new PrivateKey(kp.secretKey);

    // Generate evaluation keys (for EvalMult, key switching)
    cc.EvalMultKeyGen(*static_cast<PrivateKey*>(sk_));
    cc.EvalSumKeyGen(*static_cast<PrivateKey*>(sk_));

    if (config_.verbose) {
        std::cout << "[FHEContext] Key pair generated." << std::endl;
    }
}

// ============================================================================
// encrypt / decrypt wrappers
// ============================================================================

void* FHEContext::encrypt(const std::vector<int64_t>& plain) const {
    if (!cc_ || !pk_) throw std::runtime_error("FHEContext::encrypt: not initialized");

    auto& cc = *static_cast<CryptoContext*>(cc_);
    auto& pk = *static_cast<PublicKey*>(pk_);

    Plaintext pt = cc.MakePackedPlaintext(plain);
    auto ct = cc.Encrypt(pk, pt);
    return new Ciphertext(ct);
}

void* FHEContext::encrypt_scalar(int64_t value) const {
    if (!cc_ || !pk_) throw std::runtime_error("FHEContext::encrypt_scalar: not initialized");

    auto& cc = *static_cast<CryptoContext*>(cc_);
    auto& pk = *static_cast<PublicKey*>(pk_);

    // Create a plaintext with 'value' in all SIMD slots
    uint32_t batch_size = config_.ring_dim / 2;
    std::vector<int64_t> plain(batch_size, value);

    Plaintext pt = cc.MakePackedPlaintext(plain);
    auto ct = cc.Encrypt(pk, pt);
    return new Ciphertext(ct);
}

std::vector<int64_t> FHEContext::decrypt(void* ciphertext) const {
    if (!cc_ || !sk_) throw std::runtime_error("FHEContext::decrypt: no secret key");

    auto& cc = *static_cast<CryptoContext*>(cc_);
    auto& sk = *static_cast<PrivateKey*>(sk_);
    auto& ct = *static_cast<Ciphertext*>(ciphertext);

    Plaintext pt;
    cc.Decrypt(sk, ct, &pt);
    return pt->GetPackedValue();
}

void* FHEContext::encrypt_zero() const {
    return encrypt_scalar(0);
}

// ============================================================================
// Homomorphic Operations
// ============================================================================

void* FHEContext::eval_add(void* ct_a, void* ct_b) const {
    auto& cc = *static_cast<CryptoContext*>(cc_);
    auto& a = *static_cast<Ciphertext*>(ct_a);
    auto& b = *static_cast<Ciphertext*>(ct_b);
    auto result = cc.EvalAdd(a, b);
    return new Ciphertext(result);
}

void* FHEContext::eval_add_plain(void* ct, const std::vector<int64_t>& pt) const {
    auto& cc = *static_cast<CryptoContext*>(cc_);
    auto& c = *static_cast<Ciphertext*>(ct);
    Plaintext plain = cc.MakePackedPlaintext(pt);
    auto result = cc.EvalAdd(c, plain);
    return new Ciphertext(result);
}

void* FHEContext::eval_mult_plain(void* ct, const std::vector<int64_t>& pt) const {
    auto& cc = *static_cast<CryptoContext*>(cc_);
    auto& c = *static_cast<Ciphertext*>(ct);
    Plaintext plain = cc.MakePackedPlaintext(pt);
    auto result = cc.EvalMult(c, plain);
    return new Ciphertext(result);
}

void* FHEContext::eval_mult(void* ct_a, void* ct_b) const {
    auto& cc = *static_cast<CryptoContext*>(cc_);
    auto& a = *static_cast<Ciphertext*>(ct_a);
    auto& b = *static_cast<Ciphertext*>(ct_b);
    auto result = cc.EvalMult(a, b);
    return new Ciphertext(result);
}

void* FHEContext::eval_poly(void* ct, const std::vector<int64_t>& coefficients) const {
    auto& cc = *static_cast<CryptoContext*>(cc_);
    auto& c = *static_cast<Ciphertext*>(ct);
    // EvalPoly uses Paterson-Stockmeyer internally
    auto result = cc.EvalPoly(c, coefficients);
    return new Ciphertext(result);
}

void* FHEContext::eval_inner_product(const std::vector<int64_t>& pt_vec,
                                      const std::vector<void*>& ct_vec) const {
    if (pt_vec.empty() || ct_vec.empty()) {
        throw std::runtime_error("eval_inner_product: empty input");
    }
    if (pt_vec.size() != ct_vec.size()) {
        throw std::runtime_error("eval_inner_product: size mismatch");
    }

    // ct_sum = Σ pt[i] * ct[i]
    // Start with Enc(0)
    void* ct_sum = encrypt_zero();

    for (size_t i = 0; i < pt_vec.size(); i++) {
        if (pt_vec[i] == 0) continue; // Skip zero plaintext coefficients

        void* ct_masked = eval_mult_plain(ct_vec[i],
                            std::vector<int64_t>(config_.ring_dim / 2, pt_vec[i]));
        void* ct_new_sum = eval_add(ct_sum, ct_masked);

        // Clean up intermediate ciphertexts
        delete static_cast<Ciphertext*>(ct_masked);
        delete static_cast<Ciphertext*>(ct_sum);

        ct_sum = ct_new_sum;
    }

    return ct_sum;
}

void* FHEContext::eval_sub_plain_scalar(void* ct, int64_t scalar) const {
    auto& cc = *static_cast<CryptoContext*>(cc_);
    auto& c = *static_cast<Ciphertext*>(ct);
    uint32_t batch_size = config_.ring_dim / 2;
    std::vector<int64_t> pt(batch_size, -scalar);
    Plaintext plain = cc.MakePackedPlaintext(pt);
    auto result = cc.EvalAdd(c, plain);
    return new Ciphertext(result);
}

void* FHEContext::eval_add_plain_scalar(void* ct, int64_t scalar) const {
    auto& cc = *static_cast<CryptoContext*>(cc_);
    auto& c = *static_cast<Ciphertext*>(ct);
    uint32_t batch_size = config_.ring_dim / 2;
    std::vector<int64_t> pt(batch_size, scalar);
    Plaintext plain = cc.MakePackedPlaintext(pt);
    auto result = cc.EvalAdd(c, plain);
    return new Ciphertext(result);
}

// ============================================================================
// Noise & Level Monitoring
// ============================================================================

double FHEContext::get_noise_estimate(void* ct) const {
    // OpenFHE doesn't directly expose noise estimate in all versions.
    // Use level as a proxy for remaining noise budget.
    // return cc->GetDecryptionNoise(ct) if available.
    return static_cast<double>(get_level(ct));
}

uint32_t FHEContext::get_level(void* ct) const {
    auto& c = *static_cast<Ciphertext*>(ct);
    return c->GetLevel();
}

} // namespace eclipse
