/**
 * @file mix_net.cpp
 * @brief Mix-Net implementation: array-level shuffle + Enc(0) injection.
 */

#include "eclipse/protocol/mix_net.hpp"
#include "eclipse/fhe/fhe_context.hpp"

#include <random>
#include <stdexcept>
#include <cassert>
#include <iostream>

namespace eclipse {

void MixNet::init(const FHEContext& ctx, size_t noise_pool_size) {
    ctx_ = &ctx;

    // Pre-generate Enc(0) noise pool
    zero_noise_pool_.reserve(noise_pool_size);
    for (size_t i = 0; i < noise_pool_size; i++) {
        zero_noise_pool_.push_back(ctx_->encrypt_zero());
    }
    noise_idx_ = 0;

    if (ctx_->config().verbose) {
        std::cout << "[MixNet] Initialized with " << noise_pool_size
                  << " Enc(0) noise ciphertexts." << std::endl;
    }
}

void* MixNet::next_zero_noise() {
    if (noise_idx_ >= zero_noise_pool_.size()) {
        // Pool exhausted, generate more
        for (size_t i = 0; i < 256; i++) {
            zero_noise_pool_.push_back(ctx_->encrypt_zero());
        }
    }
    return zero_noise_pool_[noise_idx_++];
}

void MixNet::shuffle(std::vector<std::vector<void*>>& pool,
                      const Permutation& permutation) {
    if (!ctx_) throw std::runtime_error("MixNet::shuffle: not initialized");
    if (pool.size() != permutation.size()) {
        throw std::invalid_argument("MixNet::shuffle: pool size != permutation size");
    }

    // Step 1: Array-level permutation of PayloadCiphertext bundles
    // Each PayloadCiphertext is a 9-chunk vector; permute the entire bundle
    std::vector<std::vector<void*>> permuted(pool.size());
    for (size_t i = 0; i < pool.size(); i++) {
        permuted[i] = std::move(pool[permutation[i]]);
        // Ensure the 9-chunk atomic structure is preserved
        // (no internal reordering of chunks within a bundle)
    }

    // Step 2: Add Enc(0) to each ciphertext in each bundle (re-randomization)
    for (size_t i = 0; i < permuted.size(); i++) {
        for (size_t j = 0; j < permuted[i].size(); j++) {
            void* noise = next_zero_noise();
            void* randomized = ctx_->eval_add(permuted[i][j], noise);
            // Note: we don't delete old ct here; caller manages memory
            permuted[i][j] = randomized;
        }
    }

    pool = std::move(permuted);
}

void MixNet::shuffle_single(std::vector<void*>& cts,
                              const Permutation& permutation) {
    if (!ctx_) throw std::runtime_error("MixNet::shuffle_single: not initialized");
    if (cts.size() != permutation.size()) {
        throw std::invalid_argument("MixNet::shuffle_single: size mismatch");
    }

    // Array-level permutation
    std::vector<void*> permuted(cts.size());
    for (size_t i = 0; i < cts.size(); i++) {
        permuted[i] = cts[permutation[i]];
    }

    // Add Enc(0) to each
    for (size_t i = 0; i < permuted.size(); i++) {
        void* noise = next_zero_noise();
        void* randomized = ctx_->eval_add(permuted[i], noise);
        permuted[i] = randomized;
    }

    cts = std::move(permuted);
}

Permutation MixNet::random_permutation(size_t n, uint64_t seed) {
    Permutation pi(n);
    for (size_t i = 0; i < n; i++) pi[i] = static_cast<uint32_t>(i);

    std::mt19937_64 rng(seed ? seed : std::random_device{}());
    std::shuffle(pi.begin(), pi.end(), rng);

    return pi;
}

void MixNet::verify_noise_budget() const {
    if (!ctx_) return;
    if (zero_noise_pool_.empty()) return;

    double noise = ctx_->get_noise_estimate(zero_noise_pool_[0]);
    if (ctx_->config().verbose) {
        std::cout << "[MixNet] Noise estimate (sample): " << noise << std::endl;
    }
}

} // namespace eclipse
