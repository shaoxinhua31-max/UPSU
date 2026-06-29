#pragma once
/**
 * @file mix_net.hpp
 * @brief Array-level ciphertext shuffle with homomorphic Enc(0) noise injection.
 *
 * Mix-Net purpose:
 *   - Shuffle the ORDER of ciphertext arrays (NOT SIMD slots within a ciphertext!)
 *   - Inject homomorphic Enc(0) to re-randomize each ciphertext
 *   - Preserve hash-bin alignment within each ciphertext's SIMD slots
 *
 * Why NOT SIMD-slot-level shuffle:
 *   FHE cannot efficiently perform arbitrary permutation on 16384 SIMD slots.
 *   A Benes/Waksman network would cost thousands of rotations and masks.
 *
 * Why in protocol/ not fhe/:
 *   Shuffling is a protocol-level network behavior, not an FHE primitive.
 */

#include "eclipse/common.hpp"
#include <vector>
#include <memory>

namespace eclipse {

class FHEContext; // forward

class MixNet {
public:
    MixNet() = default;

    /**
     * Initialize the Mix-Net with an FHE context.
     * Pre-generates an Enc(0) noise pool.
     */
    void init(const FHEContext& ctx, size_t noise_pool_size = 1024);

    /**
     * Shuffle a pool of ciphertext arrays.
     *
     * Each PayloadCiphertext is a 9-chunk atomic bundle.
     * The shuffle permutes the array-level order and adds Enc(0) to each.
     * The 9-chunk internal structure is preserved (atoms stay together).
     *
     * @param pool          Pool of PayloadCiphertext bundles to shuffle
     * @param permutation   The permutation to apply
     */
    void shuffle(std::vector<std::vector<void*>>& pool,
                 const Permutation& permutation);

    /**
     * Shuffle single-ciphertext arrays (for EEQ ct_eq_flag results).
     */
    void shuffle_single(std::vector<void*>& cts,
                        const Permutation& permutation);

    /**
     * Generate a random permutation of size n.
     */
    static Permutation random_permutation(size_t n, uint64_t seed = 0);

    /**
     * Verify noise budget after shuffle.
     */
    void verify_noise_budget() const;

private:
    const FHEContext* ctx_ = nullptr;
    std::vector<void*> zero_noise_pool_; // Pre-generated Enc(0) ciphertexts
    size_t noise_idx_ = 0;

    /// Get the next Enc(0) from the pool
    void* next_zero_noise();
};

} // namespace eclipse
