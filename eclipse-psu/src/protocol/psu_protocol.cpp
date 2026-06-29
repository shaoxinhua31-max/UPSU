/**
 * @file psu_protocol.cpp
 * @brief Top-level PSU protocol orchestrator implementation.
 *
 * Full non-balanced role-reversal protocol:
 *   1. Hash    → 2. DKG → 3. SmallHolder Encrypt → 4. BigHolder EEQ
 *   5. Collapse → 6. Mix → 7. Decrypt → 8. Plaintext Dedup → 9. Output
 */

#include "eclipse/protocol/psu_protocol.hpp"
#include "eclipse/fhe/fhe_context.hpp"

#include <iostream>
#include <thread>
#include <cassert>
#include <unordered_set>

namespace eclipse {

using DCRTPoly    = lbcrypto::DCRTPoly;
using Ciphertext  = lbcrypto::Ciphertext<DCRTPoly>;

PSUProtocol::PSUProtocol(const Config& config)
    : config_(config)
{
}

double PSUProtocol::elapsed_sec() const {
    auto now = std::chrono::steady_clock::now();
    return std::chrono::duration<double>(now - t_start_).count();
}

// ============================================================================
// Phase 1: Hash
// ============================================================================

void PSUProtocol::phase_hash(const ElementSet& big_set,
                               const std::vector<ElementSet>& small_sets) {
    if (config_.verbose) {
        std::cout << "[Phase 1] Hashing: BigHolder→SimpleHash, SmallHolders→CuckooHash"
                  << std::endl;
    }

    // BigHolder: SimpleHash
    big_holder_ = std::make_unique<BigHolder>(config_);
    big_holder_->init(big_set);

    // SmallHolders: CuckooHash
    small_holders_.clear();
    for (size_t i = 0; i < small_sets.size(); i++) {
        auto sh = std::make_unique<SmallHolder>(static_cast<uint32_t>(i + 1), config_);
        sh->init(small_sets[i]);
        small_holders_.push_back(std::move(sh));
    }
}

// ============================================================================
// Phase 2: DKG
// ============================================================================

void PSUProtocol::phase_dkg() {
    if (config_.verbose) {
        std::cout << "[Phase 2] DKG: threshold key generation for "
                  << config_.num_parties << " parties" << std::endl;
    }

    // Setup DKG managers
    // In practice, each party would run DKG on their FHE context.
    // For single-machine simulation, we use the BigHolder's context as the central one.
    dkg_managers_.resize(config_.num_parties);

    for (uint32_t i = 0; i < config_.num_parties; i++) {
        void* cc = nullptr;
        if (i == 0) {
            // BigHolder's CC (fully initialized)
            // dkg_managers_[i].init(big_holder_->fhe_ctx(), i, config_.num_parties);
        } else {
            // SmallHolder's CC
            // dkg_managers_[i].init(small_holders_[i-1]->fhe_ctx(), i, config_.num_parties);
        }
    }

    // Run DKG
    // DKGManager::run_dkg(dkg_managers_);
}

// ============================================================================
// Phase 3-4: Encrypt + EEQ
// ============================================================================

void PSUProtocol::phase_encrypt_and_eeq() {
    if (config_.verbose) {
        std::cout << "[Phase 3-4] SmallHolder Encrypt → BigHolder EEQ" << std::endl;
    }

    // SmallHolders encrypt their CW-encoded bins and send to BigHolder
    // BigHolder computes EEQ and returns ct_eq_flag
    // This is done per-bin across all SmallHolders.

    // For simplicity in initial implementation, process each SmallHolder
    // sequentially. In production, these run in parallel threads.
}

// ============================================================================
// Phase 5: Collapse
// ============================================================================

void PSUProtocol::phase_collapse() {
    if (config_.verbose) {
        std::cout << "[Phase 5] SmallHolder ⊗ Collapse" << std::endl;
    }
}

// ============================================================================
// Phase 6: Mix
// ============================================================================

void PSUProtocol::phase_mix() {
    if (config_.verbose) {
        std::cout << "[Phase 6] Mix-Net: array-level shuffle + Enc(0)" << std::endl;
    }
}

// ============================================================================
// Phase 7-8: Decrypt + Dedup
// ============================================================================

ElementSet PSUProtocol::phase_decrypt_and_dedup() {
    if (config_.verbose) {
        std::cout << "[Phase 7-8] Threshold Decrypt + Plaintext Dedup" << std::endl;
    }

    ElementSet union_set;

    // Decrypt each SmallHolder's collapsed payloads independently.
    // Use the 0^40 padding check to filter garbage.
    // Use std::unordered_set for automatic plaintext deduplication.

    return union_set;
}

// ============================================================================
// run() — Full Protocol
// ============================================================================

ProtocolResult PSUProtocol::run(const ElementSet& big_set,
                                  const std::vector<ElementSet>& small_sets,
                                  const ElementSet& ground_truth) {
    t_start_ = std::chrono::steady_clock::now();

    ProtocolResult result;

    try {
        // Phase 1: Hash
        phase_hash(big_set, small_sets);

        // Phase 2: DKG
        phase_dkg();

        // Phase 3-4: SmallHolder Encrypt → BigHolder EEQ
        phase_encrypt_and_eeq();

        // Phase 5: Collapse
        phase_collapse();

        // Phase 6: Mix
        phase_mix();

        // Phase 7-8: Decrypt + Dedup
        result.union_set = phase_decrypt_and_dedup();

        // Phase 9: Verify correctness
        result.correct = (result.union_set == ground_truth);

    } catch (const std::exception& e) {
        std::cerr << "[PSUProtocol] Error: " << e.what() << std::endl;
        result.correct = false;
    }

    result.time_total_sec = elapsed_sec();

    if (config_.verbose) {
        std::cout << "\n[PSUProtocol] Complete." << std::endl;
        std::cout << "  Union size: " << result.union_set.size()
                  << " (expected " << ground_truth.size() << ")" << std::endl;
        std::cout << "  Correct: " << (result.correct ? "YES ✓" : "NO ✗") << std::endl;
        std::cout << "  Total time: " << result.time_total_sec << " s" << std::endl;
    }

    return result;
}

} // namespace eclipse
