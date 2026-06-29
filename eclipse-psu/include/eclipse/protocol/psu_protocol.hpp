#pragma once
/**
 * @file psu_protocol.hpp
 * @brief Top-level PSU protocol orchestrator.
 *
 * Full protocol flow (non-balanced role-reversal + zero-depth aggregation):
 *
 *  1. Hash phase:   All parties hash to global_num_bins = 1.3 * m
 *  2. DKG phase:    N parties generate threshold keys via MultipartyBGV
 *  3. Encrypt phase: SmallHolders encrypt CW → send to BigHolder (O(m) comm)
 *  4. EEQ phase:    BigHolder computes EEQ → zero-depth sum → 1 - sum
 *  5. Collapse phase: SmallHolders execute ⊗: ct_payload = ct_eq_flag * chunk
 *  6. Mix phase:    Array-level shuffle + Enc(0) noise (9-chunk atomic)
 *  7. Decrypt phase: Independent threshold decryption of (N-1) arrays
 *  8. Dedup phase:  std::unordered_set plaintext dedup (replaces deleted Aggregate)
 *  9. Output phase: Final union set U
 */

#include "eclipse/common.hpp"
#include "eclipse/protocol/party.hpp"
#include "eclipse/protocol/network.hpp"
#include "eclipse/protocol/mix_net.hpp"
#include "eclipse/fhe/dkg_manager.hpp"

#include <vector>
#include <memory>
#include <chrono>

namespace eclipse {

struct ProtocolResult {
    ElementSet union_set;          // The computed union
    bool       correct = false;    // Matches ground truth
    double     time_total_sec = 0;
    size_t     total_comm_bytes = 0;
};

class PSUProtocol {
public:
    PSUProtocol(const Config& config);

    /**
     * Run the full PSU protocol.
     *
     * @param big_set       BigHolder's element set (size N)
     * @param small_sets    SmallHolders' element sets (size m each)
     * @param ground_truth  Expected union (for correctness verification)
     * @return              Protocol result with union and metrics
     */
    ProtocolResult run(const ElementSet& big_set,
                       const std::vector<ElementSet>& small_sets,
                       const ElementSet& ground_truth);

    // ---- Accessors ----
    const Config& config() const { return config_; }

private:
    Config config_;

    // Protocol components (one per party role)
    std::unique_ptr<BigHolder>    big_holder_;
    std::vector<std::unique_ptr<SmallHolder>> small_holders_;
    std::unique_ptr<SimNetwork>   network_;
    std::unique_ptr<MixNet>       mix_net_;

    // DKG managers (one per party)
    std::vector<DKGManager> dkg_managers_;

    // Timing
    std::chrono::steady_clock::time_point t_start_;
    double elapsed_sec() const;

    // Internal phase methods
    void phase_hash(const ElementSet& big_set,
                    const std::vector<ElementSet>& small_sets);
    void phase_dkg();
    void phase_encrypt_and_eeq();
    void phase_collapse();
    void phase_mix();
    ElementSet phase_decrypt_and_dedup();
};

} // namespace eclipse
