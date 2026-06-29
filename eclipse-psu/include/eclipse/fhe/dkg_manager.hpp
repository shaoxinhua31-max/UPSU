#pragma once
/**
 * @file dkg_manager.hpp
 * @brief Threshold Distributed Key Generation (DKG) and joint decryption.
 *
 * Uses OpenFHE's MultipartyBGV classes:
 *   - MultipartyBGV::GenerateMasterKeys() for DKG
 *   - MultipartyBGV::MultipartyDecryptLead() / MultipartyDecryptMain()
 *   - MultipartyBGV::MultipartyDecryptFusion() to combine shares
 *
 * Each party generates its own key share, broadcasts public material,
 * and keeps its private share secret.
 */

#include "eclipse/common.hpp"
#include <vector>
#include <string>

namespace eclipse {

class FHEContext; // forward

class DKGManager {
public:
    DKGManager() = default;
    ~DKGManager() = default;

    /**
     * Initialize the DKG manager for a specific party.
     * @param ctx       The FHE context (must be initialized with MULTIPARTY mode)
     * @param party_id  This party's ID (0-based)
     * @param num_parties  Total number of parties
     */
    void init(void* ctx, uint32_t party_id, uint32_t num_parties);

    /**
     * Run the DKG protocol to generate threshold keys.
     *
     * Protocol flow:
     *   Round 1: Each party generates a local key pair
     *   Round 2: Each party broadcasts its public key material
     *   Round 3: Each party aggregates public keys into the common public key
     *
     * In single-machine simulation, all rounds execute synchronously.
     *
     * @param all_parties  Vector of all DKGManager instances (one per party)
     */
    static void run_dkg(std::vector<DKGManager>& all_parties);

    /**
     * Generate a partial decryption share for a ciphertext.
     *
     * @param ct  Ciphertext to partially decrypt
     * @return    Serialized partial decryption share (opaque blob)
     */
    std::vector<uint8_t> partial_decrypt(void* ct) const;

    /**
     * Combine partial decryption shares into the final plaintext.
     *
     * @param ct        The original ciphertext
     * @param shares    All parties' partial decryption shares
     * @return          Decrypted plaintext vector
     */
    std::vector<int64_t> combine_decrypt(void* ct,
                           const std::vector<std::vector<uint8_t>>& shares) const;

    // ---- Accessors ----
    uint32_t party_id() const { return party_id_; }
    bool     is_initialized() const { return initialized_; }

private:
    uint32_t party_id_ = 0;
    uint32_t num_parties_ = 0;
    bool     initialized_ = false;
    void*    cc_ = nullptr;  // CryptoContext*

    // MultipartyBGV private key share (void* to avoid heavy includes in header)
    void*    sk_share_ = nullptr; // PrivateKey<DCRTPoly>*
    void*    pk_common_ = nullptr; // PublicKey<DCRTPoly>* (aggregated)
};

} // namespace eclipse
