#pragma once
/**
 * @file party.hpp
 * @brief Party role abstraction: BigHolder and SmallHolder.
 *
 * ROLE REVERSAL (key non-balanced architecture insight):
 *   SmallHolder encrypts (communication O(m)) → sends to BigHolder
 *   BigHolder computes EEQ (server-side compute) → returns ct_eq_flag
 *
 * This keeps communication proportional to the SMALL set size,
 * while heavy computation runs on the BigHolder's server.
 */

#include "eclipse/common.hpp"
#include "eclipse/encoding/constant_weight.hpp"
#include "eclipse/encoding/payload_chunker.hpp"
#include "eclipse/fhe/fhe_context.hpp"
#include "eclipse/fhe/eeq_operator.hpp"
#include "eclipse/protocol/network.hpp"

#include <memory>

namespace eclipse {

class Party {
public:
    Party(uint32_t party_id, const Config& config);
    virtual ~Party() = default;

    uint32_t party_id() const { return party_id_; }
    const Config& config() const { return config_; }

protected:
    uint32_t party_id_;
    Config    config_;
    std::unique_ptr<FHEContext>    fhe_ctx_;
    std::unique_ptr<ConstantWeightCode> cw_codec_;
    std::unique_ptr<PayloadChunker>     chunker_;
    std::unique_ptr<EEQOperator>        eeq_op_;
};

class BigHolder : public Party {
public:
    BigHolder(const Config& config);

    /**
     * Initialize: Simple-hash elements, set up FHE context.
     */
    void init(const ElementSet& elements);

    /**
     * Process a SmallHolder's encrypted CW: compute EEQ + zero-depth aggregation.
     * @param ct_cw_vec  Encrypted CW vector from SmallHolder (size L = 1024)
     * @param bucket_idx  Which hash bin this is for
     * @return           ct_eq_flag: encrypts 0 (match) or 1 (new element)
     */
    void* process_eeq(const std::vector<void*>& ct_cw_vec, uint32_t bucket_idx);

    /**
     * Get all elements in a given hash bin (for EEQ computation).
     */
    const std::vector<Element>& get_bin_elements(uint32_t bin_idx) const;

private:
    std::unique_ptr<class SimpleHash> simple_hash_;
};

class SmallHolder : public Party {
public:
    SmallHolder(uint32_t party_id, const Config& config);

    /**
     * Initialize: Cuckoo-hash elements, encode, set up FHE context.
     */
    void init(const ElementSet& elements);

    /**
     * Encrypt all hash bins' CW codewords.
     * @return  vector of (bin_idx, encrypted_cw_vector) pairs
     */
    std::vector<std::pair<uint32_t, std::vector<void*>>> encrypt_bins();

    /**
     * Perform double-blind collapse on EQ flag from BigHolder.
     * @param ct_eq_flag  Encrypted equality flag (0=match, 1=new)
     * @param element     The element in this bin
     * @param padding     Padding (0^40 for valid, 1^40 for dummy)
     * @return            PayloadCiphertext (9-chunk atomic bundle)
     */
    std::vector<void*> collapse(void* ct_eq_flag, const Element& element,
                                 uint64_t padding);

    /**
     * Get the element in a given bin (or DUMMY_ELEMENT if empty).
     */
    Element get_bin_element(uint32_t bin_idx) const;

    /**
     * Get whether a bin has a valid element (not dummy).
     */
    bool is_valid_bin(uint32_t bin_idx) const;

private:
    std::unique_ptr<class CuckooHash> cuckoo_hash_;
};

} // namespace eclipse
