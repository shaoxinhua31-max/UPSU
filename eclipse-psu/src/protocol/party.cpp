/**
 * @file party.cpp
 * @brief Party role implementation: BigHolder and SmallHolder.
 */

#include "eclipse/protocol/party.hpp"
#include "eclipse/hash/cuckoo_hash.hpp"
#include "eclipse/hash/simple_hash.hpp"
#include "eclipse/fhe/fhe_context.hpp"
#include "eclipse/fhe/eeq_operator.hpp"
#include "eclipse/encoding/constant_weight.hpp"
#include "eclipse/encoding/payload_chunker.hpp"

#include <stdexcept>
#include <iostream>
#include <cassert>

namespace eclipse {

// ============================================================================
// Party Base Class
// ============================================================================

Party::Party(uint32_t party_id, const Config& config)
    : party_id_(party_id)
    , config_(config)
{
    fhe_ctx_ = std::make_unique<FHEContext>();
    cw_codec_ = std::make_unique<ConstantWeightCode>(config.cw_length, config.cw_weight);
    chunker_ = std::make_unique<PayloadChunker>(config.payload_bits, config.chunk_bits);
    eeq_op_ = std::make_unique<EEQOperator>();
}

// ============================================================================
// BigHolder
// ============================================================================

BigHolder::BigHolder(const Config& config)
    : Party(0, config)
{
    simple_hash_ = std::make_unique<SimpleHash>(config.global_num_bins, config.num_hash_funcs);
}

void BigHolder::init(const ElementSet& elements) {
    // Initialize FHE context
    fhe_ctx_->init(config_);

    // Initialize EEQ operator
    eeq_op_->init(*fhe_ctx_, config_);

    // Simple-hash all elements
    simple_hash_->insert_all(elements);

    if (config_.verbose) {
        std::cout << "[BigHolder] Initialized." << std::endl;
        std::cout << "  " << elements.size() << " elements → "
                  << config_.global_num_bins << " bins"
                  << " (max_load=" << simple_hash_->max_load() << ")"
                  << std::endl;
    }
}

void* BigHolder::process_eeq(const std::vector<void*>& ct_cw_vec, uint32_t bucket_idx) {
    if (!fhe_ctx_) throw std::runtime_error("BigHolder::process_eeq: not initialized");

    const auto& bin_elements = simple_hash_->get_bin(bucket_idx);

    if (bin_elements.empty()) {
        // Empty bin → no possible match → return Enc(1) (new element)
        return fhe_ctx_->encrypt_scalar(1);
    }

    // Compute EEQ for each element in the bin, then zero-depth aggregate
    void* ct_sum_matches = fhe_ctx_->encrypt_zero();

    for (size_t e = 0; e < bin_elements.size(); e++) {
        auto cw_big = cw_codec_->encode(bin_elements[e]);

        // EEQ: inner product → centering → square → EvalPoly → ct_match
        void* ct_match = eeq_op_->compute(cw_big, ct_cw_vec);

        // Zero-depth aggregation: sum_matches += ct_match (pure addition!)
        void* ct_new_sum = fhe_ctx_->eval_add(ct_sum_matches, ct_match);

        // Cleanup intermediates
        delete static_cast<lbcrypto::Ciphertext<lbcrypto::DCRTPoly>*>(ct_match);
        delete static_cast<lbcrypto::Ciphertext<lbcrypto::DCRTPoly>*>(ct_sum_matches);

        ct_sum_matches = ct_new_sum;
    }

    // Status inversion: ct_eq_flag = 1 - ct_sum_matches
    // ct_sum_matches is 1 (match found) or 0 (no match)
    void* ct_neg = fhe_ctx_->eval_mult_plain(ct_sum_matches,
        std::vector<int64_t>(config_.ring_dim / 2, -1));
    void* ct_eq_flag = fhe_ctx_->eval_add_plain_scalar(ct_neg, 1);

    delete static_cast<lbcrypto::Ciphertext<lbcrypto::DCRTPoly>*>(ct_neg);
    delete static_cast<lbcrypto::Ciphertext<lbcrypto::DCRTPoly>*>(ct_sum_matches);

    return ct_eq_flag;
}

const std::vector<Element>& BigHolder::get_bin_elements(uint32_t bin_idx) const {
    return simple_hash_->get_bin(bin_idx);
}

// ============================================================================
// SmallHolder
// ============================================================================

SmallHolder::SmallHolder(uint32_t party_id, const Config& config)
    : Party(party_id, config)
{
    cuckoo_hash_ = std::make_unique<CuckooHash>(config.global_num_bins, config.num_hash_funcs);
}

void SmallHolder::init(const ElementSet& elements) {
    // Initialize FHE context and generate keys
    fhe_ctx_->init(config_);
    fhe_ctx_->keygen();  // SmallHolder needs its own key pair

    // Initialize EEQ operator
    eeq_op_->init(*fhe_ctx_, config_);

    // Cuckoo-hash all elements
    bool ok = cuckoo_hash_->insert_all(elements);
    if (!ok) {
        throw std::runtime_error("SmallHolder::init: Cuckoo hashing failed");
    }

    if (config_.verbose) {
        std::cout << "[SmallHolder " << party_id_ << "] Initialized." << std::endl;
        std::cout << "  " << elements.size() << " elements → "
                  << config_.global_num_bins << " bins"
                  << " (load_factor=" << cuckoo_hash_->load_factor() << ")"
                  << std::endl;
    }
}

std::vector<std::pair<uint32_t, std::vector<void*>>> SmallHolder::encrypt_bins() {
    std::vector<std::pair<uint32_t, std::vector<void*>>> encrypted_bins;

    for (uint32_t bin = 0; bin < config_.global_num_bins; bin++) {
        Element elem = cuckoo_hash_->get_bin(bin);

        // Encode CW
        auto cw = cw_codec_->encode(elem);

        // Encrypt each bit of the CW
        std::vector<void*> ct_vec;
        ct_vec.reserve(cw.size());
        for (size_t i = 0; i < cw.size(); i++) {
            ct_vec.push_back(fhe_ctx_->encrypt_scalar(cw[i]));
        }

        encrypted_bins.emplace_back(bin, std::move(ct_vec));
    }

    return encrypted_bins;
}

std::vector<void*> SmallHolder::collapse(void* ct_eq_flag, const Element& element,
                                           uint64_t padding) {
    // Chunk the payload
    auto chunks = chunker_->chunk(element, padding);

    // ⊗ operator: ct_payload[j] = ct_eq_flag * encode_chunk(chunk_j)
    std::vector<void*> payload_bundle;
    payload_bundle.reserve(chunks.size());

    for (size_t j = 0; j < chunks.size(); j++) {
        void* ct_chunk = fhe_ctx_->encrypt_scalar(static_cast<int64_t>(chunks[j]));
        void* ct_collapsed = fhe_ctx_->eval_mult(ct_eq_flag, ct_chunk);
        payload_bundle.push_back(ct_collapsed);

        delete static_cast<lbcrypto::Ciphertext<lbcrypto::DCRTPoly>*>(ct_chunk);
    }

    return payload_bundle;
}

Element SmallHolder::get_bin_element(uint32_t bin_idx) const {
    return cuckoo_hash_->get_bin(bin_idx);
}

bool SmallHolder::is_valid_bin(uint32_t bin_idx) const {
    return cuckoo_hash_->is_valid_bin(bin_idx);
}

} // namespace eclipse
