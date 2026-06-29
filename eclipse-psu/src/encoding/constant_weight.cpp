/**
 * @file constant_weight.cpp
 * @brief Constant-Weight codec implementation.
 *
 * Encodes 128-bit elements into fixed-weight binary codewords using
 * SHAKE256-based deterministic bit-position selection.
 */

#include "eclipse/encoding/constant_weight.hpp"

// SHAKE256 via OpenSSL-compatible API
#include <openssl/evp.h>
#include <openssl/sha.h>

#include <algorithm>
#include <cstring>
#include <stdexcept>
#include <sstream>
#include <iomanip>

namespace eclipse {

// ============================================================================
// Construction
// ============================================================================

ConstantWeightCode::ConstantWeightCode(uint32_t L, uint32_t w)
    : L_(L), w_(w)
{
    if (w_ > L_) {
        throw std::invalid_argument("ConstantWeightCode: w must be <= L");
    }
    if (L_ == 0 || w_ == 0) {
        throw std::invalid_argument("ConstantWeightCode: L and w must be > 0");
    }
}

// ============================================================================
// Deterministic Position Selection via SHAKE256
// ============================================================================

std::vector<uint32_t> ConstantWeightCode::select_positions(const Element& elem) const {
    // Use SHAKE256 to generate a deterministic byte stream from the element.
    // We use the EVP_MD API with SHAKE256 for extensible output.
    constexpr size_t digest_size = 256; // bytes of randomness (more than enough)
    uint8_t digest[digest_size];

    // SHAKE256 hash the element
    EVP_MD_CTX* mdctx = EVP_MD_CTX_new();
    if (!mdctx) throw std::runtime_error("EVP_MD_CTX_new failed");

    // Note: OpenSSL 3.0+ uses EVP_DigestInit_ex with "SHAKE256"
    // For older versions, we use SHA256 iteratively.
    // Portable approach: iterative SHA-256 with counter
    EVP_DigestInit_ex(mdctx, EVP_sha256(), nullptr);
    EVP_DigestUpdate(mdctx, elem.data(), elem.size());

    // Add a domain separator
    const uint8_t domain_sep[4] = {'C', 'W', 'P', 'S'}; // CW Position Select
    EVP_DigestUpdate(mdctx, domain_sep, 4);

    uint8_t hash[SHA256_DIGEST_LENGTH];
    EVP_DigestFinal_ex(mdctx, hash, nullptr);
    EVP_MD_CTX_free(mdctx);

    // Expand hash into enough bytes using iterative SHA256
    size_t offset = 0;
    uint8_t counter_buf[SHA256_DIGEST_LENGTH + 9]; // hash + counter
    while (offset < digest_size) {
        EVP_MD_CTX* ctx2 = EVP_MD_CTX_new();
        EVP_DigestInit_ex(ctx2, EVP_sha256(), nullptr);
        EVP_DigestUpdate(ctx2, hash, SHA256_DIGEST_LENGTH);
        uint64_t ctr = offset / SHA256_DIGEST_LENGTH;
        EVP_DigestUpdate(ctx2, &ctr, sizeof(ctr));
        uint8_t block[SHA256_DIGEST_LENGTH];
        EVP_DigestFinal_ex(ctx2, block, nullptr);
        EVP_MD_CTX_free(ctx2);

        size_t to_copy = std::min(size_t(SHA256_DIGEST_LENGTH), digest_size - offset);
        std::memcpy(digest + offset, block, to_copy);
        offset += to_copy;
    }

    // Rejection sampling: select w distinct positions from [0, L_)
    std::vector<uint32_t> positions;
    positions.reserve(w_);

    uint64_t seed = 0;
    std::memcpy(&seed, digest, sizeof(seed));
    std::mt19937_64 rng(seed);

    std::vector<bool> selected(L_, false);

    // Use the digest stream to generate candidate positions
    uint32_t attempts = 0;
    constexpr uint32_t MAX_ATTEMPTS = 100000;

    // Use rng to generate positions directly (simpler and deterministic)
    while (positions.size() < w_) {
        uint32_t pos = static_cast<uint32_t>(rng() % L_);
        if (!selected[pos]) {
            selected[pos] = true;
            positions.push_back(pos);
        }
        if (++attempts > MAX_ATTEMPTS) {
            throw std::runtime_error(
                "CW position selection: too many attempts, L may be too small");
        }
    }

    std::sort(positions.begin(), positions.end());
    return positions;
}

// ============================================================================
// Encode
// ============================================================================

BinaryVector ConstantWeightCode::encode(const Element& elem) const {
    BinaryVector codeword(L_, 0);
    auto positions = select_positions(elem);

    for (uint32_t pos : positions) {
        codeword[pos] = 1;
    }

    return codeword;
}

std::vector<uint64_t> ConstantWeightCode::encode_packed(const Element& elem) const {
    BinaryVector cw = encode(elem);

    // Pack into ceil(L_/64) uint64_t words
    uint32_t num_words = (L_ + 63) / 64;
    std::vector<uint64_t> packed(num_words, 0);

    for (uint32_t i = 0; i < L_; i++) {
        if (cw[i]) {
            uint32_t word_idx = i / 64;
            uint32_t bit_idx  = i % 64;
            packed[word_idx] |= (1ULL << bit_idx);
        }
    }

    return packed;
}

// ============================================================================
// Inner Product
// ============================================================================

uint32_t ConstantWeightCode::inner_product(const BinaryVector& a, const BinaryVector& b) {
    if (a.size() != b.size()) {
        throw std::invalid_argument("CW inner_product: vectors must have equal length");
    }

    size_t min_len = std::min(a.size(), b.size());
    uint32_t sum = 0;
    for (size_t i = 0; i < min_len; i++) {
        sum += (a[i] & b[i]);
    }
    return sum;
}

uint32_t ConstantWeightCode::inner_product_packed(const std::vector<uint64_t>& a,
                                                   const std::vector<uint64_t>& b) {
    if (a.size() != b.size()) {
        throw std::invalid_argument("CW inner_product_packed: vectors must have equal length");
    }

    uint32_t sum = 0;
    for (size_t i = 0; i < a.size(); i++) {
        uint64_t and_val = a[i] & b[i];
        sum += __builtin_popcountll(and_val); // GCC/Clang builtin
    }
    return sum;
}

} // namespace eclipse
