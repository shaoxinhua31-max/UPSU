#pragma once
/**
 * @file network.hpp
 * @brief In-memory thread-safe message passing for single-machine simulation.
 *
 * Replaces actual network sockets with thread-safe queues.
 * Designed so that the transport layer can be swapped for gRPC later
 * without changing the protocol code.
 */

#include "eclipse/common.hpp"
#include <queue>
#include <mutex>
#include <condition_variable>
#include <optional>
#include <chrono>
#include <memory>
#include <vector>
#include <string>

namespace eclipse {

// ============================================================================
// Message wrapper for typed communication
// ============================================================================

struct Message {
    enum Type : uint8_t {
        CT_CW,            // Encrypted constant-weight codeword
        CT_EQ_FLAG,       // Encrypted equality flag (from BigHolder)
        CT_PAYLOAD_BUNDLE,// PayloadCiphertext bundle (9 chunks)
        DKG_PUBKEY,       // DKG public key material
        DKG_SHARE,        // DKG partial decryption share
        ACK,              // Acknowledgment
        DONE,             // Protocol phase complete
    };

    Type type;
    uint32_t sender_id;
    uint32_t bucket_idx;  // For hash-bin-indexed messages
    std::vector<uint8_t> data; // Serialized ciphertext or metadata

    Message() = default;
    Message(Type t, uint32_t sid, uint32_t bid = 0)
        : type(t), sender_id(sid), bucket_idx(bid) {}
};

// ============================================================================
// Thread-safe message queue
// ============================================================================

template <typename T>
class MessageQueue {
public:
    void push(T msg) {
        std::lock_guard<std::mutex> lock(mutex_);
        queue_.push(std::move(msg));
        cv_.notify_one();
    }

    T pop() {
        std::unique_lock<std::mutex> lock(mutex_);
        cv_.wait(lock, [this] { return !queue_.empty(); });
        T msg = std::move(queue_.front());
        queue_.pop();
        return msg;
    }

    std::optional<T> try_pop(int timeout_ms = 100) {
        std::unique_lock<std::mutex> lock(mutex_);
        if (cv_.wait_for(lock, std::chrono::milliseconds(timeout_ms),
                         [this] { return !queue_.empty(); })) {
            T msg = std::move(queue_.front());
            queue_.pop();
            return msg;
        }
        return std::nullopt;
    }

    bool empty() const {
        std::lock_guard<std::mutex> lock(mutex_);
        return queue_.empty();
    }

    size_t size() const {
        std::lock_guard<std::mutex> lock(mutex_);
        return queue_.size();
    }

private:
    mutable std::mutex mutex_;
    std::queue<T> queue_;
    std::condition_variable cv_;
};

// ============================================================================
// Simulated network: manages all pairwise queues between parties
// ============================================================================

class SimNetwork {
public:
    /**
     * Initialize with N parties.
     * Creates N×(N-1) directional queues.
     */
    explicit SimNetwork(uint32_t num_parties);

    /**
     * Send a message from `from` to `to`.
     */
    void send(uint32_t from, uint32_t to, Message msg);

    /**
     * Receive a message at `party_id` from any sender.
     */
    Message recv(uint32_t party_id);

    /**
     * Try to receive with timeout (returns nullopt if no message).
     */
    std::optional<Message> try_recv(uint32_t party_id, int timeout_ms = 100);

    /**
     * Broadcast a message from `from` to all other parties.
     */
    void broadcast(uint32_t from, Message msg);

    /**
     * Barrier: wait until all parties have sent a DONE message.
     */
    void barrier(uint32_t num_parties);

    // ---- Accessors ----
    uint32_t num_parties() const { return num_parties_; }

private:
    uint32_t num_parties_;
    // queues_[from][to] = queue for messages from `from` received by `to`
    std::vector<std::vector<std::unique_ptr<MessageQueue<Message>>>> queues_;
};

} // namespace eclipse
