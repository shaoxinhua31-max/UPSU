/**
 * @file network.cpp
 * @brief Simulated network implementation.
 */

#include "eclipse/protocol/network.hpp"
#include <stdexcept>
#include <cassert>

namespace eclipse {

SimNetwork::SimNetwork(uint32_t num_parties)
    : num_parties_(num_parties)
{
    // Create N×N queues (sender→receiver)
    queues_.resize(num_parties_);
    for (uint32_t i = 0; i < num_parties_; i++) {
        queues_[i].resize(num_parties_);
        for (uint32_t j = 0; j < num_parties_; j++) {
            if (i != j) {
                queues_[i][j] = std::make_unique<MessageQueue<Message>>();
            }
        }
    }
}

void SimNetwork::send(uint32_t from, uint32_t to, Message msg) {
    assert(from < num_parties_ && to < num_parties_);
    assert(from != to);
    msg.sender_id = from;
    queues_[from][to]->push(std::move(msg));
}

Message SimNetwork::recv(uint32_t party_id) {
    assert(party_id < num_parties_);

    // Receive from any sender
    // Poll all incoming queues (from j to party_id)
    while (true) {
        for (uint32_t j = 0; j < num_parties_; j++) {
            if (j == party_id) continue;
            auto msg = queues_[j][party_id]->try_pop(10);
            if (msg) return *msg;
        }
    }
}

std::optional<Message> SimNetwork::try_recv(uint32_t party_id, int timeout_ms) {
    assert(party_id < num_parties_);

    auto deadline = std::chrono::steady_clock::now()
                    + std::chrono::milliseconds(timeout_ms);

    while (std::chrono::steady_clock::now() < deadline) {
        for (uint32_t j = 0; j < num_parties_; j++) {
            if (j == party_id) continue;
            auto msg = queues_[j][party_id]->try_pop(5);
            if (msg) return msg;
        }
    }
    return std::nullopt;
}

void SimNetwork::broadcast(uint32_t from, Message msg) {
    for (uint32_t to = 0; to < num_parties_; to++) {
        if (to != from) {
            Message copy = msg; // Shallow copy
            send(from, to, std::move(copy));
        }
    }
}

void SimNetwork::barrier(uint32_t num_parties) {
    // Simple barrier: all parties send DONE to party 0,
    // party 0 collects all and broadcasts completion.
    // In practice, each party calls this after completing a phase.
}

} // namespace eclipse
