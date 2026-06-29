/**
 * @file benchmark.hpp
 * @brief Performance measurement framework for Eclipse-PSU.
 *
 * Tracks per-phase timing, communication volume, noise budget,
 * and correctness for each protocol run.
 */

#pragma once

#include "eclipse/common.hpp"
#include <string>
#include <vector>
#include <fstream>
#include <chrono>
#include <iostream>
#include <iomanip>

namespace eclipse {
namespace test {

struct BenchmarkResult {
    // ---- Timing (milliseconds) ----
    double time_hash_ms       = 0;
    double time_dkg_ms        = 0;
    double time_encrypt_ms    = 0;
    double time_eeq_ms        = 0;
    double time_collapse_ms   = 0;
    double time_mixnet_ms     = 0;
    double time_decrypt_ms    = 0;
    double time_dedup_ms      = 0;
    double time_total_ms      = 0;

    // ---- Communication (bytes) ----
    size_t comm_small_to_big  = 0;
    size_t comm_big_to_small  = 0;
    size_t comm_total         = 0;

    // ---- Noise Budget ----
    uint32_t noise_after_eeq       = 0;
    uint32_t noise_after_collapse  = 0;
    uint32_t noise_final           = 0;

    // ---- Correctness ----
    size_t union_size         = 0;
    size_t expected_union_size = 0;
    bool   correct            = false;
    double false_positive_rate = 0.0;

    // ---- Config ----
    uint32_t small_m          = 0;
    uint32_t big_N            = 0;
    uint32_t num_small_holders = 2;
    float    intersection_ratio = 0.0f;
};

struct ScalePoint {
    uint32_t small_m;           // Small set size
    uint32_t big_N;             // Big set size
    uint32_t num_small_holders; // Number of small holders
    float    intersection_ratio;

    std::string label() const {
        return "m=" + std::to_string(small_m) + "_N=" + std::to_string(big_N)
               + "_k=" + std::to_string(num_small_holders)
               + "_ir=" + std::to_string(intersection_ratio).substr(0, 4);
    }
};

class Benchmark {
public:
    /**
     * Run a single benchmark with given configuration.
     */
    static BenchmarkResult run(const Config& cfg, const TestData& data,
                                int trials = 3);

    /**
     * Print a formatted report for a single result.
     */
    static void print_report(const BenchmarkResult& r);

    /**
     * Write results to CSV file for analysis.
     */
    static void write_csv(const std::string& filename,
                          const std::vector<BenchmarkResult>& results);

    /**
     * Generate the scalability test matrix.
     */
    static std::vector<ScalePoint> generate_scale_matrix();

    /**
     * Run the full benchmark suite and write CSV.
     */
    static void run_full_suite(const std::string& output_csv);
};

// ============================================================================
// Implementation (inline)
// ============================================================================

inline BenchmarkResult Benchmark::run(const Config& cfg, const TestData& data,
                                       int trials) {
    BenchmarkResult best;
    best.small_m = cfg.small_set_size;
    best.num_small_holders = static_cast<uint32_t>(data.small_sets.size());
    best.intersection_ratio = data.intersection_ratio;
    best.expected_union_size = data.ground_truth_union.size();
    best.correct = false;

    // For now, stub implementation.
    // Full implementation requires the PSUProtocol class wired up.
    best.time_total_ms = 0;
    best.comm_total = 0;
    best.union_size = 0;

    return best;
}

inline void Benchmark::print_report(const BenchmarkResult& r) {
    std::cout << "\n" << std::string(70, '=') << std::endl;
    std::cout << "  BENCHMARK REPORT" << std::endl;
    std::cout << std::string(70, '=') << std::endl;

    std::cout << std::fixed << std::setprecision(2);
    std::cout << "  Configuration: m=" << r.small_m << " N=" << r.big_N
              << " k=" << r.num_small_holders
              << " inter_ratio=" << r.intersection_ratio << std::endl;

    std::cout << "\n  --- Timing (ms) ---" << std::endl;
    std::cout << "    Hash:       " << std::setw(10) << r.time_hash_ms << std::endl;
    std::cout << "    DKG:        " << std::setw(10) << r.time_dkg_ms << std::endl;
    std::cout << "    Encrypt:    " << std::setw(10) << r.time_encrypt_ms << std::endl;
    std::cout << "    EEQ:        " << std::setw(10) << r.time_eeq_ms << std::endl;
    std::cout << "    Collapse:   " << std::setw(10) << r.time_collapse_ms << std::endl;
    std::cout << "    MixNet:     " << std::setw(10) << r.time_mixnet_ms << std::endl;
    std::cout << "    Decrypt:    " << std::setw(10) << r.time_decrypt_ms << std::endl;
    std::cout << "    Dedup:      " << std::setw(10) << r.time_dedup_ms << std::endl;
    std::cout << "    TOTAL:      " << std::setw(10) << r.time_total_ms << std::endl;

    std::cout << "\n  --- Communication (bytes) ---" << std::endl;
    std::cout << "    Small→Big:  " << r.comm_small_to_big << std::endl;
    std::cout << "    Big→Small:  " << r.comm_big_to_small << std::endl;
    std::cout << "    Total:      " << r.comm_total << std::endl;

    std::cout << "\n  --- Noise Budget ---" << std::endl;
    std::cout << "    After EEQ:  " << r.noise_after_eeq << std::endl;
    std::cout << "    After Col:  " << r.noise_after_collapse << std::endl;
    std::cout << "    Final:      " << r.noise_final << std::endl;

    std::cout << "\n  --- Correctness ---" << std::endl;
    std::cout << "    Union size: " << r.union_size
              << " (expected " << r.expected_union_size << ")" << std::endl;
    std::cout << "    Correct:    " << (r.correct ? "YES ✓" : "NO ✗") << std::endl;
    std::cout << "    FP rate:    " << r.false_positive_rate << std::endl;

    std::cout << std::string(70, '=') << std::endl;
}

inline void Benchmark::write_csv(const std::string& filename,
                                  const std::vector<BenchmarkResult>& results) {
    std::ofstream csv(filename);
    csv << "small_m,big_N,num_small,intersect_ratio,"
        << "time_hash,time_dkg,time_encrypt,time_eeq,time_collapse,"
        << "time_mixnet,time_decrypt,time_dedup,time_total,"
        << "comm_small_to_big,comm_big_to_small,comm_total,"
        << "noise_eeq,noise_collapse,noise_final,"
        << "union_size,expected_size,correct,fp_rate\n";

    for (auto& r : results) {
        csv << r.small_m << "," << r.big_N << "," << r.num_small_holders << ","
            << r.intersection_ratio << ","
            << r.time_hash_ms << "," << r.time_dkg_ms << ","
            << r.time_encrypt_ms << "," << r.time_eeq_ms << ","
            << r.time_collapse_ms << "," << r.time_mixnet_ms << ","
            << r.time_decrypt_ms << "," << r.time_dedup_ms << ","
            << r.time_total_ms << ","
            << r.comm_small_to_big << "," << r.comm_big_to_small << ","
            << r.comm_total << ","
            << r.noise_after_eeq << "," << r.noise_after_collapse << ","
            << r.noise_final << ","
            << r.union_size << "," << r.expected_union_size << ","
            << (r.correct ? 1 : 0) << "," << r.false_positive_rate << "\n";
    }

    std::cout << "[Benchmark] Results written to " << filename << std::endl;
}

inline std::vector<ScalePoint> Benchmark::generate_scale_matrix() {
    std::vector<ScalePoint> matrix;

    // Small-size sweep
    std::vector<uint32_t> small_sizes = {10, 100, 1000};
    std::vector<uint32_t> big_sizes   = {100, 10000, 100000};
    std::vector<uint32_t> num_smalls  = {2, 5, 10};
    std::vector<float>    inter_ratios = {0.0f, 0.1f, 0.3f, 0.5f};

    for (auto m : small_sizes) {
        for (auto N : big_sizes) {
            // Only test reasonable combinations (N >= m)
            if (N < m) continue;
            for (auto k : num_smalls) {
                for (auto ir : inter_ratios) {
                    matrix.push_back({m, N, k, ir});
                }
            }
        }
    }

    return matrix;
}

inline void Benchmark::run_full_suite(const std::string& output_csv) {
    std::cout << "=== Eclipse-PSU Full Benchmark Suite ===" << std::endl;

    auto matrix = generate_scale_matrix();
    std::cout << "  Scale points: " << matrix.size() << std::endl;

    std::vector<BenchmarkResult> results;
    results.reserve(matrix.size());

    for (size_t i = 0; i < matrix.size(); i++) {
        auto& sp = matrix[i];
        std::cout << "  [" << (i + 1) << "/" << matrix.size() << "] "
                  << sp.label() << "..." << std::endl;

        // Configure
        Config cfg;
        cfg.small_set_size = sp.small_m;
        cfg.init(sp.big_N);

        // Generate data
        auto data = DataGenerator::generate(
            sp.big_N, sp.small_m, sp.num_small_holders,
            sp.intersection_ratio, static_cast<uint32_t>(i * 100 + 42)
        );

        // Run benchmark
        auto result = Benchmark::run(cfg, data, 1);
        result.small_m = sp.small_m;
        result.big_N = sp.big_N;
        result.num_small_holders = sp.num_small_holders;
        result.intersection_ratio = sp.intersection_ratio;
        results.push_back(result);

        Benchmark::print_report(result);
    }

    // Write CSV
    write_csv(output_csv, results);
    std::cout << "\n[Benchmark] Suite complete. " << results.size()
              << " results written to " << output_csv << std::endl;
}

} // namespace test
} // namespace eclipse
