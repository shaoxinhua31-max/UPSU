/**
 * @file benchmark.cpp
 * @brief Performance benchmark executable.
 *
 * Usage: ./benchmark [--quick] [--output results.csv]
 *
 * Runs the full scalability test matrix and outputs timing,
 * communication, and noise statistics.
 */

#include "eclipse/common.hpp"
#include "test/data_generator.hpp"
#include "test/benchmark.hpp"

#include <iostream>
#include <cstring>

using namespace eclipse;
using namespace eclipse::test;

int main(int argc, char* argv[]) {
    std::cout << "╔══════════════════════════════════════════════════════════════╗\n";
    std::cout << "║  Eclipse-PSU: Performance Benchmark Suite                  ║\n";
    std::cout << "╚══════════════════════════════════════════════════════════════╝\n";

    std::string output_csv = "benchmark_results.csv";
    bool quick = false;

    // Parse arguments
    for (int i = 1; i < argc; i++) {
        if (std::strcmp(argv[i], "--quick") == 0) {
            quick = true;
        } else if (std::strcmp(argv[i], "--output") == 0 && i + 1 < argc) {
            output_csv = argv[++i];
        }
    }

    if (quick) {
        std::cout << "  Quick mode: single data point only" << std::endl;

        Config cfg;
        cfg.small_set_size = 100;
        cfg.init(1000);

        auto data = DataGenerator::generate(1000, 100, 2, 0.3f, 42);
        auto result = Benchmark::run(cfg, data, 3);
        Benchmark::print_report(result);

        std::vector<BenchmarkResult> results = {result};
        Benchmark::write_csv(output_csv, results);

    } else {
        Benchmark::run_full_suite(output_csv);
    }

    return 0;
}
