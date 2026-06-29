cmake_minimum_required(VERSION 3.20)
project(eclipse_psu VERSION 0.1.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)

# ============================================================================
# OpenFHE Dependency
# ============================================================================
# Install: git clone https://github.com/openfheorg/openfhe-development.git
#          cd openfhe-development && mkdir build && cd build
#          cmake .. -DBUILD_SHARED=ON && make -j && sudo make install
find_package(OpenFHE REQUIRED)

# ============================================================================
# Include Directories
# ============================================================================
set(ECLIPSE_INCLUDE_DIR ${CMAKE_SOURCE_DIR}/include)
include_directories(${ECLIPSE_INCLUDE_DIR})

# ============================================================================
# Source Files
# ============================================================================
set(ECLIPSE_SOURCES
    # Encoding
    src/encoding/constant_weight.cpp
    src/encoding/payload_chunker.cpp
    # FHE
    src/fhe/fhe_context.cpp
    src/fhe/dkg_manager.cpp
    src/fhe/eeq_operator.cpp
    # Hash
    src/hash/cuckoo_hash.cpp
    src/hash/simple_hash.cpp
    # Protocol
    src/protocol/network.cpp
    src/protocol/mix_net.cpp
    src/protocol/party.cpp
    src/protocol/psu_protocol.cpp
)

# ============================================================================
# Library Target
# ============================================================================
add_library(eclipse_psu_core STATIC ${ECLIPSE_SOURCES})
target_link_libraries(eclipse_psu_core PUBLIC OpenFHE::openfhe)
target_compile_options(eclipse_psu_core PRIVATE $<$<COMPILE_LANGUAGE:CXX>:-O3 -Wall -Wextra>)

# ============================================================================
# Executables (Steps 1-3)
# ============================================================================
add_executable(step1 src/step1_main.cpp)
target_link_libraries(step1 eclipse_psu_core OpenFHE::openfhe)
target_compile_options(step1 PRIVATE $<$<COMPILE_LANGUAGE:CXX>:-O3>)

add_executable(step2 src/step2_main.cpp)
target_link_libraries(step2 eclipse_psu_core OpenFHE::openfhe)
target_compile_options(step2 PRIVATE $<$<COMPILE_LANGUAGE:CXX>:-O3>)

add_executable(step3 src/step3_main.cpp)
target_link_libraries(step3 eclipse_psu_core OpenFHE::openfhe)
target_compile_options(step3 PRIVATE $<$<COMPILE_LANGUAGE:CXX>:-O3>)

# ============================================================================
# Tests
# ============================================================================
add_executable(test_cw test/test_cw.cpp)
target_link_libraries(test_cw eclipse_psu_core OpenFHE::openfhe)

add_executable(test_eeq test/test_eeq.cpp)
target_link_libraries(test_eeq eclipse_psu_core OpenFHE::openfhe)

add_executable(test_e2e test/test_e2e.cpp)
target_link_libraries(test_e2e eclipse_psu_core OpenFHE::openfhe)

add_executable(test_empty_bucket test/test_empty_bucket.cpp)
target_link_libraries(test_empty_bucket eclipse_psu_core OpenFHE::openfhe)

add_executable(benchmark test/benchmark.cpp)
target_link_libraries(benchmark eclipse_psu_core OpenFHE::openfhe)
target_compile_options(benchmark PRIVATE $<$<COMPILE_LANGUAGE:CXX>:-O3>)

# ============================================================================
# Build Type
# ============================================================================
if(NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE Release CACHE STRING "Build type" FORCE)
endif()
