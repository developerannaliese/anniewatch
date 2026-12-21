// Fuzz harness for the normalizer
// Build: clang++ -std=c++17 -fsanitize=fuzzer,address -o fuzz_normalize fuzz_normalize.cpp
#include "../include/anniewatch.h"
#include <cstdint>
#include <string>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    std::string input(reinterpret_cast<const char*>(data), size);
    // Fuzz the normalizer
    annie::detail::normalize(input);
    // Also fuzz full log path
    annie::Engine e(100);
    e.log(annie::ERROR, input);
    e.audit();
    return 0;
}
