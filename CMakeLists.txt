cmake_minimum_required(VERSION 3.14)
project(anniewatch VERSION 1.0.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

find_package(Threads REQUIRED)

# Header-only library
add_library(anniewatch INTERFACE)
target_include_directories(anniewatch INTERFACE
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
    $<INSTALL_INTERFACE:include>
)
target_link_libraries(anniewatch INTERFACE Threads::Threads)

# Example
add_executable(anniewatch_example examples/example.cpp)
target_link_libraries(anniewatch_example PRIVATE anniewatch)

# Tests
enable_testing()
add_executable(anniewatch_test tests/test.cpp)
target_link_libraries(anniewatch_test PRIVATE anniewatch)
add_test(NAME anniewatch_test COMMAND anniewatch_test)

# Benchmarks
add_executable(anniewatch_bench benchmarks/bench.cpp)
target_link_libraries(anniewatch_bench PRIVATE anniewatch)

# Install
install(FILES include/anniewatch.h DESTINATION include)
