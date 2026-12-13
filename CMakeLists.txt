cmake_minimum_required(VERSION 3.14)
project(blipwatch VERSION 1.0.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# Header-only library
add_library(blipwatch INTERFACE)
target_include_directories(blipwatch INTERFACE
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
    $<INSTALL_INTERFACE:include>
)

# Example
add_executable(blipwatch_example examples/example.cpp)
target_link_libraries(blipwatch_example PRIVATE blipwatch)

# Tests
add_executable(blipwatch_test tests/test.cpp)
target_link_libraries(blipwatch_test PRIVATE blipwatch)
enable_testing()
add_test(NAME blipwatch_test COMMAND blipwatch_test)

# Install
install(FILES include/blipwatch.h DESTINATION include)
