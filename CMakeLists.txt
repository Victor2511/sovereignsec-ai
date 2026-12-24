cmake_minimum_required(VERSION 3.20)
project(sovereignsec_native VERSION 0.2.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

option(SOVEREIGN_BUILD_TESTS "Build native C++ kernel tests" ON)

add_library(sovereign_kernels STATIC
    native/kernels_cpp/src/sovereign_kernels.cpp
)

target_include_directories(sovereign_kernels
    PUBLIC
        ${CMAKE_CURRENT_SOURCE_DIR}/native/kernels_cpp/include
)

if(MSVC)
    target_compile_options(sovereign_kernels PRIVATE /W4 /O2)
else()
    target_compile_options(sovereign_kernels PRIVATE -Wall -Wextra -Wpedantic -O3)
endif()

if(SOVEREIGN_BUILD_TESTS)
    enable_testing()
    add_executable(test_kernels
        tests/cpp/test_kernels.cpp
    )
    target_link_libraries(test_kernels PRIVATE sovereign_kernels)
    if(NOT MSVC)
        target_link_libraries(test_kernels PRIVATE m)
    endif()
    add_test(NAME sovereign_kernels_unit COMMAND test_kernels)
endif()
