cmake_minimum_required(VERSION 3.20)
project(sovereignsec_native LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

add_library(sovereignsec_kernels STATIC native/kernels_cpp/src/kernels.cpp)
target_include_directories(sovereignsec_kernels PUBLIC native/kernels_cpp/include)
