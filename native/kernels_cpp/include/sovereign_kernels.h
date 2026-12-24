// native/kernels_cpp/include/sovereign_kernels.h
#pragma once
#include <cstddef>

#ifdef __cplusplus
extern "C" {
#endif

float sovereign_dot_f32(const float* a, const float* b, std::size_t len);
float sovereign_cosine_f32(const float* a, const float* b, std::size_t len);

#ifdef __cplusplus
}
#endif
