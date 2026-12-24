// native/kernels_cpp/src/sovereign_kernels.cpp
#include "sovereign_kernels.h"
#include <cmath>

float sovereign_dot_f32(const float* a, const float* b, std::size_t len) {
    if (a == nullptr || b == nullptr || len == 0) {
        return 0.0f;
    }
    double acc = 0.0;
    for (std::size_t i = 0; i < len; ++i) {
        acc += static_cast<double>(a[i]) * static_cast<double>(b[i]);
    }
    return static_cast<float>(acc);
}

float sovereign_cosine_f32(const float* a, const float* b, std::size_t len) {
    if (a == nullptr || b == nullptr || len == 0) {
        return 0.0f;
    }
    double dot = 0.0;
    double norm_a = 0.0;
    double norm_b = 0.0;
    for (std::size_t i = 0; i < len; ++i) {
        const double va = static_cast<double>(a[i]);
        const double vb = static_cast<double>(b[i]);
        dot += va * vb;
        norm_a += va * va;
        norm_b += vb * vb;
    }
    if (norm_a <= 0.0 || norm_b <= 0.0) {
        return 0.0f;
    }
    return static_cast<float>(dot / (std::sqrt(norm_a) * std::sqrt(norm_b)));
}
