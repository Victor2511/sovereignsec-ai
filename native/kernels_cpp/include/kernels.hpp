#pragma once
#include <cstddef>

namespace sovereignsec::kernels {
float dot_product_f32(const float* a, const float* b, std::size_t n);
} // namespace sovereignsec::kernels
