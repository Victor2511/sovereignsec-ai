#include "kernels.hpp"

namespace sovereignsec::kernels {
float dot_product_f32(const float* a, const float* b, std::size_t n) {
    float acc = 0.0F;
    for (std::size_t i = 0; i < n; ++i) {
        acc += a[i] * b[i];
    }
    return acc;
}
} // namespace sovereignsec::kernels
