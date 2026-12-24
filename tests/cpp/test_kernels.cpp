#include "sovereign_kernels.h"

#include <cmath>
#include <cstdlib>
#include <iostream>
#include <vector>

namespace {

bool approx_eq(float a, float b, float eps = 1e-5f) {
    return std::fabs(a - b) <= eps;
}

void assert_true(bool cond, const char* msg) {
    if (!cond) {
        std::cerr << "[FAIL] " << msg << "\n";
        std::exit(1);
    }
}

}  // namespace

int main() {
    // Guardas ante punteros nulos o longitud cero
    assert_true(approx_eq(sovereign_dot_f32(nullptr, nullptr, 4), 0.0f), "dot null buffers");
    const float unit[2] = {1.0f, 0.0f};
    assert_true(approx_eq(sovereign_dot_f32(unit, unit, 0), 0.0f), "dot zero len");
    assert_true(approx_eq(sovereign_cosine_f32(nullptr, unit, 2), 0.0f), "cosine null buffer");

    // Producto punto exacto
    const std::vector<float> a{1.0f, 2.0f, 3.0f, 4.0f};
    const std::vector<float> b{2.0f, -1.0f, 0.5f, 3.0f};
    const float dot = sovereign_dot_f32(a.data(), b.data(), a.size());
    assert_true(approx_eq(dot, 13.5f), "dot product expected 13.5");

    // Similitud coseno: vectores idénticos -> 1.0, ortogonales -> 0.0, opuestos -> -1.0
    const std::vector<float> x{3.0f, 4.0f};
    const std::vector<float> ortho{-4.0f, 3.0f};
    const std::vector<float> neg{-3.0f, -4.0f};
    assert_true(approx_eq(sovereign_cosine_f32(x.data(), x.data(), x.size()), 1.0f), "cosine self");
    assert_true(approx_eq(sovereign_cosine_f32(x.data(), ortho.data(), x.size()), 0.0f), "cosine ortho");
    assert_true(approx_eq(sovereign_cosine_f32(x.data(), neg.data(), x.size()), -1.0f), "cosine opposite");

    // Vector cero no debe producir NaN
    const std::vector<float> zero{0.0f, 0.0f};
    const float cos_zero = sovereign_cosine_f32(x.data(), zero.data(), x.size());
    assert_true(!std::isnan(cos_zero) && approx_eq(cos_zero, 0.0f), "cosine zero vector");

    std::cout << "[PASS] sovereign_kernels unit tests\n";
    return 0;
}
