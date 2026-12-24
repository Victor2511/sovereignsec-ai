from __future__ import annotations

import math
from pathlib import Path

import pytest

from src.intelligence.kernels_bridge import NativeKernelBridge, default_kernel_library_path


def test_kernel_bridge_dot_and_cosine() -> None:
    lib_path = default_kernel_library_path()
    bridge = NativeKernelBridge(lib_path)

    dot = bridge.dot_f32([1.0, 2.0, 3.0, 4.0], [2.0, -1.0, 0.5, 3.0])
    assert dot == pytest.approx(13.5, abs=1e-5)

    cos_self = bridge.cosine_f32([3.0, 4.0], [3.0, 4.0])
    cos_ortho = bridge.cosine_f32([3.0, 4.0], [-4.0, 3.0])
    cos_zero = bridge.cosine_f32([3.0, 4.0], [0.0, 0.0])

    assert cos_self == pytest.approx(1.0, abs=1e-5)
    assert cos_ortho == pytest.approx(0.0, abs=1e-5)
    assert not math.isnan(cos_zero)
    assert cos_zero == pytest.approx(0.0, abs=1e-5)

    if lib_path.exists():
        assert bridge.status.available is True
        assert bridge.status.backend == "ctypes:cpp_kernels"


def test_kernel_bridge_fallback_and_validation(tmp_path: Path) -> None:
    missing = tmp_path / "does_not_exist.dll"
    bridge = NativeKernelBridge(missing)
    assert bridge.status.available is False
    assert bridge.status.backend == "python_fallback"

    assert bridge.dot_f32([], []) == 0.0
    assert bridge.cosine_f32([], []) == 0.0
    assert bridge.dot_f32([1.0, 2.0], [3.0, 4.0]) == pytest.approx(11.0, abs=1e-5)

    with pytest.raises(ValueError, match="vector_length_mismatch"):
        bridge.dot_f32([1.0, 2.0], [1.0])

    with pytest.raises(ValueError, match="kernel_input_contains_nan"):
        bridge.cosine_f32([math.nan], [1.0])
