from __future__ import annotations

import ctypes
from dataclasses import dataclass
import math
import os
from pathlib import Path
import platform
import struct
from typing import Sequence


@dataclass(frozen=True)
class KernelBridgeStatus:
    available: bool
    backend: str
    library_path: Path | None
    load_error: str | None = None


def default_kernel_library_path(repo_root: Path | None = None) -> Path:
    override = os.environ.get("SOVEREIGN_KERNELS_LIB", "").strip()
    if override:
        return Path(override)
    root = repo_root or Path(__file__).resolve().parents[2]
    cpp_dir = root / "build" / "cpp"
    system = platform.system().lower()
    if system == "windows":
        return cpp_dir / "sovereign_kernels.dll"
    if system == "darwin":
        return cpp_dir / "libsovereign_kernels.dylib"
    return cpp_dir / "libsovereign_kernels.so"


def _validate_finite_floats(values: Sequence[float]) -> list[float]:
    out: list[float] = []
    for v in values:
        fv = float(v)
        if math.isnan(fv):
            raise ValueError("kernel_input_contains_nan")
        out.append(fv)
    return out


def _to_float32_array(values: Sequence[float]) -> ctypes.Array[ctypes.c_float]:
    finite = _validate_finite_floats(values)
    n = len(finite)
    arr = (ctypes.c_float * n)()
    for i, fv in enumerate(finite):
        arr[i] = fv
    return arr


def _python_dot_f32(a: Sequence[float], b: Sequence[float]) -> float:
    fa = _validate_finite_floats(a)
    fb = _validate_finite_floats(b)
    acc = 0.0
    for x, y in zip(fa, fb):
        acc += x * y
    return float(struct.unpack("f", struct.pack("f", acc))[0])


def _python_cosine_f32(a: Sequence[float], b: Sequence[float]) -> float:
    fa = _validate_finite_floats(a)
    fb = _validate_finite_floats(b)
    dot = 0.0
    norm_a = 0.0
    norm_b = 0.0
    for x, y in zip(fa, fb):
        dot += x * y
        norm_a += x * x
        norm_b += y * y
    if norm_a <= 0.0 or norm_b <= 0.0:
        return 0.0
    val = dot / ((norm_a ** 0.5) * (norm_b ** 0.5))
    return float(struct.unpack("f", struct.pack("f", val))[0])


class NativeKernelBridge:
    def __init__(self, library_path: Path | None = None) -> None:
        self.library_path = library_path or default_kernel_library_path()
        self._lib: ctypes.CDLL | None = None
        self._dot_fn = None
        self._cos_fn = None
        self._load_error: str | None = None
        self._dll_handles: list[object] = []
        self._load()

    def _register_dll_dirs(self) -> None:
        if platform.system().lower() != "windows" or not hasattr(os, "add_dll_directory"):
            return
        candidates = [self.library_path.parent, Path(r"C:\MinGW\bin")]
        for directory in candidates:
            if directory.is_dir():
                try:
                    self._dll_handles.append(os.add_dll_directory(str(directory)))
                except OSError:
                    pass

    def _load(self) -> None:
        if not self.library_path.exists():
            self._load_error = "library_not_found"
            return
        self._register_dll_dirs()
        try:
            lib = ctypes.CDLL(str(self.library_path))
            dot_fn = lib.sovereign_dot_f32
            dot_fn.argtypes = [
                ctypes.POINTER(ctypes.c_float),
                ctypes.POINTER(ctypes.c_float),
                ctypes.c_size_t,
            ]
            dot_fn.restype = ctypes.c_float

            cos_fn = lib.sovereign_cosine_f32
            cos_fn.argtypes = [
                ctypes.POINTER(ctypes.c_float),
                ctypes.POINTER(ctypes.c_float),
                ctypes.c_size_t,
            ]
            cos_fn.restype = ctypes.c_float

            self._lib = lib
            self._dot_fn = dot_fn
            self._cos_fn = cos_fn
            self._load_error = None
        except Exception as exc:  # pragma: no cover
            self._load_error = f"load_error:{exc}"
            self._lib = None
            self._dot_fn = None
            self._cos_fn = None

    @property
    def status(self) -> KernelBridgeStatus:
        if self._lib is not None and self._dot_fn is not None and self._cos_fn is not None:
            return KernelBridgeStatus(
                available=True,
                backend="ctypes:cpp_kernels",
                library_path=self.library_path,
                load_error=None,
            )
        return KernelBridgeStatus(
            available=False,
            backend="python_fallback",
            library_path=self.library_path,
            load_error=self._load_error,
        )

    @staticmethod
    def _validate_pairs(a: Sequence[float], b: Sequence[float]) -> int:
        if len(a) != len(b):
            raise ValueError(f"vector_length_mismatch:{len(a)}!={len(b)}")
        return len(a)

    def dot_f32(self, a: Sequence[float], b: Sequence[float]) -> float:
        n = self._validate_pairs(a, b)
        if n == 0:
            return 0.0
        if self._dot_fn is None:
            return _python_dot_f32(a, b)
        arr_a = _to_float32_array(a)
        arr_b = _to_float32_array(b)
        return float(self._dot_fn(arr_a, arr_b, ctypes.c_size_t(n)))

    def cosine_f32(self, a: Sequence[float], b: Sequence[float]) -> float:
        n = self._validate_pairs(a, b)
        if n == 0:
            return 0.0
        if self._cos_fn is None:
            return _python_cosine_f32(a, b)
        arr_a = _to_float32_array(a)
        arr_b = _to_float32_array(b)
        return float(self._cos_fn(arr_a, arr_b, ctypes.c_size_t(n)))
