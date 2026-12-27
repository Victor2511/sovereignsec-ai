from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from .loader import LoadedOnnxModel, load_onnx_session, select_providers
from .reranker import RagReranker
from .router import DomainRouter
from .safety_guard import SafetyGuard
from .schemas import GuardVerdict, RankedChunk, RouteDecision, SecurityDomain


@dataclass
class OnnxBundle:
    profile: str
    router: DomainRouter
    safety_guard: SafetyGuard
    reranker: RagReranker

    @property
    def providers_summary(self) -> dict[str, tuple[str, ...] | None]:
        return {
            "router": self.router.loaded.providers_active if self.router.loaded else None,
            "safety_guard": self.safety_guard.loaded.providers_active if self.safety_guard.loaded else None,
            "reranker": self.reranker.loaded.providers_active if self.reranker.loaded else None,
        }


def build_onnx_bundle(
    *,
    profile: str = "full",
    models_dir: str | Path = "models/onnx",
    verify_sha256: bool = True,
    fail_closed_guard: bool = False,
) -> OnnxBundle:
    base = Path(models_dir)
    router = DomainRouter(
        model_path=base / "router.onnx",
        manifest_path=base / "router_manifest.json",
        profile=profile,
        verify_sha256=verify_sha256,
    )
    guard = SafetyGuard(
        model_path=base / "safety_guard.onnx",
        manifest_path=base / "safety_guard_manifest.json",
        profile=profile,
        fail_closed_on_missing_model=fail_closed_guard,
        verify_sha256=verify_sha256,
    )
    reranker = RagReranker(
        model_path=base / "reranker.onnx",
        manifest_path=base / "reranker_manifest.json",
        profile=profile,
        verify_sha256=verify_sha256,
    )
    return OnnxBundle(
        profile=profile,
        router=router,
        safety_guard=guard,
        reranker=reranker,
    )


__all__ = [
    "DomainRouter",
    "GuardVerdict",
    "LoadedOnnxModel",
    "OnnxBundle",
    "RagReranker",
    "RankedChunk",
    "RouteDecision",
    "SafetyGuard",
    "SecurityDomain",
    "build_onnx_bundle",
    "load_onnx_session",
    "select_providers",
]
