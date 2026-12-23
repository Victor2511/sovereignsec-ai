"""Funciones internas unificadas de SovereignSec AI."""

from core_ai.contracts import FunctionResult

def analizar_evidencia(payload: str) -> FunctionResult:
    return FunctionResult(fn="analizar_evidencia", confidence=0.0, abstained=True)

def detectar_anomalia(payload: str) -> FunctionResult:
    return FunctionResult(fn="detectar_anomalia", confidence=0.0, abstained=True)

def evaluar_ai_safety(payload: str) -> FunctionResult:
    return FunctionResult(fn="evaluar_ai_safety", confidence=0.0, abstained=True)

def mapear_grc(payload: str) -> FunctionResult:
    return FunctionResult(fn="mapear_grc", confidence=0.0, abstained=True)

def generar_informe(payload: str) -> FunctionResult:
    return FunctionResult(fn="generar_informe", confidence=0.0, abstained=True)
