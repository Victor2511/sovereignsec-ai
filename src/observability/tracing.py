"""Correlación por contexto sin modificar SecurityState ni el logger global."""
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from functools import wraps
from time import perf_counter_ns, time_ns
from uuid import uuid4

from src.skills.catalog import AGENTS

from . import audit_log
from .deep_learning import PILOTS, ModelUse, model_use

_span = ContextVar("document_span", default=None)


@dataclass
class Outcome:
    status: str = "ok"
    version: str | None = None
    dl: ModelUse | None = None
    capture_dl: bool = False

    def record_model(self, output):
        if not self.capture_dl:
            return
        try:
            usage = model_use(output)
            if usage is not None:
                self.version = output.version
                self.dl = usage
                if usage.fallback:
                    self.status = "degraded"
        except Exception:
            # Un fallo de instrumentación no debe modificar la respuesta del agente.
            self.capture_dl = False


@contextmanager
def observe(operation, profile, agent=None, *, version=None, denied=()):
    outcome = Outcome()
    if not audit_log.enabled():
        yield outcome
        return
    outcome.version = version
    outcome.capture_dl = operation in PILOTS
    parent = None if operation == "workflow" else _span.get()
    trace_id = parent[0] if parent else uuid4().hex
    span_id = uuid4().hex
    token = _span.set((trace_id, span_id))
    start = perf_counter_ns()
    try:
        yield outcome
    except BaseException as exc:
        outcome.status = "denied" if isinstance(exc, denied) else "error"
        raise
    finally:
        _span.reset(token)
        try:
            audit_log.append(audit_log.Event(
                timestamp_ms=time_ns() // 1_000_000, trace_id=trace_id,
                span_id=span_id, parent_span_id=parent[1] if parent else None,
                operation=operation, profile=profile if profile in ("lite", "full") else "other",
                agent=agent if agent is None or agent in AGENTS else "other",
                status=outcome.status, version=outcome.version, dl=outcome.dl,
                duration_ms=(perf_counter_ns() - start) / 1_000_000,
            ))
        except (OSError, ValueError):
            # Una auditoría no disponible nunca sustituye el resultado ni la excepción original.
            audit_log.record_drop()


def document_agent(name):
    def decorate(func):
        @wraps(func)
        def wrapped(state, runtime, *args, **kwargs):
            if not audit_log.enabled():
                return func(state, runtime, *args, **kwargs)
            with observe("agent", runtime.profile.name, name) as outcome:
                result = func(state, runtime, *args, **kwargs)
                if len(result["errors"]) > len(state["errors"]):
                    outcome.status = "degraded"
                return result
        return wrapped
    return decorate
