"""Resumen local de eventos válidos sin reproducir líneas dañadas."""
import argparse
from collections import Counter, OrderedDict, defaultdict
import json
from math import ceil
from statistics import fmean

from pydantic import ValidationError

from . import audit_log

FAILURES = {"error", "inference_error", "invalid_model", "missing_model", "invalid_config", "missing_dependency"}


def summary(*, trace_id: str | None = None, recent: int = 0):
    groups = defaultdict(lambda: ([], Counter()))
    invalid = 0
    path = audit_log.AUDIT
    snapshots = []
    size = 0
    available = counters_available = True
    totals = audit_log.Counters()
    active = False
    try:
        if path.parent.exists() and (any(audit_log.paths()) or audit_log.stats_path().exists()):
            with audit_log.locked():
                # Leer una generación coherente de archivos. Validar fuera del bloqueo.
                snapshots = [file.read_bytes() for file in audit_log.paths()]
                active = path.exists()
                size = path.stat().st_size if active else 0
                try:
                    totals = audit_log.counters()
                except (OSError, ValueError):
                    counters_available = False
                pending = audit_log.pending_counts()
        else:
            pending = audit_log.pending_counts()
    except OSError:
        available = counters_available = False
        pending = audit_log.pending_counts()

    traces = OrderedDict()
    selected = []
    retained = 0
    for snapshot in snapshots:
        for line in snapshot.splitlines():
            try:
                event = audit_log.Event.model_validate_json(line)
            except ValidationError:
                invalid += 1
                continue
            retained += 1
            if recent:
                traces.pop(event.trace_id, None)
                traces[event.trace_id] = event.timestamp_ms
                if len(traces) > recent:
                    traces.popitem(last=False)
            if trace_id is not None:
                if event.trace_id != trace_id:
                    continue
                selected.append(event.model_dump())
            durations, counts = groups[event.operation, event.agent, event.profile, event.version]
            durations.append(event.duration_ms)
            counts[event.status] += 1
    rows = []
    for (operation, agent, profile, version), (durations, counts) in groups.items():
        durations.sort()
        rows.append(dict(operation=operation, agent=agent, profile=profile, version=version,
                         calls=len(durations), statuses=counts, failures=sum(counts[k] for k in FAILURES),
                         mean_ms=fmean(durations), p95_ms=durations[ceil(len(durations) * .95) - 1]))
    counts = {name: value + pending.get(name, 0) for name, value in totals.model_dump().items()}
    report = dict(
        groups=rows, invalid_lines=invalid, enabled=audit_log.enabled(),
        at_capacity=active and size >= audit_log.limit() - 512,
        attempted=counts["written"] + counts["dropped"], retained=retained, storage_available=available, counters_available=counters_available,
        active_bytes=size, limit_bytes=audit_log.limit(), backups=audit_log.backups(),
        pending=pending, **counts,
    )
    if recent:
        report["recent"] = [
            dict(trace_id=key, timestamp_ms=traces[key]) for key in reversed(traces)
        ]
    if trace_id is not None:
        report["events"] = selected
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Métricas locales de observabilidad documental.")
    parser.add_argument("--recent", type=int, default=0, help="Últimas trazas con eventos conservados (1–100).")
    parser.add_argument("--trace", help="Identificador de traza de 32 caracteres hexadecimales.")
    args = parser.parse_args()
    if not 0 <= args.recent <= 100:
        parser.error("El número de trazas debe estar entre 0 y 100.")
    if args.trace is not None and (len(args.trace) != 32 or set(args.trace) - set("0123456789abcdef")):
        parser.error("Identificador de traza inválido.")
    print(json.dumps(summary(trace_id=args.trace, recent=args.recent), indent=2))
