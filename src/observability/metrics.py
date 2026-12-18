"""Resumen local de eventos válidos sin reproducir líneas dañadas."""
from collections import Counter, defaultdict
import json
from math import ceil
from statistics import fmean

from pydantic import ValidationError

from . import audit_log

FAILURES = {"error", "inference_error", "invalid_model", "missing_model", "invalid_config", "missing_dependency"}


def summary():
    groups = defaultdict(list)
    invalid = 0
    path = audit_log.AUDIT
    if path.exists():
        with path.open("rb") as stream:
            for line in stream:
                try:
                    event = audit_log.Event.model_validate_json(line)
                except ValidationError:
                    invalid += 1
                    continue
                groups[event.operation, event.agent, event.profile, event.version].append(event)
    rows = []
    for (operation, agent, profile, version), events in groups.items():
        durations = sorted(e.duration_ms for e in events)
        counts = Counter(e.status for e in events)
        rows.append(dict(operation=operation, agent=agent, profile=profile, version=version,
                         calls=len(events), statuses=counts, failures=sum(counts[k] for k in FAILURES),
                         mean_ms=fmean(durations), p95_ms=durations[ceil(len(events) * .95) - 1]))
    return dict(groups=rows, invalid_lines=invalid, enabled=audit_log.enabled(),
                at_capacity=path.exists() and path.stat().st_size >= audit_log.LIMIT - 512)


if __name__ == "__main__":
    print(json.dumps(summary(), indent=2))
