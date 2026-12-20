"""Proyección efímera de eventos normalizados a estadísticas sin identificadores."""

from itertools import islice
from math import log1p

from src.intelligence.deep_learning.blue_anomaly import WINDOW
from src.skills.blue_team.log_anomaly import Windows
from src.tools.network_forensics import _AUTH_FAILURE, _BYTES_OUT, _DST, _DST_PORT, _address, _event_lines


def aggregate(events):
    if len(events) != WINDOW:
        raise ValueError("Ventana incompleta.")
    failures, volumes, ports, targets = zip(*events)
    sizes = [log1p(v) for v in volumes if v is not None]
    return (sum(failures) / WINDOW, len(sizes) / WINDOW, sum(sizes) / max(1, len(sizes)),
            max(sizes, default=0.), len(set(ports) - {None}) / WINDOW, len(set(targets) - {None}) / WINDOW)


def project(logs: str) -> Windows:
    rows, events, ignored = [], [], 0
    truncated = False
    for i, line in enumerate(islice(_event_lines(logs), 1001)):
        if i == 1000:
            truncated = True
            break
        failed = bool(_AUTH_FAILURE.search(line))
        size, port, target = _BYTES_OUT.search(line), _DST_PORT.search(line), _DST.search(line)
        volume = int(size[1]) if size else None
        service = int(port[1]) if port and 0 < int(port[1]) <= 65535 else None
        address = _address(target[1]) if target else None
        if not failed and volume is None and service is None and address is None:
            ignored += 1
            continue
        events.append((failed, volume, service, address))
        if len(events) == WINDOW:
            rows.append(aggregate(events))
            events.clear()
    return Windows(values=tuple(rows), ignored=ignored, remainder=len(events), truncated=truncated)
