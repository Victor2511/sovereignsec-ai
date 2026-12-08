"""Entradas sintéticas compartidas por la CLI y Streamlit."""

from dataclasses import dataclass

from src.graph.workflow import Evidence


@dataclass(frozen=True)
class Scenario:
    target_scope: str
    evidence: Evidence


SCENARIOS = {
    "SovereignSec AI": Scenario(
        target_scope="https://sovereignsec.example.test",
        evidence=Evidence(
            kind="http",
            text=(
                "HTTP/1.1 200 OK\n"
                "Content-Type: text/html\n"
                "Access-Control-Allow-Origin: *\n"
                "X-Contact: demo@example.test\n"
                "GET /metrics 200\n"
            ),
        ),
    ),
    "CaudalSec": Scenario(
        target_scope="Centro SOC de CaudalSec · simulación",
        evidence=Evidence(
            kind="logs",
            text=(
                "failed password src=10.14.2.7 user=operador-demo\n" * 5
                + "src=10.14.2.7 domain=revision.example.test verdict=suspicious\n"
            ),
        ),
    ),
    "ViaLens": Scenario(
        target_scope="Infraestructura ViaLens · simulación",
        evidence=Evidence(
            kind="iac",
            filename="compose.yaml",
            text=(
                "services:\n"
                "  preview:\n"
                "    image: alpine\n"
                "    privileged: true\n"
                "    user: root\n"
                '    ports: ["0.0.0.0:8080:80"]\n'
            ),
        ),
    ),
}
