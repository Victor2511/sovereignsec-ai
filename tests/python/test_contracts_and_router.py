from core_ai.contracts import FunctionResult
from core_ai.router import route_intent

def test_router_and_contract() -> None:
    assert route_intent("pcap") == "detectar_anomalia"
    res = FunctionResult(fn="mapear_grc", confidence=0.9, citations=["ISO-27001-A.5"])
    assert not res.abstained
