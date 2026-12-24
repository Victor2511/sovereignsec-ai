from src.core_ai.contracts import EvidenceRef, FunctionResult, ReasoningLevel
from src.core_ai.router import route_request


def test_router_and_contract() -> None:
    decision = route_request("pcap", profile="full")
    assert decision.task == "detectar_anomalia"
    assert decision.level == ReasoningLevel.LEVEL_0_DETERMINISTIC
    assert decision.use_slm is False

    res = FunctionResult(
        function_name="mapear_grc",
        level_used=ReasoningLevel.LEVEL_1_SHORT_SYNTHESIS,
        observed_facts=["Control mapeado"],
        evidence_refs=[EvidenceRef(source="ISO-27001", locator="A.5")],
    )
    assert not res.abstained
