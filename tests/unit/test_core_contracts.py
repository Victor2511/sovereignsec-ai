"""Contratos de fase 1. Sin servicios externos, credenciales ni modelos de lenguaje."""

from unittest.mock import Mock

import pytest
from pydantic import BaseModel, ConfigDict, ValidationError

from src.core import BaseAgent, BaseSkill, SkillContext, SkillContractError, SkillRequest, SkillResult
from src.core.logging import skill_log_fields
from src.state.security_state import SecurityState


class Document(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")
    text: str


class Count(BaseModel):
    words: int


class WordCount(BaseSkill[Document, Count]):
    def run(self, payload: Document, context: SkillContext) -> Count:
        return Count(words=len(payload.text.split()))


@pytest.fixture
def context():
    return SkillContext(agent_id="report", skill_id="shared.word_count", profile="lite")


def test_bound_agent_accepts_existing_state_without_adapter():
    def attach_report(state: SecurityState) -> SecurityState:
        return {**state, "artifacts": {**state["artifacts"], "report": "ok"}}

    agent: BaseAgent = attach_report
    state: SecurityState = {
        "session_id": "demo", "profile": "lite", "target_scope": "test",
        "raw_input_summary": "", "sanitized_context": "", "contains_sensitive_data": False,
        "redaction_log": [], "retrieved_controls": [], "findings": [], "artifacts": {}, "errors": [],
    }
    result = agent(state)
    assert result.keys() == SecurityState.__required_keys__
    assert result["artifacts"] == {"report": "ok"}
    assert state["artifacts"] == {}


@pytest.mark.parametrize("override", [
    {"profile": "unknown"}, {"agent_id": ""}, {"skill_id": "count"},
    {"skill_id": "shared..count"}, {"skill_id": "shared.count\n"},
    {"agent_id": "Report"}, {"unexpected": True},
])
def test_invalid_context_rejected(context, override):
    with pytest.raises(ValidationError):
        SkillContext.model_validate({**context.model_dump(), **override})


def test_typed_round_trip_and_log_fields(context):
    request = SkillRequest[Document](context=context, payload=Document(text="nota privada"))
    skill = WordCount("shared.word_count", Document, Count)
    result = skill.execute(request)
    assert result.context == context
    assert result.output == Count(words=2)
    assert SkillResult[Count].model_validate_json(result.model_dump_json()) == result
    assert "nota privada" not in repr(request)
    assert "nota privada" not in repr(SkillResult[Document](context=context, output=request.payload))
    assert skill_log_fields(context) == {
        "agent_id": "report", "skill_id": "shared.word_count", "profile": "lite",
    }
    with pytest.raises(ValidationError):
        context.profile = "full"


def test_envelopes_validate_payload_and_forbid_extra_fields(context):
    with pytest.raises(ValidationError):
        SkillRequest[Document](context=context, payload={"text": 123})
    with pytest.raises(ValidationError):
        SkillResult[Count](context=context, output=Count(words=1), debug="privado")


def test_reject_invalid_declaration():
    with pytest.raises(SkillContractError):
        WordCount("bad id", Document, Count)


def test_reject_wrong_skill_or_input_before_run(context, monkeypatch):
    skill = WordCount("shared.word_count", Document, Count)
    run = Mock()
    monkeypatch.setattr(skill, "run", run)
    other = SkillContext(agent_id="report", skill_id="shared.other", profile="full")
    with pytest.raises(SkillContractError, match="otra skill"):
        skill.execute(SkillRequest[Document](context=other, payload=Document(text="demo")))
    with pytest.raises(SkillContractError, match="entrada"):
        skill.execute(SkillRequest[Count](context=context, payload=Count(words=0)))
    run.assert_not_called()


def test_reject_wrong_output(context, monkeypatch):
    skill = WordCount("shared.word_count", Document, Count)
    monkeypatch.setattr(skill, "run", lambda payload, context: payload)
    with pytest.raises(SkillContractError, match="salida"):
        skill.execute(SkillRequest[Document](context=context, payload=Document(text="demo")))
