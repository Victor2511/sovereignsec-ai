"""Pruebas del catálogo, permisos y ejecución documental sin servicios externos."""

import pytest
from pydantic import ValidationError

from src.core import SkillContext, SkillContractError, SkillRequest
from src.skills import SkillConfigError, SkillPermissionError, SkillRegistry, load_executor
from src.skills.shared.word_count import Count, Document, WordCount

SKILL = "shared.word_count"
CATALOG = "skills: {shared.word_count: {enabled: true, profiles: [lite]}}"
AGENTS = "agents: {report: {enabled: true, skills: [shared.word_count]}}"


def configure(path, catalog=CATALOG, agents=AGENTS):
    (path / "skills.yaml").write_text(catalog, encoding="utf-8")
    (path / "agents.yaml").write_text(agents, encoding="utf-8")
    return load_executor(path)


def request_for(agent="report", profile="lite", name=SKILL):
    context = SkillContext(agent_id=agent, profile=profile, skill_id=name)
    return SkillRequest[Document](context=context, payload=Document(text="  uno\tdos\ntres  "))


@pytest.mark.parametrize("agent", ["grc", "report"])
@pytest.mark.parametrize("profile", ["lite", "full"])
def test_default_config_round_trip(agent, profile, monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    executor = load_executor()
    specific = "grc.evidence_coverage" if agent == "grc" else "report.validate_references"
    assert executor.allowed(agent, profile) == {SKILL, "shared.summarize", specific}
    request = request_for(agent, profile)
    result = executor.execute(request, agent_id=agent, profile=profile)
    assert result.context == request.context
    assert result.output == Count(words=3)


def test_registry_rejects_duplicate_and_missing_implementations():
    with pytest.raises(SkillContractError, match="duplicado"):
        SkillRegistry([WordCount(), WordCount()])
    with pytest.raises(SkillContractError, match="registrada"):
        SkillRegistry([]).resolve(SKILL)


@pytest.mark.parametrize("agent", ["aegis", "ai_safety", "blue_team", "cloud_sec", "red_team", "unknown"])
def test_unassigned_agents_have_no_permissions(agent):
    executor = load_executor()
    assert SKILL not in executor.allowed(agent, "lite")
    if agent not in ("aegis", "ai_safety"):
        assert not executor.allowed(agent, "lite")
    with pytest.raises(SkillPermissionError):
        executor.execute(request_for(agent), agent_id=agent, profile="lite")


@pytest.mark.parametrize(("message", "agent", "profile"), [
    (request_for("grc"), "report", "lite"),
    (request_for(profile="full"), "report", "lite"),
    (request_for(profile="full"), "report", "full"),
    (request_for(name="shared.missing"), "report", "lite"),
])
def test_denial_precedes_resolution(message, agent, profile, tmp_path, monkeypatch):
    executor = configure(tmp_path)
    monkeypatch.setattr(SkillRegistry, "resolve", lambda *_: pytest.fail("Resolución prematura"))
    with pytest.raises(SkillPermissionError):
        executor.execute(message, agent_id=agent, profile=profile)


@pytest.mark.parametrize(("catalog", "agents"), [
    (CATALOG.replace("true", "false"), AGENTS),
    (CATALOG, AGENTS.replace("true", "false")),
    (CATALOG, "agents: {}"),
])
def test_disabled_or_missing_assignment_is_denied(tmp_path, catalog, agents):
    original = configure(tmp_path)
    changed = configure(tmp_path, catalog, agents)
    assert original.allowed("report", "lite") == {SKILL}
    assert not changed.allowed("report", "lite")
    with pytest.raises(SkillPermissionError):
        changed.execute(request_for(), agent_id="report", profile="lite")


@pytest.mark.parametrize(("catalog", "agents"), [
    ("skills: {}", AGENTS),
    (CATALOG.replace(SKILL, "shared.unknown"), AGENTS),
    (CATALOG.replace("lite", "unknown"), AGENTS),
    (CATALOG.replace("lite", "lite, lite"), AGENTS),
    (CATALOG.replace("true", '"true"'), AGENTS),
    (CATALOG.replace("true", "false, enabled: true"), AGENTS),
    (CATALOG, AGENTS.replace("report", "unknown")),
    (CATALOG, AGENTS.replace(SKILL, f"{SKILL}, {SKILL}")),
    (CATALOG, AGENTS.replace("enabled", "unknown")),
    (CATALOG, AGENTS + "\nagents: {}"),
    (CATALOG, "agents: ["),
    (CATALOG, "!!python/tuple []"),
])
def test_invalid_config_fails_at_load(tmp_path, catalog, agents):
    with pytest.raises(SkillConfigError):
        configure(tmp_path, catalog, agents)


def test_missing_config_does_not_fall_back_to_defaults(tmp_path):
    with pytest.raises(SkillConfigError, match="skills.yaml"):
        load_executor(tmp_path)


def test_input_contract_checked_after_permission():
    context = request_for().context
    with pytest.raises(ValidationError):
        Document(text=42)
    wrong = SkillRequest[Count](context=context, payload=Count(words=1))
    with pytest.raises(SkillContractError, match="entrada"):
        load_executor().execute(wrong, agent_id="report", profile="lite")
