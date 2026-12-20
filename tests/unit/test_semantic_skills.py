from unittest.mock import Mock

import pytest

from src.core import SkillContext, SkillRequest
from src.skills import semantic as sem


def check(skill, texts, sources):
    context = SkillContext(agent_id=skill.ID.split(".")[0], profile="lite", skill_id=skill.ID)
    payload = sem.Comparison(subjects=texts, sources=sources)
    return skill().execute(SkillRequest[sem.Comparison](context=context, payload=payload)).output


@pytest.fixture
def encoder(monkeypatch):
    model = Mock()
    model.encode.side_effect = lambda text, passage: [1., 0.] if "copia" in text else [0., 1.]
    monkeypatch.setattr(sem, "_model", lambda folder: model)
    return model


def test_evidence_and_gap_use_distinct_directions(encoder):
    evidence = ("", "copia verificada")
    controls = ("copia", "red")
    mapping = check(sem.EvidenceMapping, evidence, controls)
    assert [r.reason for r in mapping.rows] == ["missing", "candidate"]
    assert mapping.rows[1].source == 1
    gaps = check(sem.ControlGap, evidence, controls)
    assert [r.reason for r in gaps.rows] == ["candidate", "weak"]
    assert gaps.rows[0].source == 2
    assert "verificada" not in mapping.model_dump_json()


def test_only_explicit_retrieved_citations(encoder):
    controls = ("ISO A.8.13 | copia", "NIST DE.CM-01 | red")
    result = check(sem.Grounding, ("copia A.8.13 y A.9.9", "Sin referencia", "DE.CM-01", "copia DE.CM-01"), controls)
    assert [r.reason for r in result.rows] == ["candidate", "unknown_code", "no_claim", "weak"]
    assert [r.position for r in result.rows] == [1, 1, 3, 4]
    assert result.rows[-1].source == 2


def test_negation_flags_review_even_when_similar(encoder):
    rows = check(sem.Consistency, ("No existe copia", "red"), ("hay copia",)).rows
    assert [r.reason for r in rows] == ["polarity", "weak"]


@pytest.mark.parametrize("skill", sem.SEMANTIC)
def test_unavailable_backend_is_not_a_gap(skill, encoder):
    encoder.encode.side_effect = FileNotFoundError("sensitive")
    result = check(skill, ("copia A.8.13",), ("A.8.13 | copia",))
    assert result.unavailable and not result.rows
    assert "sensitive" not in result.model_dump_json()


def test_missing_sources_do_not_load_model(encoder):
    assert check(sem.Consistency, ("texto",), ()).rows[0].reason == "missing"
    assert check(sem.Grounding, (), ()).total == 0
    encoder.encode.assert_not_called()


def test_local_tokenizer_uses_requested_limit():
    from tokenizers import Tokenizer, models, pre_tokenizers
    from src.intelligence.embeddings.e5 import load_tokenizer

    tokenizer = Tokenizer(models.WordLevel({"dato": 0, "?": 1}, unk_token="?"))
    tokenizer.pre_tokenizer = pre_tokenizers.Whitespace()
    data = tokenizer.to_str().encode()
    assert len(load_tokenizer(data, 2).encode("dato dato dato").ids) == 2
    assert len(load_tokenizer(data).encode("dato dato dato").ids) == 3
