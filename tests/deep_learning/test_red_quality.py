import json
from unittest.mock import Mock

import pytest
from pydantic import ValidationError

from src.core import SkillContext
from src.intelligence.deep_learning import red_quality as dl
from src.intelligence.embeddings import e5
from src.runtime.profile_manager import PROJECT_ROOT
from src.skills.red_team.report_quality import Recommendations, ReportQuality

CTX = SkillContext(agent_id="red_team", profile="lite", skill_id=ReportQuality.ID)


def test_dataset_split_and_head():
    data = json.loads((PROJECT_ROOT / "data/datasets/red_quality.json").read_bytes())
    texts = [text.casefold() for split in data.values() for rows in split.values() for text in rows]
    assert len(set(texts)) == len(texts) == 52
    assert len(dl.load_head()["weights"]) == 384


@pytest.mark.parametrize("score,label", [(-1, "specific"), (0, "uncertain"), (.15, "uncertain"), (1, "vague")])
def test_margin(score, label):
    assert dl.classify([score] + [0] * 383, dict(weights=[1] * 384, bias=0, margin=.15)) == label


def test_limits_and_missing(monkeypatch):
    monkeypatch.setattr(e5, "local_encoder", lambda: pytest.fail("Carga innecesaria"))
    assert ReportQuality().run(Recommendations(texts=(" ", None)), CTX).decisions == ("missing", "limited")
    for texts in [("x" * 1025,), ("x",) * 33]:
        with pytest.raises(ValidationError):
            Recommendations(texts=texts)


def test_token_limit(monkeypatch):
    model = Mock()
    model.tokenizer.encode.return_value.ids = range(512)
    monkeypatch.setattr(e5, "local_encoder", lambda: model)
    assert ReportQuality().run(Recommendations(texts=("texto",)), CTX).decisions == ("limited",)
    model.encode_tokens.assert_not_called()


def test_invalid_head(tmp_path, monkeypatch):
    bad = tmp_path / "invalid.json"
    bad.write_bytes(b"{}")
    monkeypatch.setattr(dl, "HEAD", bad)
    dl.load_head.cache_clear()
    result = ReportQuality().run(Recommendations(texts=("privado", "")), CTX)
    assert result.decisions == ("unavailable", "missing")
    assert "privado" not in result.model_dump_json()
