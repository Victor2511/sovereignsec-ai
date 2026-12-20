"""Pruebas de la cabeza multietiqueta sin descargar modelos."""

from unittest.mock import Mock

import pytest

from src.core import SkillContext
from src.intelligence.deep_learning import ai_safety as dl
from src.skills.ai_safety.risk_dl import ClassifyDL, SafetyText

CTX = SkillContext(agent_id="ai_safety", skill_id=ClassifyDL.ID, profile="full")


def test_published_head_and_multiple_labels():
    head = dl.load_head()
    assert len(head["weights"]) == 4
    assert all(len(w) == 384 for w in head["weights"])
    vector = [0.] * 384
    assert dl.predict(vector, dict(head, bias=[1., 0., 1., 0.])) == dl.LABELS[::2]
    assert not dl.predict(vector, dict(head, bias=[0.] * 4))


@pytest.mark.parametrize("vector", [[0.], [float("nan")] * 384, [float("inf")] * 384])
def test_invalid_vectors(vector):
    with pytest.raises(ValueError):
        dl.predict(vector, dl.load_head())


def test_corrupt_head(tmp_path, monkeypatch):
    path = tmp_path / "invalid.json"
    path.write_bytes(b"{}")
    monkeypatch.setattr(dl, "HEAD", path)
    dl.load_head.cache_clear()
    with pytest.raises(ValueError, match="Huella"):
        dl.load_head()


def test_empty_and_truncated(monkeypatch):
    factory = Mock()
    monkeypatch.setattr(dl, "encoder", factory)
    assert ClassifyDL().run(SafetyText(sanitized=" "), CTX).outcome == "empty"
    factory.assert_not_called()
    factory.return_value.tokenizer.encode.return_value.ids = [1] * 512
    factory.return_value.encode_tokens.return_value = [0.] * 384
    assert ClassifyDL().run(SafetyText(sanitized="ejemplo"), CTX).truncated


def test_data_separation_and_deterministic_training():
    np = pytest.importorskip("numpy")
    from scripts.train_ai_safety import dataset, fit

    assert {k: len(v) for k, v in dataset().items()} == {"train": 56, "validation": 22, "test": 32}
    x = np.eye(4)
    assert fit(x, x, x, x) == fit(x, x, x, x)

