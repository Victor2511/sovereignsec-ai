"""E5 opcional, solo local. Importar este módulo no carga ONNX ni lee pesos."""

from hashlib import sha256
from functools import lru_cache
from pathlib import Path
from threading import Lock

SPEC = {
    "repo": "intfloat/multilingual-e5-small", "folder": "model", "license": "MIT",
    "revision": "614241f622f53c4eeff9890bdc4f31cfecc418b3", "prefix": "query: ",
    "model.onnx": "dd476dd0c2514e9b9be83aeb3853fac0763e0bdf4a71645407587d77c48a2d88",
    "tokenizer.json": "0b44a9d7b51c3c62626640cda0e2c2f70fdacdc25bbbd68038369d14ebdf4c39",
}


def local_encoder():
    from src.runtime.profile_manager import PROJECT_ROOT, load_environment

    folder = load_environment().get("E5_MODEL_DIR") or "outputs/phase25/model"
    return shared_model(PROJECT_ROOT / Path(folder).expanduser())


_load_lock = Lock()


@lru_cache(maxsize=1)
def _cached_model(folder: Path):
    return E5(folder)


def shared_model(folder: Path):
    # lru_cache por sí solo permite dos cargas simultáneas en el primer acceso.
    with _load_lock:
        return _cached_model(folder)


def verified(folder: Path, name: str) -> bytes:
    data = (folder / name).read_bytes()
    if sha256(data).hexdigest() != SPEC[name]:
        raise ValueError("Huella E5 incorrecta.")
    return data


def load_tokenizer(data: bytes, max_length: int | None = None):
    """Compatibilidad entre el entorno histórico 0.23 y la API compilada de tokenizers 1."""
    from tokenizers import Tokenizer

    tokenizer = Tokenizer.from_str(data.decode("utf8"))
    if hasattr(tokenizer, "compile"):
        from tokenizers import Truncation

        tokenizer.padding = None
        tokenizer.truncation = Truncation(max_length=max_length) if max_length else None
        return tokenizer.compile()
    tokenizer.no_padding()
    if max_length:
        tokenizer.enable_truncation(max_length=max_length)
    else:
        tokenizer.no_truncation()
    return tokenizer


class E5:
    def __init__(self, folder: Path):
        import onnxruntime as ort
        self.tokenizer = load_tokenizer(verified(folder, "tokenizer.json"), 512)
        options = ort.SessionOptions()
        options.intra_op_num_threads = 2
        self.session = ort.InferenceSession(verified(folder, "model.onnx"), options,
                                            providers=["CPUExecutionProvider"])

    def encode(self, text: str, *, passage: bool) -> list[float]:
        tokens = self.tokenizer.encode(("passage: " if passage else "query: ") + text)
        return self.encode_tokens(tokens)

    def encode_tokens(self, tokens) -> list[float]:
        """Reutiliza la tokenización ya comprobada por el llamador."""
        import numpy as np

        feed = {"input_ids": np.asarray([tokens.ids], dtype=np.int64),
                "attention_mask": np.asarray([tokens.attention_mask], dtype=np.int64),
                "token_type_ids": np.asarray([tokens.type_ids], dtype=np.int64)}
        hidden = self.session.run(None, feed)[0][0]
        vector = hidden.mean(axis=0)  # Una entrada sin relleno.
        norm = np.linalg.norm(vector)
        if vector.shape != (384,) or not np.isfinite(norm) or not norm:
            raise ValueError("Vector E5 inválido.")
        return (vector / norm).tolist()
