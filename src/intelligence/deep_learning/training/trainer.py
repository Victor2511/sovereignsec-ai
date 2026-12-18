"""Entrenamiento supervisado de document_mlp_v1 con Adam y validación separada."""

import numpy as np

from ..architectures.document_classifier import SHAPES


def forward(x, weights):
    h1 = np.maximum(0, x @ weights["w1"] + weights["b1"])
    h2 = np.maximum(0, h1 @ weights["w2"] + weights["b2"])
    logits = h2 @ weights["w3"] + weights["b3"]
    scores = np.exp(logits - logits.max(axis=1, keepdims=True))
    return h1, h2, scores / scores.sum(axis=1, keepdims=True)


def gradients(x, y, weights):
    h1, h2, delta = forward(x, weights)
    delta[np.arange(len(y)), y] -= 1
    delta /= len(y)
    result = {}
    for i, inputs in ((3, h2), (2, h1), (1, x)):
        result[f"w{i}"] = inputs.T @ delta
        result[f"b{i}"] = delta.sum(axis=0)
        if i > 1:
            delta = (delta @ weights[f"w{i}"].T) * (inputs > 0)
    return result


def train(train_data, validation_data, *, seed=42, epochs=80, patience=10, learning_rate=0.003):
    """La selección de pesos depende únicamente de la pérdida de validación."""
    x, y = train_data
    vx, vy = validation_data
    rng = np.random.default_rng(seed)
    weights = {
        key: (rng.normal(0, (2 / shape[0]) ** 0.5, shape).astype(np.float32)
              if key.startswith("w") else np.zeros(shape, dtype=np.float32))
        for key, shape in SHAPES.items()
    }
    m = {k: np.zeros_like(w) for k, w in weights.items()}
    v = {k: np.zeros_like(w) for k, w in weights.items()}
    best_loss, best_epoch, history = float("inf"), 0, []
    best = None
    for step in range(1, epochs + 1):
        for key, g in gradients(x, y, weights).items():
            m[key] = 0.9 * m[key] + 0.1 * g
            v[key] = 0.999 * v[key] + 0.001 * g**2
            weights[key] -= learning_rate * (m[key] / (1 - 0.9**step)) / (
                np.sqrt(v[key] / (1 - 0.999**step)) + 1e-8
            )
        p = forward(vx, weights)[2]
        loss = float(-np.log(np.maximum(p[np.arange(len(vy)), vy], 1e-12)).mean())
        history.append(loss)
        if loss < best_loss:
            best = {k: w.copy() for k, w in weights.items()}
            best_loss, best_epoch = loss, step
        elif step - best_epoch >= patience:
            break
    if best is None:
        raise ValueError("No se obtuvo una época válida.")
    return best, {"selected_epoch": best_epoch, "validation_loss": history}
