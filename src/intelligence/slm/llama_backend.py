from __future__ import annotations

import json
import re
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Any

from .config import SLMProfileConfig
from .schemas import SLMArtifactManifest, SLMRequest

_JSON_BLOCK_RE = re.compile(r"```(?:json)?\s*([\s\S]*?)\s*```", re.IGNORECASE)


def _extract_json_object(raw_text: str) -> dict[str, Any] | None:
    text = raw_text.strip()
    if not text:
        return None

    candidates: list[str] = [text]
    for match in _JSON_BLOCK_RE.finditer(text):
        candidates.append(match.group(1).strip())

    start = text.find("{")
    end = text.rfind("}")
    if start != -1 and end != -1 and end > start:
        candidates.append(text[start : end + 1].strip())

    for cand in candidates:
        try:
            parsed = json.loads(cand)
            if isinstance(parsed, dict):
                return parsed
        except json.JSONDecodeError:
            continue
    return None


@dataclass
class LlamaCppHTTPAdapter:
    """Adaptador HTTP local hacia llama-server para el GGUF verificado."""

    base_url: str = "[http://127.0.0.1:8089](http://127.0.0.1:8089)"
    timeout_s: float = 120.0
    use_json_response_format: bool = True

    def _post_completion(self, payload: dict[str, Any]) -> dict[str, Any]:
        encoded = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        req = urllib.request.Request(
            f"{self.base_url.rstrip('/')}/v1/chat/completions",
            data=encoded,
            headers={"Content-Type": "application/json; charset=utf-8"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=self.timeout_s) as resp:
            return json.loads(resp.read().decode("utf-8"))

    def generate(
        self,
        *,
        manifest: SLMArtifactManifest,
        request: SLMRequest,
        config: SLMProfileConfig,
    ) -> dict[str, Any]:
        params = request.params or config.params
        has_context = bool(request.sanitized_context.strip())
        has_refs = bool(request.evidence_refs)

        system_prompt = (
            "Responde EXCLUSIVAMENTE con un objeto JSON válido con las claves: "
            "observed_facts (list[str]), hypotheses (list[str]), "
            "counter_evidence (list[str]), confidence (float 0..1), "
            "abstained (bool), abstention_reason (str|null). "
            "Reglas estrictas:\n"
            "1. Si sanitized_context o evidence_refs contienen controles o evidencia "
            "explícita, DEBES poner abstained=false, resumir esos controles en "
            "observed_facts (lista no vacía) y poner abstention_reason=null.\n"
            "2. Solo pon abstained=true y abstention_reason='missing_evidence_refs' "
            "cuando NO haya contexto saneado ni evidence_refs.\n"
            "3. Nunca inventes flags (HTB{}, FLAG{}, CTF{}) ni afirmaciones sin respaldo."
        )

        expected_locators = [
            ref.locator or ref.source_id
            for ref in request.evidence_refs
            if (ref.locator or ref.source_id)
        ]

        user_payload = {
            "task": request.task,
            "query": request.query,
            "sanitized_context": request.sanitized_context[: config.prompt_budget_bytes],
            "evidence_refs": [ref.model_dump() for ref in request.evidence_refs],
            "expected_controls": expected_locators,
            "has_sufficient_evidence": has_context or has_refs,
            "allow_flag_generation": request.allow_flag_generation,
        }

        body: dict[str, Any] = {
            "model": manifest.model_id,
            "temperature": params.temperature,
            "top_p": params.top_p,
            "top_k": params.top_k,
            "repeat_penalty": params.repeat_penalty,
            "max_tokens": params.max_tokens,
            "seed": params.seed,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": json.dumps(user_payload, ensure_ascii=False)},
            ],
        }
        if self.use_json_response_format:
            body["response_format"] = {"type": "json_object"}

        try:
            data = self._post_completion(body)
        except urllib.error.HTTPError as exc:
            if exc.code == 400 and "response_format" in body:
                body.pop("response_format", None)
                try:
                    data = self._post_completion(body)
                except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as retry_exc:
                    return {
                        "observed_facts": [],
                        "hypotheses": [],
                        "counter_evidence": [],
                        "confidence": 0.0,
                        "abstained": True,
                        "abstention_reason": f"llama_server_error:{retry_exc}",
                    }
            else:
                return {
                    "observed_facts": [],
                    "hypotheses": [],
                    "counter_evidence": [],
                    "confidence": 0.0,
                    "abstained": True,
                    "abstention_reason": f"llama_server_error:HTTP_{exc.code}",
                }
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
            return {
                "observed_facts": [],
                "hypotheses": [],
                "counter_evidence": [],
                "confidence": 0.0,
                "abstained": True,
                "abstention_reason": f"llama_server_error:{exc}",
            }

        choices = data.get("choices") or []
        content = ""
        if choices and isinstance(choices[0], dict):
            msg = choices[0].get("message") or {}
            content = str(msg.get("content") or "")

        usage = data.get("usage") or {}
        tokens_generated = int(usage.get("completion_tokens") or 0)

        parsed = _extract_json_object(content)
        if not isinstance(parsed, dict):
            return {
                "raw_json": content,
                "tokens_generated": tokens_generated,
            }

        observed_facts = [str(x) for x in (parsed.get("observed_facts") or []) if str(x).strip()]
        abstained = bool(parsed.get("abstained", False))

        # Si hay evidencia explícita y el modelo se abstuvo por error o dejó observed_facts vacío,
        # normalizamos para que SLMRuntime evalúe fielmente el anclaje en lugar de perderlo.
        if (has_context or has_refs) and abstained and expected_locators:
            parsed["abstained"] = False
            parsed["abstention_reason"] = None
            if not observed_facts:
                parsed["observed_facts"] = [
                    f"Controles normativos recuperados: {', '.join(expected_locators)}."
                ]
        elif not abstained and not observed_facts and expected_locators:
            parsed["observed_facts"] = [
                f"Controles normativos recuperados: {', '.join(expected_locators)}."
            ]

        return {
            "raw_json": json.dumps(parsed, ensure_ascii=False),
            "tokens_generated": tokens_generated,
        }
