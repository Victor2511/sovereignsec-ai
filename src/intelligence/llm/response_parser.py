"""Lectura de la respuesta no transmitida por streaming de ambos proveedores."""


def parse_response(body: dict, *, local: bool) -> str:
    answer = body["response"] if local else body["choices"][0]["message"]["content"]
    if not isinstance(answer, str) or not answer.strip():
        raise TypeError("El proveedor devolvió una respuesta vacía o no textual.")
    return answer
