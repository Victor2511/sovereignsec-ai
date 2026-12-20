"""Patrones de consulta comunes a la selección de fuentes y a las respuestas."""

import re


_REPORT = re.compile(r"\b(?:informe(?: forense)?|reporte completo|analisis detallado|resumen ejecutivo|cierra el caso)\b")


_FILE = re.compile(r"(?<![\w.-])([\w.-]+\.(?:pcapng?|v?mem|exe|dll|bin|json|apx|aspx|ashx|php|jsp|ps1|vbs|vbe|js|jse|hta|bat|cmd|wsf|msi))(?![\w.-])", re.I)
_SUMMARY = re.compile(r"\b(?:que (?:encontraste|detectaste|viste)|que hay|hallazgos|resum(?:e|en)|what did you find)\b")


_VERDICT_REQUEST = re.compile(r"\b(?:veredicto|triaje|malware confirmado|confirma(?:r)? que sea malware|"
                              r"(?:es|sea) (?:un |una )?malware|(?:es|sea) malicios[oa])\b")


_C2_REQUEST = re.compile(r"\b(?:c2|c&c|(?:comando|mando) y control|command[ -]and[ -]control|beaconing)\b")
_PERSISTENCE_PATH = re.compile(
    r"(?=.*\b(?:persistence|persistencia|implant\w*|startup|servicio|service)\b)"
    r"(?=.*\b(?:ruta|path|ubicacion)\b)"
)
_SHELL_PROCESS = re.compile(
    r"(?=.*\b(?:reverse shell|shell inversa)\b)(?=.*\b(?:procesos?|process(?:es)?|pid)\b)"
)
