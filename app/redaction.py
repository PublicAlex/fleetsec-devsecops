"""V-08: redaccion de datos personales y secretos en los logs (Ley 1581).

Actua en el formatter, sobre el texto final: cubre todos los niveles, los argumentos y las trazas.
"""
import json
import logging
import re

_RULES = [
    (re.compile(r"\beyJ[\w-]+\.[\w-]+\.[\w-]*"), "[TOKEN]"),
    (re.compile(r"(?i)\bbearer\s+\S+"), "Bearer [TOKEN]"),
    (re.compile(r"""(?i)(["']?\b(?:password|passwd|contrasena|contraseña|secret|token|authorization)["']?\s*[:=]\s*)("[^"]*"|'[^']*'|[^\s,;&}]+)"""), r"\1[SECRETO]"),
    (re.compile(r"[\w.+%-]+(?:@|%40)[\w-]+(?:\.[\w-]+)+"), "[EMAIL]"),
    (re.compile(r"(?<![\w.])(?:\+?57[\s-]?)?3\d{2}[\s-]?\d{3}[\s-]?\d{4}(?![\w])"), "[TELEFONO]"),
    (re.compile(r"(?<![\w.])\d{1,3}(?:\.\d{3}){2,3}(?![\w])"), "[DOCUMENTO]"),
    (re.compile(r"(?<![\w.])\d{6,10}(?![\w])"), "[DOCUMENTO]"),
]


def redact(text: str) -> str:
    for pattern, replacement in _RULES:
        text = pattern.sub(replacement, text)
    return text


class RedactingFormatter(logging.Formatter):
    def format(self, record):
        entry = {
            "time": self.formatTime(record, "%Y-%m-%dT%H:%M:%S%z"),
            "level": record.levelname,
            "logger": record.name,
            "message": redact(record.getMessage()),
        }
        if record.exc_info:
            entry["exception"] = redact(self.formatException(record.exc_info))
        return json.dumps(entry, ensure_ascii=False)


def configure_logging():
    root = logging.getLogger()
    if not root.handlers:
        root.addHandler(logging.StreamHandler())
    if root.level > logging.INFO:
        root.setLevel(logging.INFO)
    for name in (None, "uvicorn", "uvicorn.error", "uvicorn.access"):
        for handler in logging.getLogger(name).handlers:
            handler.setFormatter(RedactingFormatter())
    # httpx registra la URL completa de cada peticion.
    logging.getLogger("httpx").setLevel(logging.WARNING)
