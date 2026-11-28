"""Mask recognizable credentials and registered values before logging."""

from __future__ import annotations

import re
from threading import Lock

_REDACTED = "[REDACTED]"
_PRIVATE_KEY = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|\Z)",
    re.IGNORECASE | re.DOTALL,
)
_TOKENS = re.compile(
    r"(?<![A-Za-z0-9])(?:[0-9]{5,16}:[A-Za-z0-9_-]{35}"
    r"|(?:AKIA|ASIA)[A-Z0-9]{16}|gh[pousr]_[A-Za-z0-9]{36,}"
    r"|github_pat_[A-Za-z0-9_]{22,}|glpat-[A-Za-z0-9_-]{20,}"
    r"|AGE-SECRET-KEY-1[A-Z0-9]+)(?![A-Za-z0-9_-])"
)
_URL_CREDENTIALS = re.compile(
    r"[a-z][a-z0-9+.-]*://(?P<credentials>[^/\s@]+:[^/\s@]*)@", re.I
)
_SENSITIVE_FIELD = re.compile(
    r"""(?ix)
    (?<![A-Za-z0-9])
    (?P<field>
        (?:(?:proxy[ _-]?)?authorization|password|passwd|pwd|passphrase
        |api[ _-]?(?:key|token|secret|credentials?)|credentials?
        |(?:access|refresh|bot)[ _-]?token|token|client[ _-]?secret
        |(?:secret[ _-]?)?access[ _-]?key
        |(?:private|encryption)[ _-]?key|secret[ _-]?key|secret)
        ["']?[ \t]*[:=][ \t]*
    )
    (?P<value>"(?:[^"\\]|\\[\s\S])*"|'(?:[^'\\]|\\[\s\S])*'|[^\r\n]+)
    """
)


def _field_span(match: re.Match[str]) -> tuple[int, int]:
    value = match["value"]
    start, end = match.span("value")
    if len(value) >= 2 and value[0] in "\"'" and value[-1] == value[0]:
        return start + 1, end - 1
    return start, end


def _replace_spans(text: str, spans: list[tuple[int, int]]) -> str:
    if not spans:
        return text
    spans.sort()
    start, end = spans[0]
    result: list[str] = []
    previous_end = 0
    for next_start, next_end in spans[1:]:
        if next_start <= end:
            end = max(end, next_end)
        else:
            result.extend((text[previous_end:start], _REDACTED))
            previous_end, start, end = end, next_start, next_end
    result.extend((text[previous_end:start], _REDACTED, text[end:]))
    return "".join(result)


class Redactor:
    """Redact text using built-in patterns and an in-memory literal registry."""

    def __init__(self) -> None:
        self._lock = Lock()
        self._values: set[str] = set()
        self._registered: re.Pattern[str] | None = None

    def register(self, value: str) -> None:
        if not value:
            return
        with self._lock:
            if value in self._values:
                return
            self._values.add(value)
            values = sorted(self._values, key=lambda item: (-len(item), item))
            self._registered = re.compile("|".join(map(re.escape, values)))

    def redact(self, text: str) -> str:
        with self._lock:
            registered = self._registered
        # Find matches on the original text so replacing one kind of credential
        # cannot hide a marker needed to recognize an overlapping credential.
        spans = [match.span() for match in _PRIVATE_KEY.finditer(text)]
        spans.extend(match.span() for match in _TOKENS.finditer(text))
        spans.extend(
            match.span("credentials") for match in _URL_CREDENTIALS.finditer(text)
        )
        spans.extend(_field_span(match) for match in _SENSITIVE_FIELD.finditer(text))
        if registered:
            spans.extend(match.span() for match in registered.finditer(text))
        return _replace_spans(text, spans)


application_redactor = Redactor()


def register_sensitive_value(value: str) -> None:
    """Mask an application credential wherever it occurs in a log record."""
    application_redactor.register(value)
