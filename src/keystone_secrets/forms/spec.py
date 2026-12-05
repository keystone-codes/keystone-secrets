"""Form field and layout description for one-time secret pages."""

from __future__ import annotations

import re
from dataclasses import dataclass

_FIELD_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")


@dataclass(frozen=True)
class FormField:
    name: str
    label_ru: str
    label_en: str
    secret: bool
    max_length: int = 4096

    def __post_init__(self) -> None:
        if not _FIELD_NAME_RE.fullmatch(self.name):
            raise ValueError(f"invalid field name: {self.name!r}")
        if not 1 <= self.max_length <= 65536:
            raise ValueError("max_length must be between 1 and 65536")


@dataclass(frozen=True)
class FormSpec:
    title_ru: str
    title_en: str
    fields: tuple[FormField, ...]
    lede_ru: str = ""
    lede_en: str = ""

    def __post_init__(self) -> None:
        names = [field.name for field in self.fields]
        if len(names) != len(set(names)):
            raise ValueError("duplicate field names")
        if not any(field.secret for field in self.fields):
            raise ValueError("at least one secret field is required")

    def secret_names(self) -> tuple[str, ...]:
        return tuple(field.name for field in self.fields if field.secret)
