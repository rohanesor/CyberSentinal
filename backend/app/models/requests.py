"""Request models for detection API operations."""

import re
from typing import Annotated, Self

from pydantic import (
    BaseModel,
    ConfigDict,
    HttpUrl,
    StringConstraints,
    field_validator,
    model_validator,
)

MAX_TEXT_CHARS = 100_000
MeaningfulText = Annotated[
    str,
    StringConstraints(strip_whitespace=True, min_length=1, max_length=MAX_TEXT_CHARS),
]


class DetectionRequest(BaseModel):
    """Content submitted for analysis.

    Text and URL are independently optional, but at least one must be present.
    """

    model_config = ConfigDict(extra="forbid")

    text: MeaningfulText | None = None
    url: HttpUrl | None = None

    @field_validator("url", mode="before")
    @classmethod
    def reject_ambiguous_url_syntax(cls, value: object) -> object:
        if value is None or isinstance(value, HttpUrl) or not isinstance(value, str):
            return value
        stripped = value.strip()
        if not re.match(r"^https?://[^/?#\s]", stripped, flags=re.IGNORECASE):
            raise ValueError("URL must include an unambiguous HTTP(S) hostname.")
        return stripped

    @model_validator(mode="after")
    def require_input(self) -> Self:
        if self.text is None and self.url is None:
            raise ValueError("At least one of text or url must be provided.")
        return self
