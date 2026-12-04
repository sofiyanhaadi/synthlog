"""Result models of `profile validate`."""

from __future__ import annotations

from pydantic import BaseModel, Field


class SampleUse(BaseModel):
    ref: str
    lines: int  # non-blank lines read
    selected: int  # lines matching provenance.select
    unparsed: int  # lines that could not be parsed


class ShapeIssue(BaseModel):
    kind: str  # envelope, unknown_key, missing_key, order, value_shape, parse
    key: str
    message: str
    count: int  # rendered lines affected
    rendered_example: str | None = None
    sample_example: str | None = None


class WazuhLine(BaseModel):
    """Outcome of one line sent to Wazuh `/logtest`."""

    source: str  # "sample" or "rendered"
    index: int  # 1-based position within its source
    event_type: str | None = None  # rendered lines only
    line: str  # as sent (PRI stripped), shortened
    decoder: str | None = None
    parent: str | None = None
    matched: str | None = None  # the accepted decoder that matched
    rule_id: str | None = None
    rule_level: int | None = None
    rule_description: str | None = None
    ok: bool
    problem: str | None = None


class WazuhResult(BaseModel):
    url: str
    api_version: str | None = None
    decoders: list[str] = Field(default_factory=list)  # accepted decoders (any of)
    decoded_by: dict[str, int] = Field(default_factory=dict)  # accepted decoder -> line count
    rules: dict[str, str] = Field(default_factory=dict)  # expected rule per event type
    insecure: bool = False  # TLS verification was switched off
    samples_sent: int = 0
    samples_ok: int = 0
    rendered_sent: int = 0
    rendered_ok: int = 0
    passed: bool = False
    lines: list[WazuhLine] = Field(default_factory=list)


class ValidateResult(BaseModel):
    profile: str
    path: str
    representation: str
    samples: list[SampleUse]
    events: int
    passed: bool
    issues: list[ShapeIssue] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)
    marked: bool = False  # --mark rewrote status: draft to validated
    wazuh: WazuhResult | None = None  # only with --wazuh
