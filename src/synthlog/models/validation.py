"""Result models of `profile validate`."""

from __future__ import annotations

from pydantic import BaseModel, Field


class SampleUse(BaseModel):
    ref: str
    lines: int  # non-blank lines read
    selected: int  # lines matching provenance.select
    unparsed: int  # lines that could not be parsed


class ShapeIssue(BaseModel):
    # envelope, unknown_key, missing_key, order, value_shape, column_count, timestamp, parse
    kind: str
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


class RuleCheck(BaseModel):
    """An expected rule checked against its definition from the Wazuh API."""

    key: str  # event type or event ID the rule is expected for
    rule_id: str
    ok: bool
    level: int | None = None
    description: str | None = None
    problem: str | None = None
    chain: list[str] = Field(default_factory=list)  # if_sid parents followed, nearest first
    unchecked: list[str] = Field(default_factory=list)  # "<rule> <condition>" not checked


class WazuhResult(BaseModel):
    url: str
    rules_check: str = "logtest"  # or "definition": rules read from GET /rules, not fired
    fields: list[str] = Field(default_factory=list)  # decoded fields required on every line
    rule_checks: list[RuleCheck] = Field(default_factory=list)  # rules_check == "definition"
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


class SyntheticPool(BaseModel):
    """Agent-invented (`synthetic: true`) entries of one pool."""

    pool: str
    entries: list[str]  # cve, name or id of each entry


class ValidateResult(BaseModel):
    profile: str
    path: str
    representation: str
    samples: list[SampleUse]
    events: int
    passed: bool
    issues: list[ShapeIssue] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)
    synthetic: list[SyntheticPool] = Field(default_factory=list)  # synthetic pool entries
    marked: bool = False  # --mark rewrote status: draft to validated
    wazuh: WazuhResult | None = None  # only with --wazuh
