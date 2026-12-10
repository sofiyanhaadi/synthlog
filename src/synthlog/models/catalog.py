"""Result models of the catalog services."""

from __future__ import annotations

from pydantic import BaseModel


class CatalogDomain(BaseModel):
    id: str  # slug of the label, e.g. firewall_ngfw
    label: str
    priority: str  # Core, Supporting or Non-security
    products: int


class DomainList(BaseModel):
    domains: list[CatalogDomain]


class LogTypeStatus(BaseModel):
    log_type: str  # profile id without the family, e.g. utm_ips
    profile_id: str
    status: str  # draft, validated, approved, or stale (approved, but edited since)


class CatalogProduct(BaseModel):
    id: str  # Elastic package name
    product: str
    vendor: str
    domain: str
    domain_label: str
    priority: str
    profile_family: str | None
    status: str  # approved, validated, draft, stale or samples_only
    log_types: list[LogTypeStatus]  # library profiles of the family
    sample_log_types: list[str]  # data streams that have samples
    sample_files: int
    collection: str | None  # syslog/file, API/cloud, or "syslog/file + API/cloud"
    deprecated: bool
    categories: list[str]


class CatalogList(BaseModel):
    domain: str | None
    priority: str | None
    count: int
    products: list[CatalogProduct]


class CatalogSearch(BaseModel):
    query: str
    count: int
    products: list[CatalogProduct]
    hint: str | None = None
