"""Catalog services: domains, products and search. Library only (no workspace overrides)."""

from __future__ import annotations

import difflib

from synthlog.catalog import catalog
from synthlog.config import load_config
from synthlog.errors import InputError
from synthlog.models.catalog import CatalogList, CatalogProduct, CatalogSearch, DomainList
from synthlog.profiles import loader


def _products() -> list[CatalogProduct]:
    _, products = catalog.load_catalog()
    found, _invalid = loader.discover(load_config().library)
    return catalog.with_status(products, found)


def domains() -> DomainList:
    return DomainList(domains=list(catalog.load_catalog()[0]))


def list_products(domain: str | None = None, priority: str | None = None) -> CatalogList:
    known = [d.id for d in catalog.load_catalog()[0]]
    if domain is not None and domain not in known:
        close = difflib.get_close_matches(domain, known, n=3)
        hint = f"did you mean: {', '.join(close)}" if close else f"known: {', '.join(known)}"
        raise InputError(f"unknown domain '{domain}'; {hint} (see 'synthlog catalog domains')")
    wanted = None
    if priority is not None:
        wanted = next((p for p in catalog.PRIORITIES if p.lower() == priority.lower()), None)
        if wanted is None:
            raise InputError(
                f"unknown priority '{priority}'; use one of: {', '.join(catalog.PRIORITIES)}"
            )
    items = [
        p
        for p in _products()
        if (domain is None or p.domain == domain) and (wanted is None or p.priority == wanted)
    ]
    items.sort(key=catalog.sort_key)
    return CatalogList(domain=domain, priority=wanted, count=len(items), products=items)


def search(text: str) -> CatalogSearch:
    needle = text.strip().lower()
    if not needle:
        raise InputError("search text must not be empty")
    items = [
        p
        for p in _products()
        if any(
            needle in value.lower() for value in (p.id, p.product, p.vendor, p.profile_family or "")
        )
    ]
    items.sort(key=catalog.sort_key)
    hint = None
    if not items:
        hint = "no product matches; try a shorter text, or see 'synthlog catalog domains'"
    elif len(items) > 1:
        hint = "several products match: ask which one to use"
    return CatalogSearch(query=text, count=len(items), products=items, hint=hint)
