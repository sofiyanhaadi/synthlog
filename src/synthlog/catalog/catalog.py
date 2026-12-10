"""Load the packaged SOC product catalog and attach the status of library profiles."""

from __future__ import annotations

import csv
import re
from functools import lru_cache
from pathlib import Path

import yaml

from synthlog.models.catalog import CatalogDomain, CatalogProduct, LogTypeStatus
from synthlog.profiles.loader import LoadedProfile

DATA_DIR = Path(__file__).with_name("data")
PRIORITIES = ("Core", "Supporting", "Non-security")

# Vendors whose name is not the first word of the product name.
_VENDOR_PREFIXES = {
    "palo alto": "Palo Alto Networks",
    "check point": "Check Point",
    "trend micro": "Trend Micro",
    "zero networks": "Zero Networks",
}
# Best status first; products without any profile are `samples_only`.
_STATUS_ORDER = ("approved", "validated", "draft", "stale", "samples_only")


def slug(text: str) -> str:
    """`Firewall / NGFW` -> `firewall_ngfw`."""
    return re.sub(r"[^a-z0-9]+", "_", text.lower()).strip("_")


def vendor_of(product: str) -> str:
    lowered = product.lower()
    for prefix, vendor in _VENDOR_PREFIXES.items():
        if lowered.startswith(prefix):
            return vendor
    return product.split()[0] if product.split() else product


def _split(value: str) -> list[str]:
    return [part.strip() for part in value.split(",") if part.strip()]


@lru_cache(maxsize=1)
def families() -> dict[str, str]:
    """Package name -> profile_family, from the packaged `families.yaml`."""
    data = yaml.safe_load((DATA_DIR / "families.yaml").read_text(encoding="utf-8")) or {}
    return {str(k): str(v) for k, v in data.items()}


@lru_cache(maxsize=1)
def load_catalog() -> tuple[tuple[CatalogDomain, ...], tuple[CatalogProduct, ...]]:
    """Domains and products in CSV order, without profile status (cached)."""
    with (DATA_DIR / "soc_mapping.csv").open(encoding="utf-8", newline="") as handle:
        rows = list(csv.DictReader(handle))
    mapping = families()
    counts: dict[str, int] = {}
    meta: dict[str, tuple[str, str]] = {}
    products: list[CatalogProduct] = []
    for row in rows:
        domain_id = slug(row["soc_domain"])
        meta.setdefault(domain_id, (row["soc_domain"], row["soc_priority"]))
        counts[domain_id] = counts.get(domain_id, 0) + 1
        package = row["package"]
        products.append(
            CatalogProduct(
                id=package,
                product=row["product"],
                vendor=vendor_of(row["product"]),
                domain=domain_id,
                domain_label=row["soc_domain"],
                priority=row["soc_priority"],
                profile_family=mapping.get(package),
                status="samples_only",
                log_types=[],
                sample_log_types=_split(row["data_streams"]),
                sample_files=int(row["sample_files"] or 0),
                collection=row["collection"] or None,
                deprecated=row["deprecated"].strip().lower() == "yes",
                categories=_split(row["elastic_categories"]),
            )
        )
    domains = [
        CatalogDomain(id=i, label=label, priority=prio, products=counts[i])
        for i, (label, prio) in meta.items()
    ]
    domains.sort(key=lambda d: PRIORITIES.index(d.priority))  # stable: CSV order within a priority
    return tuple(domains), tuple(products)


def _log_status(item: LoadedProfile) -> str:
    status = item.profile.status
    return "stale" if status == "approved" and item.approval == "modified" else status


def with_status(
    products: tuple[CatalogProduct, ...], found: dict[str, LoadedProfile]
) -> list[CatalogProduct]:
    """Copies of the products with the library profiles of their family attached."""
    by_family: dict[str, list[LoadedProfile]] = {}
    for item in found.values():
        by_family.setdefault(item.profile.family, []).append(item)
    result = []
    for product in products:
        items = sorted(by_family.get(product.profile_family or "", []), key=lambda i: i.profile.id)
        if not items:
            result.append(product)
            continue
        log_types = [
            LogTypeStatus(
                log_type=i.profile.id.removeprefix(f"{i.profile.family}."),
                profile_id=i.profile.id,
                status=_log_status(i),
            )
            for i in items
        ]
        best = min((t.status for t in log_types), key=_STATUS_ORDER.index)
        result.append(
            product.model_copy(
                update={"log_types": log_types, "status": best, "vendor": items[0].profile.vendor}
            )
        )
    return result


def sort_key(product: CatalogProduct) -> tuple[int, str]:
    """SPEC 5.2 order: approved, then validated, draft, stale, then samples_only; by name."""
    return _STATUS_ORDER.index(product.status), product.product.lower()
