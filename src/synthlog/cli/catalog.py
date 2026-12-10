"""`synthlog catalog` commands."""

from __future__ import annotations

import typer

from synthlog.cli.output import run_service
from synthlog.models.catalog import CatalogList, CatalogProduct, CatalogSearch, DomainList
from synthlog.services import catalog as service

catalog_app = typer.Typer(
    help="Browse the product catalog by SOC domain (library only: workspace overrides are "
    "not included, and --workspace is ignored).",
    no_args_is_help=True,
)

_JSON = typer.Option(False, "--json", help="Emit a JSON document on stdout.")


def _table(rows: list[list[str]]) -> list[str]:
    widths = [max(len(r[i]) for r in rows) for i in range(len(rows[0]))]
    return [("  ".join(c.ljust(w) for c, w in zip(r, widths, strict=True))).rstrip() for r in rows]


def _domains_text(result: DomainList) -> str:
    rows = [["id", "label", "priority", "products"]]
    rows += [[d.id, d.label, d.priority, str(d.products)] for d in result.domains]
    return "\n".join(_table(rows))


def _products_text(products: list[CatalogProduct]) -> list[str]:
    rows = [["id", "product", "vendor", "status", "collection", "deprecated", "log types"]]
    for p in products:
        if p.log_types:
            types = ", ".join(f"{t.log_type}={t.status}" for t in p.log_types)
        else:
            shown = ", ".join(p.sample_log_types[:4])
            shown += " ..." if len(p.sample_log_types) > 4 else ""
            types = f"samples: {shown}" if shown else "-"
        rows.append(
            [
                p.id,
                p.product,
                p.vendor,
                p.status,
                p.collection or "-",
                "yes" if p.deprecated else "",
                types,
            ]
        )
    return _table(rows)


def _list_text(result: CatalogList) -> str:
    if not result.products:
        return "no products"
    return "\n".join(_products_text(result.products) + [f"{result.count} products"])


def _search_text(result: CatalogSearch) -> str:
    if not result.products:
        return f"no products match '{result.query}'\nhint: {result.hint}"
    lines = _products_text(result.products) + [f"{result.count} products"]
    if result.hint:
        lines.append(f"hint: {result.hint}")
    return "\n".join(lines)


@catalog_app.command("domains")
def domains(as_json: bool = _JSON) -> None:
    """List SOC domains (Core first) with their product counts."""
    run_service(service.domains, as_json=as_json, text=_domains_text)


@catalog_app.command("list")
def list_(
    domain: str | None = typer.Option(None, "--domain", help="Domain id from 'catalog domains'."),
    priority: str | None = typer.Option(
        None, "--priority", help="Core, Supporting or Non-security."
    ),
    as_json: bool = _JSON,
) -> None:
    """List products: approved profiles first, then draft ones, then samples only."""
    run_service(lambda: service.list_products(domain, priority), as_json=as_json, text=_list_text)


@catalog_app.command("search")
def search(
    text: str = typer.Argument(..., help="Matched against package, product, vendor and family."),
    as_json: bool = _JSON,
) -> None:
    """Search products (case-insensitive); can return several. One result: use it."""
    run_service(lambda: service.search(text), as_json=as_json, text=_search_text)
