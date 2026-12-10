"""Product catalog: domains, list, search and profile status (SPEC 5.2, Task 27)."""

from __future__ import annotations

import csv
import json
import shutil
from collections import Counter
from pathlib import Path

import pytest
from typer.testing import CliRunner

from synthlog.catalog import catalog as catalog_data
from synthlog.cli.main import app

runner = CliRunner()
CSV_PATH = catalog_data.DATA_DIR / "soc_mapping.csv"
REPO_PROFILES = Path(__file__).resolve().parents[2] / "profiles"
FORTINET = {
    "fortinet_fortigate",
    "fortinet_fortimanager",
    "fortinet_forticlient",
    "fortinet_fortiedr",
    "fortinet_fortimail",
    "fortinet_fortiproxy",
}


def _csv_rows() -> list[dict[str, str]]:
    with CSV_PATH.open(encoding="utf-8", newline="") as handle:
        return list(csv.DictReader(handle))


def _json(*args: str) -> dict:
    result = runner.invoke(app, [*args, "--json"])
    assert result.exit_code == 0, result.output
    doc = json.loads(result.output)
    assert doc["ok"] is True
    return doc["data"]


def _products(*args: str) -> dict[str, dict]:
    return {p["id"]: p for p in _json(*args)["products"]}


def test_packaged_csv_shape():
    raw = CSV_PATH.read_bytes()
    assert not raw.startswith(b"\xef\xbb\xbf")
    rows = _csv_rows()
    assert len(rows) == 361
    assert "local_folder" not in rows[0]
    assert (catalog_data.DATA_DIR / "families.yaml").is_file()
    assert (catalog_data.DATA_DIR / "README.md").is_file()


def test_domains_counts_and_order():
    data = _json("catalog", "domains")["domains"]
    assert Counter(d["priority"] for d in data) == {"Core": 12, "Supporting": 13, "Non-security": 1}
    order = [d["priority"] for d in data]
    assert order == sorted(order, key=catalog_data.PRIORITIES.index)
    by_id = {d["id"]: d for d in data}
    assert by_id["firewall_ngfw"]["products"] == 17
    assert by_id["firewall_ngfw"]["label"] == "Firewall / NGFW"
    assert by_id["edr_xdr_endpoint"]["products"] == 32
    assert by_id["ids_ips_ndr"]["label"] == "IDS/IPS & NDR"
    assert sum(d["products"] for d in data) == 361


def test_slug():
    assert catalog_data.slug("Firewall / NGFW") == "firewall_ngfw"
    assert catalog_data.slug("Non-security (Observability)") == "non_security_observability"


def test_list_firewall_domain_is_ordered_by_status():
    products = _json("catalog", "list", "--domain", "firewall_ngfw")["products"]
    assert len(products) == 17
    statuses = [p["status"] for p in products]
    assert statuses[:3] == ["approved"] * 3
    assert set(statuses[3:]) == {"samples_only"}
    names = [p["product"].lower() for p in products[3:]]
    assert names == sorted(names)


def test_list_priority_filter():
    assert _json("catalog", "list", "--priority", "core")["count"] == 179
    assert _json("catalog", "list", "--priority", "Non-security")["count"] == 47


def test_list_unknown_domain_exit_2():
    result = runner.invoke(app, ["catalog", "list", "--domain", "firewal"])
    assert result.exit_code == 2
    assert "firewall_ngfw" in result.output
    bad = runner.invoke(app, ["catalog", "list", "--priority", "nope", "--json"])
    assert bad.exit_code == 2
    assert json.loads(bad.output)["ok"] is False


def test_search_fortinet_returns_the_six_packages():
    data = _json("catalog", "search", "fortinet")
    assert {p["id"] for p in data["products"]} == FORTINET
    assert data["count"] == 6
    assert data["hint"]


def test_search_matches_family_and_vendor_case_insensitively():
    assert set(_products("catalog", "search", "PANW.PANOS")) == {"panw"}
    assert "trend_micro_vision_one" in _products("catalog", "search", "trend micro")
    single = _json("catalog", "search", "pfsense")
    assert single["count"] == 1 and single["hint"] is None


def test_search_no_result_is_exit_0_with_hint():
    data = _json("catalog", "search", "no-such-product-xyz")
    assert data["products"] == [] and data["count"] == 0
    assert data["hint"]
    text = runner.invoke(app, ["catalog", "search", "no-such-product-xyz"])
    assert text.exit_code == 0 and "hint:" in text.output


def test_fortigate_is_approved_with_both_log_types():
    fgt = _products("catalog", "search", "fortinet")["fortinet_fortigate"]
    assert fgt["status"] == "approved"
    assert fgt["profile_family"] == "fortinet.fortigate"
    assert fgt["vendor"] == "Fortinet"
    assert {t["log_type"]: t["status"] for t in fgt["log_types"]} == {
        "traffic": "approved",
        "utm_ips": "approved",
    }


def test_pilot_families_map_to_library_profiles():
    products = _products("catalog", "list", "--priority", "Core")
    for package, family in catalog_data.families().items():
        assert products[package]["profile_family"] == family
        assert products[package]["log_types"], package
        assert products[package]["status"] == "approved"


def test_product_without_profile_is_samples_only():
    forti = _products("catalog", "search", "fortinet")["fortinet_fortimanager"]
    assert forti["status"] == "samples_only"
    assert forti["profile_family"] is None
    assert forti["log_types"] == []
    assert forti["sample_log_types"] == ["log"]
    assert forti["vendor"] == "Fortinet"


def test_fields_equal_the_csv():
    rows = {r["package"]: r for r in _csv_rows()}
    products = _products("catalog", "list")
    assert set(products) == set(rows)
    for package, row in rows.items():
        p = products[package]
        assert p["deprecated"] is (row["deprecated"] == "yes")
        assert (p["collection"] or "") == row["collection"]
        assert p["sample_files"] == int(row["sample_files"])
        assert p["sample_log_types"] == [s.strip() for s in row["data_streams"].split(",") if s]
        assert p["domain_label"] == row["soc_domain"]
        assert p["priority"] == row["soc_priority"]
    assert sum(p["deprecated"] for p in products.values()) == 7
    assert {p["collection"] for p in products.values()} == {
        "syslog/file",
        "API/cloud",
        "syslog/file + API/cloud",
        None,
    }
    assert products["iptables"]["collection"] == "syslog/file + API/cloud"
    assert products["fortinet_forticlient"]["deprecated"] is True


def test_vendor_overrides():
    assert catalog_data.vendor_of("Trend Micro Deep Security") == "Trend Micro"
    assert catalog_data.vendor_of("Palo Alto Next-Gen Firewall") == "Palo Alto Networks"
    assert catalog_data.vendor_of("Cisco ASA") == "Cisco"


@pytest.fixture
def library_copy(tmp_path, synthlog_home):
    lib = tmp_path / "library"
    shutil.copytree(REPO_PROFILES, lib)
    synthlog_home.mkdir(parents=True, exist_ok=True)
    (synthlog_home / "config.yaml").write_text(f"library: {lib.as_posix()}\n", encoding="utf-8")
    return lib


def _edit(path: Path, old: str, new: str) -> None:
    text = path.read_bytes().decode("utf-8")
    assert old in text
    path.write_bytes(text.replace(old, new, 1).encode("utf-8"))


def test_status_follows_the_library(library_copy):
    # FortiGate traffic: edited after approval -> stale; utm_ips untouched.
    traffic = library_copy / "fortinet" / "fortigate" / "traffic.yaml"
    traffic.write_bytes(traffic.read_bytes() + b"\n# edited after approval\n")
    # Check Point: both profiles back to draft; one of them validated.
    _edit(
        library_copy / "checkpoint" / "firewall" / "firewall.yaml",
        "status: approved",
        "status: draft",
    )
    _edit(
        library_copy / "checkpoint" / "firewall" / "ips.yaml",
        "status: approved",
        "status: validated",
    )
    # Windows: both stale.
    for name in ("security", "sysmon"):
        path = library_copy / "microsoft" / "windows" / f"{name}.yaml"
        path.write_bytes(path.read_bytes() + b"\n# edited\n")

    products = _products("catalog", "list", "--priority", "Core")
    fgt = products["fortinet_fortigate"]
    assert {t["log_type"]: t["status"] for t in fgt["log_types"]} == {
        "traffic": "stale",
        "utm_ips": "approved",
    }
    assert fgt["status"] == "approved"  # best of its profiles
    cp = products["checkpoint"]
    assert {t["log_type"]: t["status"] for t in cp["log_types"]} == {
        "firewall": "draft",
        "ips": "validated",
    }
    assert cp["status"] == "validated"
    assert products["windows"]["status"] == "stale"
    statuses = [
        p["status"] for p in _json("catalog", "list", "--domain", "firewall_ngfw")["products"]
    ]
    assert statuses.index("validated") > statuses.index("approved")
    assert statuses.index("samples_only") > statuses.index("validated")


def test_text_output_and_no_workspace(tmp_path):
    for args in (["domains"], ["list", "--domain", "firewall_ngfw"], ["search", "fortinet"]):
        result = runner.invoke(app, ["catalog", *args])
        assert result.exit_code == 0, result.output
        assert "workspace:" not in result.output
    doc = json.loads(runner.invoke(app, ["catalog", "domains", "--json"]).output)
    assert doc["workspace"] is None
    text = runner.invoke(app, ["catalog", "search", "fortinet"]).output
    assert "fortinet_fortigate" in text and "traffic=approved, utm_ips=approved" in text
    assert "6 products" in text


def test_schema_command_unchanged():
    result = runner.invoke(app, ["schema", "catalog"])
    assert result.exit_code == 2  # catalog models are not a schema kind
