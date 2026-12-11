"""Where the default profile library lives (source checkout, installed package, or neither)."""

from __future__ import annotations

import shutil
from types import SimpleNamespace

import pytest

from synthlog import config
from synthlog.errors import InputError
from synthlog.services import profiles


def test_source_checkout_uses_repo_profiles(tmp_path):
    root = config.repo_root()
    assert root is not None
    assert config._default_library(tmp_path) == root / "profiles"


def test_installed_package_uses_shipped_profiles(tmp_path, monkeypatch):
    package = tmp_path / "site" / "synthlog"
    (package / "_profiles").mkdir(parents=True)
    monkeypatch.setattr(config, "repo_root", lambda: None)
    monkeypatch.setattr(config, "synthlog", SimpleNamespace(__file__=str(package / "__init__.py")))
    assert config._default_library(tmp_path / "home") == (package / "_profiles").resolve()


def test_package_without_profiles_falls_back_to_home(tmp_path, monkeypatch):
    package = tmp_path / "site" / "synthlog"
    package.mkdir(parents=True)
    monkeypatch.setattr(config, "repo_root", lambda: None)
    monkeypatch.setattr(config, "synthlog", SimpleNamespace(__file__=str(package / "__init__.py")))
    assert config._default_library(tmp_path / "home") == tmp_path / "home" / "profiles"


def _packaged_home(tmp_path, synthlog_home, monkeypatch):
    """A home whose library is a stand-in for the copy shipped inside an installed package."""
    shipped = (tmp_path / "site" / "synthlog" / "_profiles").resolve()
    target = shipped / "panw" / "panos" / "traffic.yaml"
    target.parent.mkdir(parents=True)
    shutil.copy(config.repo_root() / "profiles" / "panw" / "panos" / "traffic.yaml", target)
    synthlog_home.mkdir(parents=True, exist_ok=True)
    (synthlog_home / "config.yaml").write_text(f"library: {shipped.as_posix()}\n", encoding="utf-8")
    monkeypatch.setattr(config, "packaged_library", lambda: shipped)
    return shipped


def test_is_packaged_library(tmp_path, monkeypatch):
    shipped = (tmp_path / "site" / "synthlog" / "_profiles").resolve()
    monkeypatch.setattr(config, "packaged_library", lambda: shipped)
    assert config.is_packaged_library(shipped)
    assert config.is_packaged_library(shipped / "panw" / "panos" / "traffic.yaml")
    assert not config.is_packaged_library(tmp_path / "profiles")


def test_scaffold_into_the_packaged_library_is_refused(tmp_path, synthlog_home, monkeypatch):
    _packaged_home(tmp_path, synthlog_home, monkeypatch)
    with pytest.raises(InputError, match="--override"):
        profiles.scaffold(["synthlog:samples/none.log"], "acme.box.events")
    assert not list((tmp_path / "site").rglob("_drafts"))


def test_approve_of_a_packaged_profile_is_refused(tmp_path, synthlog_home, monkeypatch):
    shipped = _packaged_home(tmp_path, synthlog_home, monkeypatch)
    before = (shipped / "panw" / "panos" / "traffic.yaml").read_bytes()
    with pytest.raises(InputError, match="override"):
        profiles.approve("panw.panos.traffic", "reviewer")
    assert (shipped / "panw" / "panos" / "traffic.yaml").read_bytes() == before
