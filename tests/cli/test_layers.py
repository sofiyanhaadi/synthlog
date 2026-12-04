"""Layer rule: synthlog.cli may only import services, models, errors and itself."""

import ast
from pathlib import Path

import synthlog

ALLOWED_STDLIB_FREE = {"typer", "click"}
ALLOWED_SYNTHLOG = {"synthlog.services", "synthlog.models", "synthlog.errors", "synthlog.cli"}
CLI_DIR = Path(synthlog.__file__).parent / "cli"


def _allowed(module: str, level: int, names: list[str]) -> bool:
    if level > 0:  # relative import stays inside synthlog.cli
        return True
    root = module.split(".")[0]
    if root == "synthlog":
        if module == "synthlog":
            return all(n == "__version__" for n in names)
        return any(module == a or module.startswith(a + ".") for a in ALLOWED_SYNTHLOG)
    return root in ALLOWED_STDLIB_FREE or root in __import__("sys").stdlib_module_names


def find_violations(source: str) -> list[str]:
    bad = []
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if not _allowed(alias.name, 0, []):
                    bad.append(alias.name)
        elif isinstance(node, ast.ImportFrom):
            module = node.module or ""
            names = [a.name for a in node.names]
            if node.level == 0 and module == "synthlog":
                # `from synthlog import x`: x may be __version__ or an allowed subpackage
                for n in names:
                    if n != "__version__" and f"synthlog.{n}" not in ALLOWED_SYNTHLOG:
                        bad.append(f"synthlog.{n}")
            elif not _allowed(module, node.level, names):
                bad.append(module)
    return bad


def test_cli_imports_only_allowed_modules():
    files = sorted(CLI_DIR.rglob("*.py"))
    assert files
    for path in files:
        violations = find_violations(path.read_text(encoding="utf-8"))
        assert not violations, f"{path} has forbidden imports: {violations}"


def test_checker_catches_forbidden_import():
    assert find_violations("import synthlog.render") == ["synthlog.render"]
    assert find_violations("from synthlog.render import x") == ["synthlog.render"]
    assert find_violations("from synthlog import render") == ["synthlog.render"]
    assert find_violations("import yaml") == ["yaml"]


def test_checker_accepts_allowed_imports():
    src = (
        "import json\nimport typer\nimport click\nfrom synthlog import __version__\n"
        "from synthlog.services import system\nfrom synthlog.models.common import VersionInfo\n"
        "from synthlog.errors import InputError\nfrom synthlog.cli.output import run_service\n"
        "from . import output\n"
    )
    assert find_violations(src) == []
