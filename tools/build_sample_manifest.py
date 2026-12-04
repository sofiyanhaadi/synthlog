"""Dev tool: build src/synthlog/samples/manifest.json from the Elastic catalog CSV.

Usage (needs the `gh` CLI for the license lookup):

    python tools/build_sample_manifest.py <catalog_datastreams.csv> [--commit SHA]

The manifest is only a list of upstream paths; no Elastic sample content is stored.
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import subprocess
import sys
from pathlib import Path

REPO = "elastic/integrations"
COMMIT = "7500e6561f49711a3e801cfc60e8dc80d80f8e4a"
PILOT = ["fortinet_fortigate", "panw", "checkpoint", "trend_micro_vision_one", "windows"]
OUT = Path(__file__).resolve().parents[1] / "src" / "synthlog" / "samples" / "manifest.json"


def gh_api(path: str, commit: str) -> list[dict] | dict | None:
    """GET a repo contents path at `commit`; None when it does not exist."""
    env = dict(os.environ, MSYS_NO_PATHCONV="1")
    proc = subprocess.run(
        ["gh", "api", f"repos/{REPO}/contents/{path}?ref={commit}"],
        capture_output=True,
        text=True,
        env=env,
    )
    if proc.returncode != 0:
        if "Not Found" in proc.stdout + proc.stderr:
            return None
        raise SystemExit(f"gh api failed for {path}: {proc.stderr.strip()}")
    return json.loads(proc.stdout)


def find_licenses(commit: str) -> dict:
    root = gh_api("LICENSE.txt", commit)
    if not isinstance(root, dict):
        raise SystemExit("root LICENSE.txt not found at the pinned commit")
    listing = gh_api("licenses", commit)
    texts = sorted(
        item["path"]
        for item in (listing or [])
        if item["type"] == "file" and "elastic" in item["name"].lower()
    )
    if not texts:
        raise SystemExit("no Elastic license text found under licenses/")
    package_files = []
    for pkg in PILOT:
        if gh_api(f"packages/{pkg}/LICENSE.txt", commit) is not None:
            package_files.append(f"packages/{pkg}/LICENSE.txt")
    return {
        "spdx": "Elastic-2.0",
        "root": root["path"],
        "texts": texts,
        "packages": package_files,
    }


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("csv", type=Path)
    ap.add_argument("--commit", default=COMMIT)
    args = ap.parse_args()

    packages: dict[str, dict[str, dict]] = {}
    with args.csv.open(encoding="utf-8-sig", newline="") as fh:
        for row in csv.DictReader(fh):
            names = [n for n in row["file_names"].split("; ") if n]
            ds_dir = f"packages/{row['package']}/data_stream/{row['data_stream']}"
            packages.setdefault(row["package"], {})[row["data_stream"]] = {
                "dir": f"{ds_dir}/_dev/test/pipeline",
                "files": names,
            }
    manifest = {
        "source": "elastic-integrations",
        "repo": REPO,
        "commit": args.commit,
        "license": find_licenses(args.commit),
        "packages": {k: packages[k] for k in sorted(packages)},
    }
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(manifest, indent=1) + "\n", encoding="utf-8")
    files = sum(len(d["files"]) for p in packages.values() for d in p.values())
    print(f"wrote {OUT}: {len(packages)} packages, {files} files", file=sys.stderr)


if __name__ == "__main__":
    main()
