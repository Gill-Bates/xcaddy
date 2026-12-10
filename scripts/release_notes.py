#!/usr/bin/env python3
#
# scripts/release_notes.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
#

"""Render the GitHub Release notes of a published xcaddy package."""

from __future__ import annotations

import argparse
import re
from pathlib import Path

from common import PACKAGE_VERSION_RE, VERSION_RE, ScriptError, repo_root, run_main
from lock import load_lock, locked_modules
from modules import load_modules

PUBLIC_URL = "https://gill-bates.github.io/xcaddy"


def purposes(text: str) -> dict[str, str]:
    """Map module path to the trailing "# text" of its modules.txt line."""
    found = {}
    for raw in text.splitlines():
        entry, _, note = raw.partition("#")
        if entry.strip() and note.strip():
            found[entry.split("@", 1)[0].strip()] = note.strip()
    return found


def module_rows(modules_file: Path, lock_file: Path) -> list[dict[str, object]]:
    """Rows for the modules the build uses: the lock decides version and module IDs."""
    entries = load_modules(modules_file)
    notes = purposes(modules_file.read_text(encoding="utf-8"))
    rows = []
    for row in locked_modules(entries, load_lock(lock_file)):
        rows.append(
            {
                "module": row["module"],
                "version": row["version"],
                "purpose": notes.get(row["module"], ""),
                "ids": row["module_ids_any"],
            }
        )
    return rows


def _link(module: str) -> str:
    return f"[`{module}`](https://{re.sub(r'/v[0-9]+$', '', module)})"


def _ids(row: dict[str, object]) -> str:
    ids = [str(i) for i in row["ids"]]
    return ", ".join(f"`{i}`" for i in ids) or "-"


def readme_table(rows: list[dict[str, object]]) -> str:
    lines = ["| Module | Adds | Version | Caddy module IDs |", "| --- | --- | --- | --- |"]
    lines += [
        f"| {_link(str(r['module']))} | {r['purpose']} | `{r['version']}` | {_ids(r)} |"
        for r in rows
    ]
    return "\n".join(lines) + "\n"


def render(
    package_version: str,
    caddy_version: str,
    inputs_hash: str,
    run_url: str,
    rows: list[dict[str, object]],
) -> str:
    if not PACKAGE_VERSION_RE.fullmatch(package_version):
        raise ScriptError(f"invalid package version {package_version!r}")
    if not VERSION_RE.fullmatch(caddy_version) or not package_version.startswith(caddy_version):
        raise ScriptError(f"Caddy version {caddy_version!r} does not match {package_version!r}")
    lines = [
        f"xcaddy {package_version}: Caddy {caddy_version} with additional modules.",
        "",
        f"- Upstream release: https://github.com/caddyserver/caddy/releases/tag/v{caddy_version}",
        f"- APT repository: {PUBLIC_URL}/",
        f"- Build inputs hash: `{inputs_hash}`",
        f"- Build run: {run_url}",
        "",
        "### Contents",
        "",
        "| Component | Version | Caddy module IDs |",
        "| --- | --- | --- |",
        f"| [Caddy](https://github.com/caddyserver/caddy) | `{caddy_version}` | core |",
        *(f"| {_link(str(r['module']))} | `{r['version']}` | {_ids(r)} |" for r in rows),
        "",
        "The attached `.deb` files are the packages served by the APT repository;"
        " verify them with the `SHA256SUMS-*` files.",
    ]
    return "\n".join(lines) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("notes", "readme-table"):
        p = sub.add_parser(name)
        p.add_argument("--modules", type=Path, default=repo_root() / "config/modules.txt")
        p.add_argument("--lock-file", type=Path, default=repo_root() / "config/modules.lock")
    notes = sub.choices["notes"]
    notes.add_argument("--package-version", required=True)
    notes.add_argument("--caddy-version", required=True)
    notes.add_argument("--inputs-hash", required=True)
    notes.add_argument("--run-url", required=True)
    notes.add_argument("--out", type=Path, required=True)
    sub.choices["readme-table"].add_argument("--out", type=Path, required=True)
    ns = parser.parse_args()
    rows = module_rows(ns.modules, ns.lock_file)
    if ns.command == "readme-table":
        ns.out.write_text(readme_table(rows), encoding="utf-8")
        return 0
    text = render(ns.package_version, ns.caddy_version, ns.inputs_hash, ns.run_url, rows)
    ns.out.write_text(text, encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(run_main(main, __file__, __doc__))
