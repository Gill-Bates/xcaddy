#!/usr/bin/env python3
#
# scripts/modules_table.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
#

"""Render the README table of the modules the build uses (versions and IDs from the lock)."""

from __future__ import annotations

import argparse
import re
from pathlib import Path

from common import repo_root, run_main
from lock import load_lock, locked_modules
from modules import load_modules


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


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--modules", type=Path, default=repo_root() / "config/modules.txt")
    parser.add_argument("--lock-file", type=Path, default=repo_root() / "config/modules.lock")
    parser.add_argument("--out", type=Path, required=True)
    ns = parser.parse_args()
    ns.out.write_text(readme_table(module_rows(ns.modules, ns.lock_file)), encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(run_main(main, __file__, __doc__))
