#!/usr/bin/env python3
#
# scripts/release_notes.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
#

"""Render the GitHub Release notes of a published xcaddy package."""

from __future__ import annotations

import argparse
from pathlib import Path

from common import PACKAGE_VERSION_RE, VERSION_RE, ScriptError, repo_root, run_main
from modules import load_modules

PUBLIC_URL = "https://gill-bates.github.io/xcaddy"


def render(
    package_version: str, caddy_version: str, inputs_hash: str, run_url: str, modules: list[str]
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
        "### Modules",
        "",
        *(f"- `{module}`" for module in modules),
        "",
        "The attached `.deb` files are the packages served by the APT repository;"
        " verify them with the `SHA256SUMS-*` files.",
    ]
    return "\n".join(lines) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--package-version", required=True)
    parser.add_argument("--caddy-version", required=True)
    parser.add_argument("--inputs-hash", required=True)
    parser.add_argument("--run-url", required=True)
    parser.add_argument("--modules", type=Path, default=repo_root() / "config" / "modules.txt")
    parser.add_argument("--out", type=Path, required=True)
    ns = parser.parse_args()
    notes = render(
        ns.package_version,
        ns.caddy_version,
        ns.inputs_hash,
        ns.run_url,
        load_modules(ns.modules),
    )
    ns.out.write_text(notes, encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(run_main(main, __file__, __doc__))
