#!/usr/bin/env python3
#
# scripts/github_release.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
#

"""Create or complete the GitHub Release of a published xcaddy package."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from common import ARCHS, PACKAGE_VERSION_RE, ScriptError, require_tools, run, run_main

DENIED_HINT = (
    "GitHub release mutation was denied (403 Resource not accessible by integration). "
    "Configure repository secret RELEASE_TOKEN with contents:write and workflows:write "
    "(or classic repo + workflow scope). The default GITHUB_TOKEN is not sufficient for all "
    "release/tag update paths, especially when tagging commits that modify workflow files."
)


def expected_assets(bundle: Path, package_version: str) -> list[Path]:
    """Both architectures' package and checksum file; a missing one stops the release."""
    if not PACKAGE_VERSION_RE.fullmatch(package_version):
        raise ScriptError(f"invalid package version {package_version!r}")
    assets = []
    for arch in ARCHS:
        assets += [bundle / f"xcaddy_{package_version}_{arch}.deb", bundle / f"SHA256SUMS-{arch}"]
    missing = [a.name for a in assets if not a.is_file()]
    if missing:
        raise ScriptError(f"release assets missing in {bundle}: {', '.join(missing)}")
    return assets


def gh(*args: str, check: bool = True):
    proc = run(["gh", *args], check=False)
    if check and proc.returncode != 0:
        detail = (proc.stderr or proc.stdout).strip()
        if "403" in detail or "Resource not accessible" in detail:
            raise ScriptError(DENIED_HINT)
        raise ScriptError(f"gh {args[0]} {args[1]} failed: {detail[-1000:]}")
    return proc


def view(tag: str) -> dict | None:
    proc = gh("release", "view", tag, "--json", "isDraft,assets", check=False)
    if proc.returncode == 0:
        return json.loads(proc.stdout)
    if "not found" in (proc.stderr or "").lower():
        return None
    raise ScriptError(f"cannot read release {tag}: {(proc.stderr or proc.stdout).strip()[-1000:]}")


def publish(tag: str, title: str, notes: Path, target: str, assets: list[Path]) -> str:
    """Draft, upload what is missing, verify, then publish; a complete release is never touched."""
    state = view(tag)
    if state is None:
        gh("release", "create", tag, "--draft", "--target", target, "--title", title,
           "--notes-file", str(notes))  # fmt: skip
        state = {"isDraft": True, "assets": []}
    have = {a["name"] for a in state["assets"]}
    missing = [a for a in assets if a.name not in have]
    if missing:
        gh("release", "upload", tag, *map(str, missing))
        state = view(tag) or {"isDraft": True, "assets": []}
        have = {a["name"] for a in state["assets"]}
        still = [a.name for a in assets if a.name not in have]
        if still:
            raise ScriptError(f"release {tag} lacks assets after upload: {', '.join(still)}")
    if state["isDraft"]:
        gh("release", "edit", tag, "--draft=false")
        return "published"
    return "uploaded" if missing else "unchanged"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--package-version", required=True)
    parser.add_argument("--bundle", type=Path, required=True)
    parser.add_argument("--notes", type=Path, required=True)
    parser.add_argument("--target", required=True, help="commit the tag points at")
    ns = parser.parse_args()
    require_tools("gh")
    assets = expected_assets(ns.bundle, ns.package_version)
    outcome = publish(
        f"v{ns.package_version}", f"xcaddy {ns.package_version}", ns.notes, ns.target, assets
    )
    print(f"release v{ns.package_version}: {outcome}")
    return 0


if __name__ == "__main__":
    raise SystemExit(run_main(main, __file__, __doc__))
