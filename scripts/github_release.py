#!/usr/bin/env python3
#
# scripts/github_release.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
#

"""Create or complete the GitHub Release that mirrors one published xcaddy package version."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

import modules_table
import trivy_gate
from common import (
    ARCHS,
    HELP_URL,
    PACKAGE_VERSION_RE,
    PUBLIC_URL,
    ScriptError,
    dpkg_compare,
    require_tools,
    run,
    run_main,
    set_output,
    sha256_file,
    write_summary,
)
from publish import _package_entries

CHECKSUMS = "SHA256SUMS"
COMMIT_RE = re.compile(r"[0-9a-f]{40}")
CADDY_NOTES_URL = "https://github.com/caddyserver/caddy/releases/tag/v{version}"
DENIED_HINT = (
    "GitHub refused the release change (HTTP 403). The job needs `contents: write`; creating the "
    "tag for a commit that changes workflow files can also be refused for the default token."
)


def deb_name(package_version: str, arch: str) -> str:
    return f"xcaddy_{package_version}_{arch}.deb"


def asset_name(apt_name: str) -> str:
    """GitHub renames other characters on upload, so '+' becomes '.' up front."""
    return re.sub(r"[^A-Za-z0-9._-]", ".", apt_name)


def tag_of(package_version: str) -> str:
    return f"v{package_version}"


def release_title(caddy_version: str) -> str:
    return f"xcaddy v{caddy_version}"


def expected_debs(manifest: dict[str, Any], package_version: str) -> dict[str, str]:
    """Map the deb names of both architectures to their signed sha256."""
    if not PACKAGE_VERSION_RE.fullmatch(package_version):
        raise ScriptError(f"invalid package version {package_version!r}")
    if manifest.get("package_version") != package_version:
        raise ScriptError(
            f"the signed manifest describes {manifest.get('package_version')!r}, "
            f"not {package_version}"
        )
    signed = manifest.get("packages", {})
    names = [deb_name(package_version, arch) for arch in ARCHS]
    missing = [n for n in names if n not in signed]
    if missing:
        raise ScriptError(f"the signed manifest lacks {', '.join(missing)}")
    return {name: signed[name] for name in names}


def checksums_text(debs: dict[str, str]) -> str:
    lines = sorted((asset_name(name), digest) for name, digest in debs.items())
    return "".join(f"{digest}  {name}\n" for name, digest in lines)


def expected_assets(debs: dict[str, str], checksums_sha: str) -> dict[str, str]:
    return {**{asset_name(n): d for n, d in debs.items()}, CHECKSUMS: checksums_sha}


def plan_release(existing: dict[str, Any] | None, expected: dict[str, str], title: str) -> str:
    """Decide create, complete (draft), retitle or noop; differing published assets are an error."""
    if existing is None:
        return "create"
    have: dict[str, str | None] = existing["assets"]
    problems = [
        f"{name} ({'missing' if name not in have else 'differs'})"
        for name, digest in expected.items()
        if have.get(name) != digest
    ] + [f"{name} (unexpected)" for name in have if name not in expected]
    if existing["draft"]:
        return "complete"
    if problems:
        raise ScriptError(
            f"published release does not match the signed packages: {', '.join(problems)}; "
            "nothing was changed, resolve it manually"
        )
    return "noop" if existing.get("name") == title else "retitle"


def is_newest(package_version: str, others: list[str]) -> bool:
    """True when no other published package version sorts above this one."""
    return not any(dpkg_compare(other, "gt", package_version) for other in others)


def trivy_counts(reports: Path | None, arch: str) -> tuple[int, int] | None:
    """Fixed CRITICAL and HIGH findings of the package and config scans, None when unusable."""
    if reports is None:
        return None
    total = {"CRITICAL": 0, "HIGH": 0}
    for kind in ("package", "config"):
        try:
            counts = trivy_gate.count_findings(
                trivy_gate.load_report(reports / f"trivy-{arch}-{kind}.json")
            )
        except ScriptError:
            return None
        for severity in total:
            total[severity] += counts[severity]
    return total["CRITICAL"], total["HIGH"]


def _count(value: int, symbol: str) -> str:
    return f"✅ {value}" if value == 0 else f"{symbol} {value}"


def render_notes(
    *,
    manifest: dict[str, Any],
    rows: list[dict[str, object]],
    modules_markdown: str,
    debs: dict[str, str],
    run_url: str,
    trivy: dict[str, tuple[int, int] | None],
) -> str:
    version = manifest["package_version"]
    caddy = manifest["caddy_version"]
    scans = []
    for arch in ARCHS:
        counts = trivy.get(arch)
        if counts is None:
            scans.append(f"| linux/{arch} | Unknown | Unknown | Scan unavailable |")
        else:
            scans.append(
                f"| linux/{arch} | {_count(counts[0], '❌')} | {_count(counts[1], '⚠️')} "
                f"| [trivy-{arch}]({run_url}#artifacts) |"
            )
    caddy_url = CADDY_NOTES_URL.format(version=caddy)
    return "\n".join(
        [
            f"Caddy {caddy} with {len(rows)} extra modules as the Debian package `xcaddy`, "
            "served from a GPG-signed APT repository.",
            "",
            "## Release Status",
            "",
            f"- ✅ **Published:** {' · '.join(f'`{a}`' for a in ARCHS)}",
            f"- ✅ **APT repository:** `{PUBLIC_URL}` (package version `{version}`)",
            "",
            "## Install or upgrade",
            "",
            "```bash",
            "sudo install -d -m 0755 /etc/apt/keyrings",
            f"sudo curl -fsSL {PUBLIC_URL}/gpg.key -o /etc/apt/keyrings/xcaddy.asc",
            "sudo tee /etc/apt/sources.list.d/xcaddy.sources >/dev/null <<'SRC'",
            "Types: deb",
            f"URIs: {PUBLIC_URL}",
            "Suites: stable",
            "Components: main",
            "Signed-By: /etc/apt/keyrings/xcaddy.asc",
            "SRC",
            "sudo apt update && sudo apt install xcaddy",
            "```",
            "",
            "An installed system upgrades with `sudo apt update && sudo apt upgrade`. "
            "The attached `.deb` files are the packages APT serves.",
            "",
            "## Modules",
            "",
            modules_markdown.rstrip("\n"),
            "",
            "## Security Scan",
            "",
            "| Architecture | Critical | High | Report |",
            "|--------------|----------|------|--------|",
            *scans,
            "",
            "Scanned with [Trivy](https://trivy.dev/) for fixed CRITICAL and HIGH vulnerabilities, "
            "secrets and misconfigurations; unfixed CVEs are listed in the reports but do not "
            "block. Reports are Actions artifacts that expire after 30 days; the counts stay. "
            "`Unknown` means no usable scan result belongs to this release, "
            "not that nothing was found.",
            "",
            "## Upstream Changelog",
            "",
            f"See the [official Caddy {caddy} release notes]({caddy_url}).",
            "",
            "## Checksums",
            "",
            "The attached files are the APT packages, with `+` in the APT filename written as `.` "
            f"(`{deb_name(version, 'amd64')}` is attached as "
            f"`{asset_name(deb_name(version, 'amd64'))}`). "
            "SHA-256, identical to the signed release manifest:",
            "",
            "```text",
            checksums_text(debs).rstrip("\n"),
            "```",
            "",
            "---",
            "",
            f"[Documentation]({HELP_URL}) · [Caddy Release Notes]({caddy_url}) "
            f"· [Build Run]({run_url})",
            "",
        ]
    )


def _gh(*args: str) -> str:
    proc = run(["gh", *args], check=False)
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout).strip()
        if "403" in detail or "Resource not accessible" in detail:
            raise ScriptError(DENIED_HINT)
        raise ScriptError(f"gh {' '.join(args[:2])} failed: {detail[-1000:]}")
    return proc.stdout


def _asset_sha256(repository: str, asset: dict[str, Any]) -> str | None:
    """The API digest when GitHub reports one, else the hash of the downloaded bytes."""
    digest = str(asset.get("digest") or "")
    if digest.startswith("sha256:"):
        return digest.removeprefix("sha256:")
    proc = subprocess.run(
        ["gh", "api", f"repos/{repository}/releases/assets/{asset['id']}",
         "-H", "Accept: application/octet-stream"],
        capture_output=True,
        check=False,
    )  # fmt: skip
    if proc.returncode != 0:
        raise ScriptError(f"cannot read release asset {asset['name']}")
    return hashlib.sha256(proc.stdout).hexdigest()


RELEASE_JQ = "{id, tag_name, name, draft, assets: [.assets[] | {id, name, digest}]}"
UPLOAD_URL = (
    "https://uploads.github.com/repos/{repository}/releases/{release_id}/assets?name={name}"
)


def _api(repository: str, method: str, path: str, *extra: str) -> str:
    return _gh("api", "-X", method, f"repos/{repository}/{path}", *extra)


def list_releases(repository: str) -> list[dict[str, Any]]:
    """Discovery only: the list can lag behind a write, so a release is addressed by id after it."""
    jq = ".[] | " + RELEASE_JQ
    out = _gh("api", "--paginate", f"repos/{repository}/releases", "--jq", jq)
    return [json.loads(line) for line in out.splitlines() if line.strip()]


def find_release(releases: list[dict[str, Any]], tag: str) -> dict[str, Any] | None:
    matches = [r for r in releases if r["tag_name"] == tag]
    if len(matches) > 1:
        raise ScriptError(f"{len(matches)} releases exist for {tag}; clean up manually")
    return matches[0] if matches else None


def get_release(repository: str, release_id: int, attempts: int = 5) -> dict[str, Any]:
    """Read one release by id; only a 404 is retried, as GitHub can lag right after a write."""
    for attempt in range(attempts):
        try:
            return json.loads(_api(repository, "GET", f"releases/{release_id}", "--jq", RELEASE_JQ))
        except ScriptError as exc:
            if "404" not in str(exc) or attempt == attempts - 1:
                raise
            time.sleep(2**attempt)
    raise AssertionError("unreachable")


def _state(repository: str, release: dict[str, Any] | None) -> dict[str, Any] | None:
    if release is None:
        return None
    return {
        "id": release["id"],
        "name": release.get("name"),
        "draft": release["draft"],
        "assets": {a["name"]: _asset_sha256(repository, a) for a in release["assets"]},
        "raw": release["assets"],
    }


def _upload_asset(repository: str, release_id: int, name: str, path: Path) -> None:
    """Upload by release id; `gh release upload` resolves a draft through the lagging list."""
    token = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN")
    if not token:
        raise ScriptError("GH_TOKEN is required to upload release assets")
    url = UPLOAD_URL.format(
        repository=repository, release_id=release_id, name=urllib.parse.quote(name, safe="")
    )
    request = urllib.request.Request(
        url,
        data=path.read_bytes(),
        method="POST",
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
            "Content-Type": "application/octet-stream",
            "X-GitHub-Api-Version": "2022-11-28",
        },
    )
    try:
        with urllib.request.urlopen(request, timeout=300):
            pass
    except urllib.error.HTTPError as exc:
        if exc.code == 403:
            raise ScriptError(DENIED_HINT) from exc
        raise ScriptError(f"uploading {name} failed: HTTP {exc.code}") from exc
    except (urllib.error.URLError, TimeoutError) as exc:
        raise ScriptError(f"uploading {name} failed: {exc}") from exc


def publish_release(
    repository: str,
    package_version: str,
    expected: dict[str, str],
    assets_dir: Path,
    notes: Path,
    target: str,
    title: str,
) -> str:
    """Draft first, upload what is missing, verify, then publish; a complete one is untouched."""
    tag = tag_of(package_version)
    state = _state(repository, find_release(list_releases(repository), tag))
    action = plan_release(state, expected, title)
    if action == "noop":
        return "unchanged"
    if action == "retitle":
        assert state is not None
        # Only the name: a heal-only run has no scan reports, so new notes would lose the counts.
        _api(repository, "PATCH", f"releases/{state['id']}", "-f", f"name={title}")
        return "retitled"
    if action == "create":
        created = json.loads(
            _api(repository, "POST", "releases", "-f", f"tag_name={tag}",
                 "-f", f"target_commitish={target}", "-f", f"name={title}",
                 "-F", f"body=@{notes}", "-F", "draft=true", "--jq", RELEASE_JQ)
        )  # fmt: skip
        release_id = created["id"]
    else:
        assert state is not None
        release_id = state["id"]
        _api(repository, "PATCH", f"releases/{release_id}", "-f", f"name={title}",
             "-F", f"body=@{notes}")  # fmt: skip
    state = _state(repository, get_release(repository, release_id))
    assert state is not None
    for asset in state["raw"]:
        if state["assets"][asset["name"]] != expected.get(asset["name"]):
            _api(repository, "DELETE", f"releases/assets/{asset['id']}")
            del state["assets"][asset["name"]]
    for name, sha in expected.items():
        if state["assets"].get(name) != sha:
            _upload_asset(repository, release_id, name, assets_dir / name)
    checked = _state(repository, get_release(repository, release_id))
    if checked is None or checked["assets"] != expected:
        raise ScriptError(f"draft release {tag} does not hold the expected assets; left as draft")
    others = [
        r["tag_name"].removeprefix("v")
        for r in list_releases(repository)
        if not r["draft"] and PACKAGE_VERSION_RE.fullmatch(r["tag_name"].removeprefix("v"))
    ]
    latest = "true" if is_newest(package_version, others) else "false"
    _api(repository, "PATCH", f"releases/{release_id}", "-F", "draft=false",
         "-f", f"make_latest={latest}")  # fmt: skip
    final = _state(repository, get_release(repository, release_id))
    if final is None or final["draft"] or final["assets"] != expected:
        raise ScriptError(f"release {tag} is not published with the expected assets")
    return "created" if action == "create" else "completed"


def fetch_assets(base: str, manifest: dict[str, Any], package_version: str, out: Path) -> None:
    """Download both debs from the public repository and check them against the signed manifest."""
    debs = expected_debs(manifest, package_version)
    out.mkdir(parents=True, exist_ok=True)
    base = base.rstrip("/")
    for arch in ARCHS:
        url = f"{base}/dists/stable/main/binary-{arch}/Packages"
        with urllib.request.urlopen(url, timeout=30) as response:
            index = response.read().decode("utf-8")
        name = deb_name(package_version, arch)
        paths = [f for f, _ in _package_entries(index) if Path(f).name == name]
        if len(paths) != 1:
            raise ScriptError(f"the public {arch} index does not list {name} exactly once")
        with urllib.request.urlopen(f"{base}/{paths[0]}", timeout=120) as response:
            (out / name).write_bytes(response.read())
        if sha256_file(out / name) != debs[name]:
            raise ScriptError(f"{name} on the public repository differs from the signed manifest")
        (out / name).rename(out / asset_name(name))
    (out / CHECKSUMS).write_text(checksums_text(debs), encoding="utf-8")


def _load_manifest(path: Path) -> dict[str, Any]:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ScriptError(f"cannot read the manifest {path}: {exc}") from exc


def _run_url(manifest: dict[str, Any], repository: str) -> str:
    run_id = str(manifest.get("source_run_id", ""))
    if not run_id.isdigit():
        run_id = os.environ.get("GITHUB_RUN_ID", "")
    server = os.environ.get("GITHUB_SERVER_URL", "https://github.com")
    return f"{server}/{repository}/actions/runs/{run_id}"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("assets", "notes", "publish"):
        p = sub.add_parser(name)
        p.add_argument("--manifest", type=Path, required=True, help="verified signed manifest")
        p.add_argument("--package-version", required=True)
        if name != "notes":
            p.add_argument("--assets-dir", type=Path, required=True)
        if name != "assets":
            p.add_argument("--repository", required=True)
        if name == "notes":
            p.add_argument("--out", type=Path, required=True)
            p.add_argument("--reports", type=Path, help="directory with the Trivy reports")
            p.add_argument("--modules", type=Path, required=True)
            p.add_argument("--lock-file", type=Path, required=True)
        if name == "publish":
            p.add_argument("--notes", type=Path, required=True)
        if name == "assets":
            p.add_argument("--url", default=PUBLIC_URL)
    ns = parser.parse_args()
    manifest = _load_manifest(ns.manifest)
    debs = expected_debs(manifest, ns.package_version)
    if ns.command == "assets":
        fetch_assets(ns.url, manifest, ns.package_version, ns.assets_dir)
        print(f"assets for {ns.package_version} verified against the signed manifest")
        return 0
    if ns.command == "notes":
        rows = modules_table.module_rows(ns.modules, ns.lock_file)
        reports = ns.reports if ns.reports and ns.reports.is_dir() else None
        text = render_notes(
            manifest=manifest,
            rows=rows,
            modules_markdown=modules_table.readme_table(rows),
            debs=debs,
            run_url=_run_url(manifest, ns.repository),
            trivy={arch: trivy_counts(reports, arch) for arch in ARCHS},
        )
        ns.out.write_text(text, encoding="utf-8")
        return 0
    require_tools("gh", "dpkg")
    expected = expected_assets(debs, sha256_file(ns.assets_dir / CHECKSUMS))
    commit = str(manifest.get("source_commit", ""))
    target = commit if COMMIT_RE.fullmatch(commit) else os.environ.get("GITHUB_SHA", "")
    if not COMMIT_RE.fullmatch(target):
        raise ScriptError("no commit to tag: neither the manifest nor GITHUB_SHA names one")
    outcome = publish_release(
        ns.repository,
        ns.package_version,
        expected,
        ns.assets_dir,
        ns.notes,
        target,
        release_title(manifest["caddy_version"]),
    )
    set_output("outcome", outcome)
    write_summary(f"### GitHub Release {tag_of(ns.package_version)}: {outcome}")
    return 0


if __name__ == "__main__":
    raise SystemExit(run_main(main, __file__, __doc__))
