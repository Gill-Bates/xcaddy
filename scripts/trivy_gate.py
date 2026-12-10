#!/usr/bin/env python3
#
# scripts/trivy_gate.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
#

"""Run Trivy scans and decide the blocking gate from the JSON reports."""

from __future__ import annotations

import argparse
import json
import re
import shutil
import tempfile
from collections import Counter
from pathlib import Path
from typing import Any

import publish
from common import (
    PUBLIC_URL,
    ScriptError,
    repo_root,
    require_tools,
    run,
    run_main,
    sha256_file,
    write_summary,
)

SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN")
BLOCKING = ("CRITICAL", "HIGH")
# Every one must exist with files, or the scan would pass without looking at it.
REQUIRED_INPUTS = ("packaging", "config", "apt", ".github", "scripts", "tests", "pyproject.toml")
# The insecure canary fixture is scanned on its own and would fail the source scan by design.
CANARY_DIR = Path("tests") / "fixtures" / "trivy-canary"
EXPECTED_MISCONFIG_IDS = frozenset({"DS-0002", "DS002", "AVD-DS-0002"})
SECRET_CANARY_RULE = "github-pat"
# Always passed explicitly: Trivy would otherwise look in the working directory only.
IGNORE_FILE = repo_root() / ".trivyignore"


def load_report(path: Path) -> dict[str, Any]:
    """Return the parsed report or raise; a missing or malformed report blocks the gate."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ScriptError(f"report {path} is missing or not valid JSON: {exc}") from exc
    if not isinstance(data, dict) or "SchemaVersion" not in data or "ArtifactName" not in data:
        raise ScriptError(f"report {path} is not a Trivy report")
    results = data.get("Results")
    if results is not None and not isinstance(results, list):
        raise ScriptError(f"report {path} has a malformed Results field")
    return data


def unfixed_vulnerabilities(report: dict[str, Any]) -> list[dict[str, Any]]:
    """Vulnerabilities without a fixed version: reported, never blocking (user-approved)."""
    return [
        v
        for result in report.get("Results") or []
        for v in result.get("Vulnerabilities") or []
        if not v.get("FixedVersion")
    ]


def count_findings(report: dict[str, Any]) -> Counter[str]:
    """Blocking-scope counts; the report itself keeps every finding, unfixed ones included."""
    counts: Counter[str] = Counter()
    for result in report.get("Results") or []:
        # Equivalent of --ignore-unfixed, applied here so the full report keeps the unfixed ones.
        for item in result.get("Vulnerabilities") or []:
            if item.get("FixedVersion"):
                counts[str(item.get("Severity", "UNKNOWN")).upper()] += 1
        for item in result.get("Secrets") or []:
            counts[str(item.get("Severity", "UNKNOWN")).upper()] += 1
        for item in result.get("Misconfigurations") or []:
            if item.get("Status", "FAIL") == "FAIL":
                counts[str(item.get("Severity", "UNKNOWN")).upper()] += 1
    return counts


def evaluate(paths: list[Path]) -> tuple[bool, str]:
    """Return (passed, markdown summary) for the given reports."""
    if not paths:
        raise ScriptError("no reports given")
    lines = ["| Report | " + " | ".join(SEVERITIES) + " |", "|---|" + "---|" * len(SEVERITIES)]
    blocked: list[str] = []
    unfixed: list[str] = []
    for path in paths:
        data = load_report(path)
        unfixed += [
            f"{path.name}: {v.get('VulnerabilityID', '?')} ({v.get('Severity', 'UNKNOWN')}, "
            f"{v.get('PkgName', '?')})"
            for v in unfixed_vulnerabilities(data)
        ]
        counts = count_findings(data)
        lines.append(f"| {path.name} | " + " | ".join(str(counts[s]) for s in SEVERITIES) + " |")
        if any(counts[s] for s in BLOCKING):
            blocked.append(path.name)
    verdict = (
        f"**Gate failed**: CRITICAL or HIGH findings in {', '.join(blocked)}"
        if blocked
        else "**Gate passed**: no CRITICAL or HIGH findings (MEDIUM and LOW are documented only)"
    )
    text = f"### Trivy gate\n\n{verdict}\n\n" + "\n".join(lines) + "\n"
    if unfixed:
        text += (
            f"\n#### Unfixed vulnerabilities ({len(unfixed)}, reported, not blocking)\n\n"
            + "\n".join(f"- {u}" for u in unfixed)
            + "\n"
        )
    return not blocked, text


def require_go_modules(report: Path) -> None:
    """A scan that saw no Go modules in the binary is an error, not a clean result."""
    for result in load_report(report).get("Results") or []:
        if result.get("Type") == "gobinary" and result.get("Packages"):
            return
    raise ScriptError(f"{report.name}: no Go modules detected in the binary; scan is not trusted")


def require_misconfigurations(report: Path) -> None:
    """The canary scan must FAIL the known rule on the insecure fixture, else it is blind."""
    for result in load_report(report).get("Results") or []:
        for item in result.get("Misconfigurations") or []:
            if item.get("Status", "FAIL") == "FAIL" and item.get("ID") in EXPECTED_MISCONFIG_IDS:
                return
    raise ScriptError(
        f"{report.name}: canary did not fail the expected rule; scanner is not trusted"
    )


def require_secret(report: Path) -> None:
    """The secret canary must be detected, else the secret scanner is blind."""
    for result in load_report(report).get("Results") or []:
        if any(i.get("RuleID") == SECRET_CANARY_RULE for i in result.get("Secrets") or []):
            return
    raise ScriptError(f"{report.name}: secret canary was not detected; scanner is not trusted")


def tracked_files(root: Path) -> list[str]:
    """Files under version control, so generated and third-party content is never listed."""
    out = run(["git", "ls-files", "-z"], cwd=root).stdout
    canary = CANARY_DIR.as_posix() + "/"
    return [f for f in out.split("\0") if f and not f.startswith(canary)]


def copy_scan_inputs(root: Path, dest: Path) -> int:
    """Copy all tracked sources; a missing or empty required input would make the scan vacuous."""
    files = tracked_files(root)
    for name in REQUIRED_INPUTS:
        if not any(f == name or f.startswith(f"{name}/") for f in files):
            raise ScriptError(f"scan input {name} is missing or empty; refusing a vacuous scan")
    for name in files:
        target = dest / name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(root / name, target, follow_symlinks=False)
    return len(files)


def write_secret_canary(directory: Path) -> None:
    """Built at runtime so no secret-shaped literal sits in the repository."""
    (directory / "canary.env").write_text(
        "TOKEN=" + "ghp_" + "aB3dE5gH7jK9mN1pQ3sT5vW7yZ9bC1eF3hJ5\n"
    )


def fetch_published(url: str, arch: str, dest: Path, fingerprint: str) -> Path:
    """Download the published package for arch; manifest signature and package bytes are checked."""
    with tempfile.TemporaryDirectory(prefix="published-state-") as state:
        if not publish.fetch_public_state(url, Path(state), fingerprint):
            raise ScriptError("no release is published yet; nothing to scan")
        manifest = json.loads((Path(state) / "release-manifest.json").read_text(encoding="utf-8"))
    names = [n for n in manifest.get("packages", {}) if n.endswith(f"_{arch}.deb")]
    if len(names) != 1:
        raise ScriptError(f"manifest lists {len(names)} packages for {arch}")
    if not re.fullmatch(r"[A-Za-z0-9._+~-]+\.deb", names[0]):
        raise ScriptError(f"unsafe package name in the release manifest: {names[0]!r}")
    deb = dest / names[0]
    publish._download(f"{url.rstrip('/')}/pool/main/x/xcaddy/{names[0]}", deb)
    if sha256_file(deb) != manifest["packages"][names[0]]:
        raise ScriptError(f"{names[0]} does not match the SHA-256 in the release manifest")
    return deb


def trivy_scan(kind: str, target: Path, report: Path) -> None:
    """Scan with all severities recorded; the gate decision is made by evaluate()."""
    require_tools("trivy")
    scanners = "vuln,secret" if kind == "rootfs" else "misconfig,secret"
    report.parent.mkdir(parents=True, exist_ok=True)
    run(
        [
            "trivy",
            kind,
            "--scanners",
            scanners,
            "--format",
            "json",
            "--output",
            report,
            "--ignorefile",
            IGNORE_FILE,
            "--exit-code",
            "0",
            "--quiet",
            target,
        ]
    )
    load_report(report)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    deb = sub.add_parser("scan-deb", help="unpack a package and scan binary and files")
    deb.add_argument("deb", type=Path)
    deb.add_argument("--report", required=True, type=Path)
    pub = sub.add_parser("scan-published", help="verify and scan the public package bytes")
    pub.add_argument("--url", default=PUBLIC_URL)
    pub.add_argument("--fingerprint", required=True, help="pinned signer (APT_GPG_KEY_ID)")
    pub.add_argument("--arch", required=True, choices=["amd64", "arm64"])
    pub.add_argument("--report", required=True, type=Path)
    cfg = sub.add_parser("scan-config", help="scan the build configuration of this repository")
    cfg.add_argument("--report", required=True, type=Path)
    ev = sub.add_parser("evaluate")
    ev.add_argument("reports", nargs="+", type=Path)
    ev.add_argument("--summary", type=Path)
    ns = parser.parse_args()

    if ns.command == "scan-deb":
        require_tools("dpkg-deb")
        with tempfile.TemporaryDirectory(prefix="trivy-rootfs-") as tmp:
            run(["dpkg-deb", "--extract", ns.deb, tmp])
            trivy_scan("rootfs", Path(tmp), ns.report)
        require_go_modules(ns.report)
    elif ns.command == "scan-published":
        with tempfile.TemporaryDirectory(prefix="published-") as tmp:
            deb = fetch_published(ns.url, ns.arch, Path(tmp), ns.fingerprint)
            with tempfile.TemporaryDirectory(prefix="trivy-rootfs-") as root:
                run(["dpkg-deb", "--extract", deb, root])
                trivy_scan("rootfs", Path(root), ns.report)
        require_go_modules(ns.report)
    elif ns.command == "scan-config":
        root = repo_root()
        with tempfile.TemporaryDirectory(prefix="trivy-config-") as tmp:
            count = copy_scan_inputs(root, Path(tmp))
            print(f"scanning {count} tracked files (misconfig, secret)")
            trivy_scan("fs", Path(tmp), ns.report)
        canary = ns.report.with_name(f"{ns.report.stem}-canary{ns.report.suffix}")
        trivy_scan("fs", root / CANARY_DIR, canary)
        require_misconfigurations(canary)
        secret_canary = ns.report.with_name(f"{ns.report.stem}-secret-canary{ns.report.suffix}")
        with tempfile.TemporaryDirectory(prefix="trivy-secret-canary-") as tmp:
            write_secret_canary(Path(tmp))
            trivy_scan("fs", Path(tmp), secret_canary)
        require_secret(secret_canary)
    else:
        passed, text = evaluate(ns.reports)
        print(text)
        write_summary(text)
        if ns.summary:
            ns.summary.write_text(text, encoding="utf-8")
        if not passed:
            raise ScriptError("Trivy gate blocked the release")
    return 0


if __name__ == "__main__":
    raise SystemExit(run_main(main, __file__, __doc__))
