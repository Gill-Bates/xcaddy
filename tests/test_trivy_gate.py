#!/usr/bin/env python3
#
# tests/test_trivy_gate.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
#

import json
import subprocess

import pytest

from common import ScriptError
from trivy_gate import (
    REQUIRED_INPUTS,
    copy_scan_inputs,
    evaluate,
    require_go_modules,
    require_misconfigurations,
    require_secret,
)


def report(tmp_path, name, results=None, **extra):
    data = {"SchemaVersion": 2, "ArtifactName": "x", **extra}
    if results is not None:
        data["Results"] = results
    path = tmp_path / name
    path.write_text(json.dumps(data))
    return path


def vuln(sev, fixed="1.2.3"):
    return {"Vulnerabilities": [{"Severity": sev, "FixedVersion": fixed}]}


def test_clean_report_passes(tmp_path):
    passed, text = evaluate([report(tmp_path, "a.json")])
    assert passed
    assert "Gate passed" in text


@pytest.mark.parametrize("sev", ["CRITICAL", "HIGH"])
def test_critical_and_high_block(tmp_path, sev):
    passed, text = evaluate([report(tmp_path, "a.json", [vuln(sev)])])
    assert not passed
    assert "a.json" in text


@pytest.mark.parametrize("sev", ["CRITICAL", "HIGH"])
def test_unfixed_vulnerabilities_are_reported_but_do_not_block(tmp_path, sev):
    item = {"VulnerabilityID": "CVE-1", "PkgName": "libx", "Severity": sev}
    passed, text = evaluate([report(tmp_path, "a.json", [{"Vulnerabilities": [item]}])])
    assert passed
    assert "CVE-1" in text and "not blocking" in text


def test_a_fixed_finding_blocks_even_next_to_unfixed_ones(tmp_path):
    unfixed = {"VulnerabilityID": "CVE-1", "Severity": "HIGH"}
    mixed = [{"Vulnerabilities": [unfixed, {"Severity": "HIGH", "FixedVersion": "2"}]}]
    assert not evaluate([report(tmp_path, "a.json", mixed)])[0]


def test_unfixed_handling_leaves_secrets_and_misconfigurations_strict(tmp_path):
    secret = {"Secrets": [{"Severity": "HIGH"}]}  # no FixedVersion by nature
    assert not evaluate([report(tmp_path, "s.json", [secret])])[0]


def test_trivyignore_stays_empty_and_is_passed_to_every_scan(tmp_path, monkeypatch):
    import trivy_gate

    entries = [
        line
        for line in trivy_gate.IGNORE_FILE.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    ]
    assert entries == [], "an ignore entry is a check exception that needs the user's agreement"
    seen = []
    monkeypatch.setattr(trivy_gate, "require_tools", lambda *_: None)
    monkeypatch.setattr(trivy_gate, "run", lambda cmd, **_: seen.append([str(c) for c in cmd]))
    monkeypatch.setattr(trivy_gate, "load_report", lambda _: {})
    trivy_gate.trivy_scan("rootfs", tmp_path, tmp_path / "r.json")
    assert seen[0][seen[0].index("--ignorefile") + 1] == str(trivy_gate.IGNORE_FILE)
    assert "--ignore-unfixed" not in seen[0]


@pytest.mark.parametrize("sev", ["MEDIUM", "LOW"])
def test_medium_and_low_do_not_block(tmp_path, sev):
    passed, text = evaluate([report(tmp_path, "a.json", [vuln(sev)])])
    assert passed
    assert sev in text


def test_secrets_and_failed_misconfigurations_block(tmp_path):
    assert not evaluate([report(tmp_path, "s.json", [{"Secrets": [{"Severity": "HIGH"}]}])])[0]
    fail = {"Misconfigurations": [{"Severity": "CRITICAL", "Status": "FAIL"}]}
    assert not evaluate([report(tmp_path, "m.json", [fail])])[0]
    ok = {"Misconfigurations": [{"Severity": "CRITICAL", "Status": "PASS"}]}
    assert evaluate([report(tmp_path, "p.json", [ok])])[0]


def test_one_bad_report_blocks_all(tmp_path):
    good = report(tmp_path, "good.json")
    bad = report(tmp_path, "bad.json", [vuln("HIGH")])
    assert not evaluate([good, bad])[0]


def test_invalid_reports_raise(tmp_path):
    missing = tmp_path / "missing.json"
    broken = tmp_path / "broken.json"
    broken.write_text("{not json")
    wrong = tmp_path / "wrong.json"
    wrong.write_text("{}")
    for path in (missing, broken, wrong):
        with pytest.raises(ScriptError):
            evaluate([path])
    with pytest.raises(ScriptError):
        evaluate([report(tmp_path, "r.json", Results="x")])
    with pytest.raises(ScriptError):
        evaluate([])


def test_scan_without_go_modules_is_an_error(tmp_path):
    empty = report(tmp_path, "e.json", [{"Type": "debian"}])
    with pytest.raises(ScriptError, match="no Go modules"):
        require_go_modules(empty)
    seen = report(tmp_path, "g.json", [{"Type": "gobinary", "Packages": [{"Name": "x"}]}])
    require_go_modules(seen)


def test_canary_must_fail_the_expected_misconfiguration_rule(tmp_path):
    with pytest.raises(ScriptError, match="canary"):
        require_misconfigurations(report(tmp_path, "c.json", [{"Type": "dockerfile"}]))
    passing_only = [{"Misconfigurations": [{"ID": "DS-0002", "Status": "PASS"}]}]
    with pytest.raises(ScriptError, match="canary"):
        require_misconfigurations(report(tmp_path, "p.json", passing_only))
    other_rule = [{"Misconfigurations": [{"ID": "DS-9999", "Status": "FAIL"}]}]
    with pytest.raises(ScriptError, match="canary"):
        require_misconfigurations(report(tmp_path, "o.json", other_rule))
    flagged = [{"Misconfigurations": [{"ID": "DS-0002", "Status": "FAIL"}]}]
    require_misconfigurations(report(tmp_path, "d.json", flagged))


def test_secret_canary_must_be_detected(tmp_path):
    with pytest.raises(ScriptError, match="secret canary"):
        require_secret(report(tmp_path, "s.json", [{"Secrets": [{"RuleID": "other"}]}]))
    require_secret(report(tmp_path, "t.json", [{"Secrets": [{"RuleID": "github-pat"}]}]))


def test_source_scan_covers_tracked_sources_and_refuses_missing_inputs(tmp_path):
    root, dest = tmp_path / "root", tmp_path / "dest"
    dest.mkdir()
    for name in REQUIRED_INPUTS:
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        if "." in name and name != ".github":
            path.write_text("x")
        else:
            path.mkdir(exist_ok=True)
            (path / "f").write_text("x")
    (root / "tests" / "fixtures" / "trivy-canary").mkdir(parents=True)
    (root / "tests" / "fixtures" / "trivy-canary" / "Dockerfile").write_text("FROM a")
    (root / "untracked.txt").write_text("not scanned")
    subprocess.run(["git", "init", "-q"], cwd=root, check=True)
    subprocess.run(["git", "add", "-A", "--", ".", ":!untracked.txt"], cwd=root, check=True)
    copy_scan_inputs(root, dest)
    assert (dest / "scripts" / "f").is_file() and (dest / "pyproject.toml").is_file()
    assert not (dest / "tests/fixtures/trivy-canary").exists()
    assert not (dest / "untracked.txt").exists()
    subprocess.run(["git", "rm", "-q", "-f", "apt/f"], cwd=root, check=True)
    with pytest.raises(ScriptError, match="apt"):
        copy_scan_inputs(root, tmp_path / "dest2")


def test_trivy_version_is_a_concrete_pin():
    # The zizmor unpinned-tools exception on the setup-trivy steps relies on this.
    import re

    import toolchain

    assert re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+", toolchain.TRIVY_VERSION)
