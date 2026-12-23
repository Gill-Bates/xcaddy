#!/usr/bin/env python3
#
# tests/test_publish.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
#

import ast
import copy
import hashlib
import json
import re
import shutil
import subprocess
import time
from pathlib import Path

import pytest
import yaml

import publish
from common import ScriptError, run, sha256_file
from package import build_package

NEEDS_TOOLS = shutil.which("reprepro") is None or shutil.which("gpg") is None
ARCHS = ("amd64", "arm64")


def package_with_manifest(version, arch, binary, out):
    """Build a package whose manifest really describes the binary, as the build does."""
    out.mkdir(parents=True, exist_ok=True)
    manifest = out / f"manifest-{arch}.json"
    manifest.write_text(
        json.dumps(
            {
                "caddy_version": version.split("+", 1)[0],
                "architecture": arch,
                "binary_sha256": sha256_file(binary),
            }
        )
    )
    return build_package(version, arch, binary, manifest, out)


@pytest.fixture
def env(tmp_path, monkeypatch, fake_elf):
    if NEEDS_TOOLS:
        pytest.skip("reprepro or gpg not installed")
    home = tmp_path / "gnupg"
    monkeypatch.setenv("GNUPGHOME", str(home))
    fpr = publish.make_throwaway_key(home)
    repo = tmp_path / "repo"
    repo.mkdir()
    publish.init_repo(repo, fpr)

    def debs(version):
        return [
            package_with_manifest(version, a, fake_elf(a, f"caddy-{a}"), tmp_path / version)
            for a in ARCHS
        ]

    yield repo, fpr, debs, tmp_path
    publish.cleanup_keyring()


def publish_version(repo, fpr, debs, version, revision):
    built = debs(version)
    assert publish.add_packages(repo, built)
    publish.finalize(repo, fpr, version.split("+")[0], revision, "hash", built)


def test_signed_site_verifies_and_noop_rerun(env):
    repo, fpr, debs, tmp = env
    publish_version(repo, fpr, debs, "2.11.9+xcaddy.1", 1)
    site = tmp / "site"
    publish.export_site(repo, site)
    publish.verify_site(site, fingerprint=fpr)
    assert not publish.add_packages(repo, debs("2.11.9+xcaddy.1"))


def test_tampered_metadata_fails_verification(env):
    repo, fpr, debs, tmp = env
    publish_version(repo, fpr, debs, "2.11.9+xcaddy.1", 1)
    site = tmp / "site"
    publish.export_site(repo, site)
    release = site / "dists/stable/Release"
    release.write_text(release.read_text().replace("Suite: stable", "Suite: evil"))
    with pytest.raises(ScriptError):
        publish.verify_site(site, fingerprint=fpr)


def test_inrelease_must_match_the_signed_release(env):
    repo, fpr, debs, tmp = env
    publish_version(repo, fpr, debs, "2.11.9+xcaddy.1", 1)
    site = tmp / "site"
    publish.export_site(repo, site)
    release = site / "dists/stable/Release"
    release.write_text(
        release.read_text(encoding="utf-8") + "X-Review: changed\n", encoding="utf-8"
    )
    publish._detached(release, release.with_name("Release.gpg"), fpr)
    with pytest.raises(ScriptError, match="different metadata"):
        publish.verify_site(site, fingerprint=fpr)


def test_init_updates_an_existing_repository_configuration(tmp_path, monkeypatch):
    source = tmp_path / "source"
    distribution = source / "apt/conf/distributions"
    distribution.parent.mkdir(parents=True)
    distribution.write_text("SignWith: @SIGN_WITH@\n", encoding="utf-8")
    monkeypatch.setattr(publish, "repo_root", lambda: source)
    repo = tmp_path / "repo"
    publish.init_repo(repo, "A" * 40)
    distribution.write_text("SignWith: @SIGN_WITH@\nDescription: updated\n", encoding="utf-8")
    publish.init_repo(repo, "A" * 40)
    assert "Description: updated" in (repo / "conf/distributions").read_text(encoding="utf-8")


def test_downgrade_and_missing_arch_are_refused(env):
    repo, fpr, debs, _ = env
    publish_version(repo, fpr, debs, "2.11.9+xcaddy.2", 2)
    with pytest.raises(ScriptError, match="not newer"):
        publish.add_packages(repo, debs("2.11.9+xcaddy.1"))
    with pytest.raises(ScriptError, match="expected packages"):
        publish.add_packages(repo, debs("2.11.9+xcaddy.3")[:1])


def test_upgrade_replaces_old_version_and_files(env):
    repo, fpr, debs, _ = env
    publish_version(repo, fpr, debs, "2.11.9+xcaddy.1", 1)
    publish_version(repo, fpr, debs, "2.11.10+xcaddy.1", 1)
    assert publish.list_versions(repo) == ["2.11.10+xcaddy.1"]
    assert not list(repo.glob("pool/**/*2.11.9*"))


def test_publishing_drops_the_legacy_package_and_keeps_old_indexes_servable(env):
    repo, fpr, debs, tmp = env
    publish_version(repo, fpr, debs, "2.11.9+xcaddy.1", 1)
    for arch in ARCHS:
        root = tmp / f"legacy-{arch}"
        (root / "DEBIAN").mkdir(parents=True)
        (root / "DEBIAN/control").write_text(
            f"Package: {publish.LEGACY_PACKAGE}\nVersion: 1.0\nArchitecture: {arch}\n"
            "Maintainer: test <test@example.invalid>\nSection: web\nPriority: optional\n"
            "Description: legacy\n",
            encoding="utf-8",
        )
        deb = tmp / f"{publish.LEGACY_PACKAGE}_1.0_{arch}.deb"
        run(["dpkg-deb", "--root-owner-group", "--build", root, deb])
        publish.reprepro(repo, "includedeb", publish.CODENAME, deb)
    publish.add_by_hash(repo, fpr)
    publish.verify_repo(repo, fpr)
    for version, revision in (("2.11.9+xcaddy.2", 2), ("2.11.9+xcaddy.3", 3)):
        publish_version(repo, fpr, debs, version, revision)
        publish.verify_repo(repo, fpr)
        for index in repo.glob("dists/stable/main/binary-*/Packages"):
            assert publish.LEGACY_PACKAGE not in index.read_text(encoding="utf-8")
    assert not list(repo.glob(f"pool/**/{publish.LEGACY_PACKAGE}_*.deb"))
    assert len(list(repo.glob(f"retained/pool/**/{publish.LEGACY_PACKAGE}_*.deb"))) == len(ARCHS)
    publish.export_site(repo, tmp / "site")
    publish.verify_site(tmp / "site", fingerprint=fpr)
    later = time.time() + (publish.BY_HASH_GRACE_DAYS + 1) * 86400
    publish.add_by_hash(repo, fpr, now=later)
    publish.verify_repo(repo, fpr)
    assert not list(repo.glob(f"retained/pool/**/{publish.LEGACY_PACKAGE}_*.deb"))


def test_signer_must_match_the_pinned_fingerprint(env):
    repo, fpr, debs, tmp = env
    publish_version(repo, fpr, debs, "2.11.9+xcaddy.1", 1)
    publish.export_site(repo, tmp / "site")
    publish.verify_site(tmp / "site", fingerprint=fpr)
    with pytest.raises(ScriptError, match="expected key"):
        publish.verify_site(tmp / "site", fingerprint="A" * 40)
    publish.verify_state(tmp / "site", fpr)
    with pytest.raises(ScriptError):
        publish.verify_state(tmp / "site", "B" * 40)
    with pytest.raises(ScriptError, match="40-hex"):
        publish.verify_state(tmp / "site", "")


def test_missing_secrets_abort(monkeypatch, tmp_path):
    monkeypatch.setenv("GNUPGHOME", str(tmp_path / "g"))
    monkeypatch.delenv("APT_GPG_PRIVATE_KEY", raising=False)
    with pytest.raises(ScriptError, match="unsigned"):
        publish.import_key()
    monkeypatch.setenv("APT_GPG_PRIVATE_KEY", "x")
    monkeypatch.delenv("APT_GPG_PASSPHRASE", raising=False)
    with pytest.raises(ScriptError, match="PASSPHRASE"):
        publish.import_key()


def test_default_gnupg_home_is_refused(monkeypatch):
    monkeypatch.delenv("GNUPGHOME", raising=False)
    with pytest.raises(ScriptError):
        publish.gnupg_home()


def test_gnupg_home_outside_a_temporary_root_is_refused_and_never_deleted(monkeypatch):
    victim = Path.home() / "gnupg-cleanup-victim"
    monkeypatch.setenv("GNUPGHOME", str(victim))
    monkeypatch.delenv("RUNNER_TEMP", raising=False)
    with pytest.raises(ScriptError, match="temporary root"):
        publish.gnupg_home()
    with pytest.raises(ScriptError, match="temporary root"):
        publish.cleanup_keyring()
    assert not victim.exists()


def test_manifest_is_signed_and_by_hash_survives_version_change(env):
    repo, fpr, debs, tmp = env
    publish_version(repo, fpr, debs, "2.11.9+xcaddy.1", 1)
    site = tmp / "site"
    publish.export_site(repo, site)
    old_hashes = {p.name for p in site.glob("dists/**/by-hash/SHA256/*")}
    assert old_hashes
    assert "Acquire-By-Hash: yes" in (site / "dists/stable/Release").read_text()
    publish_version(repo, fpr, debs, "2.11.10+xcaddy.1", 1)
    publish.export_site(repo, site)
    publish.verify_site(site, fingerprint=fpr)
    new_hashes = {p.name for p in site.glob("dists/**/by-hash/SHA256/*")}
    assert old_hashes < new_hashes
    manifest = (site / "release-manifest.json").read_text()
    assert "2.11.10+xcaddy.1" in manifest
    (site / "release-manifest.json").write_text(manifest.replace("2.11.10", "2.99.99"))
    with pytest.raises(ScriptError):
        publish.verify_site(site, fingerprint=fpr)


def test_manifest_is_immutable_and_status_is_separate(env):
    repo, fpr, debs, tmp = env
    publish_version(repo, fpr, debs, "2.11.9+xcaddy.1", 1)
    manifest = (repo / "release-manifest.json").read_text()
    assert "status" not in manifest
    assert '"DEPLOYED"' in (repo / "release-status.json").read_text()
    publish.write_status(repo, fpr, "VERIFIED")
    publish.write_status(repo, fpr, "PUBLISHED")
    assert (repo / "release-manifest.json").read_text() == manifest
    publish.write_status(repo, fpr, "DEPLOYED")
    assert '"PUBLISHED"' in (repo / "release-status.json").read_text()
    site = tmp / "site"
    publish.export_site(repo, site)
    publish.verify_site(site, fingerprint=fpr)
    status = site / "release-status.json"
    status.write_text(status.read_text().replace("PUBLISHED", "DEPLOYED"))
    with pytest.raises(ScriptError):
        publish.verify_site(site, fingerprint=fpr)


def test_old_metadata_stays_fetchable_by_hash_until_grace_expires(env):
    repo, fpr, debs, tmp = env
    publish_version(repo, fpr, debs, "2.11.9+xcaddy.1", 1)
    cached = {p.relative_to(repo): p.read_bytes() for p in repo.glob("dists/**/by-hash/SHA256/*")}
    assert cached
    publish_version(repo, fpr, debs, "2.11.10+xcaddy.1", 1)
    for rel, data in cached.items():
        assert (repo / rel).read_bytes() == data
    later = time.time() + (publish.BY_HASH_GRACE_DAYS + 1) * 86400
    publish.add_by_hash(repo, fpr, now=later)
    publish.add_by_hash(repo, fpr, now=later + 1)
    stale = [rel for rel in cached if (repo / rel).exists()]
    assert len(stale) < len(cached)
    publish.export_site(repo, tmp / "site")
    publish.verify_site(tmp / "site", fingerprint=fpr)


def test_publish_is_idempotent(env):
    repo, fpr, debs, _ = env
    publish_version(repo, fpr, debs, "2.11.9+xcaddy.1", 1)
    before = (repo / "release-manifest.json").read_text()
    assert not publish.add_packages(repo, debs("2.11.9+xcaddy.1"))
    assert (repo / "release-manifest.json").read_text() == before


def test_public_key_is_armored_and_matches_signer(env):
    repo, fpr, debs, _ = env
    publish_version(repo, fpr, debs, "2.11.9+xcaddy.1", 1)
    key = (repo / "gpg.key").read_text()
    assert key.startswith("-----BEGIN PGP PUBLIC KEY BLOCK-----")
    assert "PRIVATE" not in key
    assert publish.fingerprint_of(publish.gnupg_home()) == fpr


@pytest.fixture
def served(env, monkeypatch):
    """A published site served to verify_url by a fake downloader."""
    repo, fpr, debs, tmp = env
    publish_version(repo, fpr, debs, "2.11.9+xcaddy.1", 1)
    site = tmp / "site"
    publish.export_site(repo, site)
    requested: list[str] = []

    def download(url, dest, attempts=6):
        name = url.removeprefix("https://example.invalid/")
        requested.append(name)
        if not (site / name).is_file():
            raise ScriptError(f"404 {name}")
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes((site / name).read_bytes())

    monkeypatch.setattr(publish, "_download", download)
    release_id = json.loads((repo / "release-manifest.json").read_text())["release_id"]
    return site, requested, fpr, release_id


def test_verify_url_loads_everything_the_signed_release_lists(served):
    site, requested, fpr, release_id = served
    publish.verify_url("https://example.invalid", fingerprint=fpr, release_id=release_id)
    assert any("/by-hash/SHA256/" in name for name in requested)
    assert any(name.endswith(".deb") for name in requested)
    assert "release-manifest.json.asc" in requested


def test_verify_url_rejects_an_unexpected_release(served):
    _, _, fpr, _ = served
    with pytest.raises(ScriptError, match="expected"):
        publish.verify_url("https://example.invalid", fingerprint=fpr, release_id="0" * 16)


def test_verify_url_rejects_changed_package_bytes(served):
    site, _, fpr, release_id = served
    deb = next(site.glob("pool/**/*.deb"))
    deb.write_bytes(deb.read_bytes() + b"x")
    with pytest.raises(ScriptError, match="differs from the signed Packages"):
        publish.verify_url("https://example.invalid", fingerprint=fpr, release_id=release_id)


def test_verify_url_rejects_a_missing_by_hash_file(served):
    site, _, fpr, release_id = served
    next(site.glob("dists/stable/main/binary-amd64/by-hash/SHA256/*")).unlink()
    with pytest.raises(ScriptError, match="404"):
        publish.verify_url("https://example.invalid", fingerprint=fpr, release_id=release_id)


ARCH_RELEASE = "dists/stable/main/binary-amd64/Release"


def _by_hash_of(site, name):
    import hashlib

    file = site / name
    return file.parent / "by-hash" / "SHA256" / hashlib.sha256(file.read_bytes()).hexdigest()


def test_verify_site_rejects_a_tampered_arch_release(served):
    site, _, fpr, _ = served
    (site / ARCH_RELEASE).write_text("tampered")
    with pytest.raises(ScriptError, match="does not match the signed Release"):
        publish.verify_site(site, fingerprint=fpr)


def test_verify_site_rejects_a_missing_arch_release_by_hash_file(served):
    site, _, fpr, _ = served
    _by_hash_of(site, ARCH_RELEASE).unlink()
    with pytest.raises(ScriptError, match="by-hash file"):
        publish.verify_site(site, fingerprint=fpr)


def test_verify_url_rejects_a_tampered_arch_release(served):
    site, _, fpr, release_id = served
    (site / ARCH_RELEASE).write_text("tampered")
    with pytest.raises(ScriptError, match="does not match the signed Release"):
        publish.verify_url("https://example.invalid", fingerprint=fpr, release_id=release_id)


def test_verify_url_rejects_a_missing_arch_release_by_hash_file(served):
    site, _, fpr, release_id = served
    _by_hash_of(site, ARCH_RELEASE).unlink()
    with pytest.raises(ScriptError, match="404"):
        publish.verify_url("https://example.invalid", fingerprint=fpr, release_id=release_id)


def test_verify_site_pins_the_signer(served):
    site, _, _, _ = served
    with pytest.raises(ScriptError, match="expected key"):
        publish.verify_site(site, fingerprint="A" * 40)


def test_apt_key_is_installed_with_the_extension_apt_requires(env):
    repo, fpr, debs, tmp = env
    publish_version(repo, fpr, debs, "2.11.9+xcaddy.1", 1)
    key = publish.install_apt_key(repo / "gpg.key", tmp / "keyrings")
    assert key.suffix == ".asc"
    assert key.read_bytes() == (repo / "gpg.key").read_bytes()


def test_workflow_hands_apt_an_armored_key_with_the_asc_extension():
    # APT reads a signed-by file as binary unless it ends in .asc (armored) or .gpg (binary).
    from common import repo_root

    text = (repo_root() / ".github/workflows/03-build.yml").read_text(encoding="utf-8")
    keys = re.findall(r"signed-by=(\S+?)[\]\s]", text)
    assert keys
    assert all(key.endswith(".asc") for key in keys)


def test_fetch_public_state_reports_a_first_release_only_for_404(tmp_path, monkeypatch):
    import urllib.error

    def failing(code):
        def fake(url, timeout):
            raise urllib.error.HTTPError(url, code, "x", {}, None)

        return fake

    monkeypatch.setattr(publish.urllib.request, "urlopen", failing(404))
    assert publish.fetch_public_state("https://example.invalid", tmp_path, "A" * 40) is False
    monkeypatch.setattr(publish.urllib.request, "urlopen", failing(503))
    with pytest.raises(ScriptError, match="503"):
        publish.fetch_public_state("https://example.invalid", tmp_path, "A" * 40)


def _by_hash_package_entries(site):
    """(Filename, SHA256) of every package named by any Packages index kept under by-hash."""
    import gzip

    entries = set()
    for path in site.glob("dists/**/binary-*/by-hash/SHA256/*"):
        data = path.read_bytes()
        if data[:2] == b"\x1f\x8b":
            data = gzip.decompress(data)
        entries.update(publish._package_entries(data.decode("utf-8", errors="ignore")))
    return entries


def test_every_package_named_by_a_retained_index_stays_downloadable(env):
    repo, fpr, debs, tmp = env
    publish_version(repo, fpr, debs, "2.11.9+xcaddy.1", 1)
    publish_version(repo, fpr, debs, "2.11.10+xcaddy.1", 1)
    site = tmp / "site"
    publish.export_site(repo, site)
    entries = _by_hash_package_entries(site)
    assert {name for name, _ in entries if "2.11.9" in name}
    for filename, digest in entries:
        assert (site / filename).is_file(), filename
        assert publish.sha256_file(site / filename) == digest
    publish.verify_site(site, fingerprint=fpr)


def test_retained_packages_are_dropped_with_their_indexes_after_the_grace_period(env):
    repo, fpr, debs, tmp = env
    publish_version(repo, fpr, debs, "2.11.9+xcaddy.1", 1)
    publish_version(repo, fpr, debs, "2.11.10+xcaddy.1", 1)
    later = time.time() + (publish.BY_HASH_GRACE_DAYS + 1) * 86400
    publish.add_by_hash(repo, fpr, now=later)
    publish.add_by_hash(repo, fpr, now=later + 1)
    publish.export_site(repo, tmp / "site")
    assert not list((tmp / "site").glob("pool/**/*2.11.9*"))
    assert list((tmp / "site").glob("pool/**/*2.11.10*"))


def test_same_version_with_different_package_bytes_is_refused(env, fake_elf):
    repo, fpr, debs, tmp = env
    publish_version(repo, fpr, debs, "2.11.9+xcaddy.1", 1)
    other = fake_elf("amd64", "other")
    other.write_bytes(other.read_bytes() + b"changed")
    changed = [
        package_with_manifest("2.11.9+xcaddy.1", "amd64", other, tmp / "changed"),
        debs("2.11.9+xcaddy.1")[1],
    ]
    with pytest.raises(ScriptError, match="different package bytes"):
        publish.add_packages(repo, changed)


def test_an_architecture_missing_for_a_published_version_is_added(env):
    repo, fpr, debs, tmp = env
    built = debs("2.11.9+xcaddy.1")
    # simulate an interrupted run: only amd64 made it into the repository
    publish.reprepro(repo, "includedeb", publish.CODENAME, built[0])
    assert publish.add_packages(repo, built)
    assert not publish.add_packages(repo, built)
    out = publish.reprepro(repo, "list", publish.CODENAME, publish.PACKAGE).stdout
    assert "amd64" in out
    assert "arm64" in out


def test_verification_without_a_pinned_fingerprint_is_refused(served, monkeypatch, tmp_path):
    import sys
    import urllib.error

    site, _, fpr, release_id = served
    with pytest.raises(ScriptError, match="40-hex"):
        publish.verify_site(site)
    with pytest.raises(ScriptError, match="40-hex"):
        publish.verify_url("https://example.invalid", release_id=release_id)
    # a first release (404) must not skip the pin either
    monkeypatch.setattr(
        publish.urllib.request,
        "urlopen",
        lambda url, timeout: (_ for _ in ()).throw(urllib.error.HTTPError(url, 404, "x", {}, None)),
    )
    with pytest.raises(ScriptError, match="40-hex"):
        publish.fetch_public_state("https://example.invalid", tmp_path, "")
    monkeypatch.setattr(sys, "argv", ["publish.py", "verify-site", str(site)])
    with pytest.raises(SystemExit):
        publish.main()


def test_workflows_pin_the_signer_for_every_verification():
    from common import repo_root

    text = (repo_root() / ".github/workflows/03-build.yml").read_text(encoding="utf-8")
    for call in re.findall(r"(?:verify-site|verify-url|fetch-public)\b[^\n]*", text):
        assert "--fingerprint" in call, call


def test_each_architecture_ships_its_own_checksum_file():
    from common import repo_root

    text = (repo_root() / ".github/workflows/03-build.yml").read_text(encoding="utf-8")
    written = re.findall(r"sha256sum \./\*\.deb > \"?(\S+?)\"?\s*$", text, re.MULTILINE)
    assert written
    assert all("ARCH" in name for name in written), written
    checked = re.findall(r"sha256sum -c \"?(\S+?)\"?\)", text)
    assert checked
    assert all("arch" in name for name in checked), checked


DEFAULT_BRANCH_GATE = (
    "github.ref == format('refs/heads/{0}', github.event.repository.default_branch)"
)
SUCCESS_TERM = re.compile(r"needs\.([\w-]+)\.result == 'success'")
PUBLISHING_PERMISSIONS = {"contents", "pages", "packages", "deployments", "actions"}


def _load_workflow(name):
    from common import repo_root

    return yaml.safe_load((repo_root() / ".github/workflows" / name).read_text(encoding="utf-8"))


def _needs(job):
    needs = job.get("needs", [])
    return [needs] if isinstance(needs, str) else list(needs)


def _publishes(job):
    """True for a job that can write to the repository or Pages, or that reads a secret."""
    permissions = job.get("permissions") or {}
    if permissions == "write-all" or any(
        permissions.get(scope) == "write" for scope in PUBLISHING_PERMISSIONS
    ):
        return True
    return "environment" in job or "secrets." in json.dumps(job)


def _directly_gated(condition):
    if not isinstance(condition, str) or "||" in condition:
        return False
    return DEFAULT_BRANCH_GATE in [" ".join(part.split()) for part in condition.split("&&")]


def _ungated_publishers(workflow):
    jobs = workflow["jobs"]
    verdict = {}

    def gated(name):
        if name not in verdict:
            verdict[name] = False  # a dependency cycle never counts as gated
            verdict[name] = _gated(name)
        return verdict[name]

    def _gated(name):
        job = jobs[name]
        condition = job.get("if")
        if isinstance(condition, str):
            condition = re.sub(r"^\$\{\{\s*(.*?)\s*\}\}$", r"\1", condition.strip())
        if _directly_gated(condition):
            return True
        needs = _needs(job)
        if condition is None:
            return bool(needs) and all(gated(n) for n in needs)
        residue = SUCCESS_TERM.sub("", condition)
        residue = re.sub(r"always\(\)|!cancelled\(\)|&&|\|\||[()\s]", "", residue)
        deps = SUCCESS_TERM.findall(condition)
        return not residue and bool(deps) and all(n in needs and gated(n) for n in deps)

    return sorted(name for name, job in jobs.items() if _publishes(job) and not gated(name))


def _mutate(workflow, mutation):
    mutated = copy.deepcopy(workflow)
    mutation(mutated["jobs"])
    return mutated


def test_nothing_is_published_from_a_branch_other_than_the_default_branch():
    workflow = _load_workflow("03-build.yml")
    publishers = {name for name, job in workflow["jobs"].items() if _publishes(job)}
    assert {
        "sign-and-publish",
        "deploy-pages",
        "confirm-published",
        "deploy-status",
        "github-release",
    } <= publishers
    assert _ungated_publishers(workflow) == []
    # recover-stage stages the Pages artifact without a write scope, so it is gated explicitly.
    assert _directly_gated(workflow["jobs"]["recover-stage"]["if"])


@pytest.mark.parametrize(
    "mutation",
    [
        lambda jobs: jobs["sign-and-publish"].pop("if"),
        lambda jobs: jobs["sign-and-publish"].update(
            {"if": DEFAULT_BRANCH_GATE.replace("==", "!=")}
        ),
        lambda jobs: jobs["sign-and-publish"].update(
            {"if": f"github.event_name == 'workflow_dispatch' || {DEFAULT_BRANCH_GATE}"}
        ),
        lambda jobs: jobs["sign-and-publish"].update(
            {"if": "contains(github.event.repository.default_branch, github.ref)"}
        ),
        lambda jobs: jobs["deploy-pages"].update({"if": "always()"}),
        lambda jobs: jobs["deploy-pages"].update({"needs": ["check-version"]}),
        lambda jobs: jobs["confirm-published"].update({"if": "always()"}),
        lambda jobs: jobs["confirm-published"].update(
            {"if": "needs.verify-publication.result != 'failure'"}
        ),
        lambda jobs: jobs.update({"extra": {"needs": ["build"], "environment": "apt-publish"}}),
        lambda jobs: jobs.update(
            {"extra": {"needs": ["build"], "permissions": {"contents": "write"}}}
        ),
        lambda jobs: jobs.update(
            {"extra": {"needs": ["build"], "steps": [{"env": {"K": "${{ secrets.APT_KEY }}"}}]}}
        ),
    ],
)
def test_the_branch_gate_check_detects_a_publish_path_from_any_branch(mutation):
    mutated = _mutate(_load_workflow("03-build.yml"), mutation)
    assert _ungated_publishers(mutated) != []


def test_publishing_jobs_only_update_the_apt_repository_and_pages():
    jobs = _load_workflow("03-build.yml")["jobs"]
    assert {name for name, job in jobs.items() if _publishes(job)} == {
        "sign-and-publish",
        "deploy-pages",
        "confirm-published",
        "deploy-status",
        "github-release",
    }
    uploads = [
        step["with"]
        for step in jobs["prepare-apt-repository"]["steps"]
        if step.get("uses", "").startswith("actions/upload-artifact@")
    ]
    assert any(upload["name"] == "release-bundle" for upload in uploads)
    recovery = jobs["recover-stage"]
    downloads = [
        step["with"]
        for step in recovery["steps"]
        if step.get("uses", "").startswith("actions/download-artifact@")
    ]
    assert any(
        download["name"] == "release-bundle" and "run-id" in download for download in downloads
    )


def _gated_on_publish(jobs, name, seen=()):
    job = jobs[name]
    if "outputs.publish == 'true'" in str(job.get("if", "")):
        return True
    return any(_gated_on_publish(jobs, n, (*seen, name)) for n in _needs(job) if n not in seen)


def test_a_run_without_override_release_is_a_test_run_that_writes_nothing():
    workflow = _load_workflow("03-build.yml")
    jobs = workflow["jobs"]
    override = workflow[True]["workflow_dispatch"]["inputs"]["override_release"]
    assert override["default"] is False and override["type"] == "boolean"
    group = workflow["concurrency"]["group"]
    assert "inputs.override_release && 'release-publish'" in group and "run_id" in group
    for name, job in jobs.items():
        permissions = job.get("permissions") or {}
        writes = any(permissions.get(p) == "write" for p in ("contents", "pages")) or any(
            key in job for key in ("environment",)
        )
        if writes:
            assert _gated_on_publish(jobs, name), f"{name} could write in a test run"
    assert "(inputs.force_build || !inputs.override_release)" in str(jobs["check-version"])


def test_the_daily_check_dispatches_a_publishing_run():
    steps = _load_workflow("02-check-updates.yml")["jobs"]["trigger-build"]["steps"]
    assert any("-f override_release=true" in step.get("run", "") for step in steps)


def test_an_unchanged_run_skips_every_job_except_the_version_check_and_summary():
    jobs = _load_workflow("03-build.yml")["jobs"]
    # The only unconditional gates: build (should_build) and recover-stage (recover).
    assert "should_build == 'true'" in jobs["build"]["if"]
    assert "should_build == 'true'" in jobs["ci-gate"]["if"]
    assert "ci-gate" in _needs(jobs["build"])
    assert "recover == 'true'" in jobs["recover-stage"]["if"]
    roots = {"check-version", "build", "recover-stage", "summary"}
    for name, job in jobs.items():
        if name in roots:
            continue
        condition = str(job.get("if", ""))
        if "always()" in condition or "!cancelled()" in condition:
            assert SUCCESS_TERM.search(condition), f"{name} can run without a published package"
        else:
            assert _needs(job), f"{name} has no gate"


def _run_summary(tmp_path, **env):
    jobs = _load_workflow("03-build.yml")["jobs"]
    summary = tmp_path / "summary.md"
    result = subprocess.run(
        ["bash", "-euo", "pipefail", "-c", jobs["summary"]["steps"][0]["run"]],
        env={"GITHUB_STEP_SUMMARY": str(summary), "CI_GATE": "success", **env},
        capture_output=True,
        text=True,
        check=False,
    )
    return result.returncode, summary.read_text(encoding="utf-8")


@pytest.mark.parametrize(
    ("results", "build", "code", "outcome"),
    [
        ("success success skipped", "success", 0, "Test run: built and tested, nothing published"),
        ("success failure skipped", "failure", 1, "test run did not build and test cleanly"),
        ("success skipped skipped", "skipped", 1, "test run did not build and test cleanly"),
    ],
)
def test_a_test_run_reports_built_and_tested_without_publishing(
    tmp_path, results, build, code, outcome
):
    env = {"PUBLISH": "false", "RESULTS": results, "BUILD_RESULT": build}
    returned, text = _run_summary(tmp_path, SHOULD_BUILD="true", RECOVER="false", **env)
    assert returned == code
    assert outcome in text


@pytest.mark.parametrize(
    (
        "should_build",
        "recover",
        "results",
        "deploy_status",
        "verify_status",
        "ci_gate",
        "release",
        "code",
        "outcome",
    ),
    [
        ("true", "false", "success", "success", "success", "success", "success", 0, "Succeeded"),
        ("false", "true", "success", "success", "success", "skipped", "success", 0, "Succeeded"),
        ("false", "false", "success", "skipped", "skipped", "skipped", "skipped", 0, "No new"),
        ("true", "false", "failure", "skipped", "skipped", "failure", "skipped", 1, "CI gate"),
        ("true", "false", "failure", "success", "failure", "success", "skipped", 1, "Failed"),
        ("true", "false", "skipped", "success", "skipped", "success", "skipped", 1, "Failed"),
        ("true", "false", "failure", "success", "success", "success", "failure", 1, "Release is"),
        ("true", "false", "success", "success", "success", "success", "skipped", 1, "no GitHub"),
    ],
)
def test_summary_reports_the_apt_publication_outcome(
    tmp_path,
    should_build,
    recover,
    results,
    deploy_status,
    verify_status,
    ci_gate,
    release,
    code,
    outcome,
):
    jobs = _load_workflow("03-build.yml")["jobs"]
    assert set(_needs(jobs["summary"])) <= jobs.keys()
    assert {"deploy-status", "verify-status"} <= set(_needs(jobs["summary"]))
    summary = tmp_path / "summary.md"
    result = subprocess.run(
        ["bash", "-euo", "pipefail", "-c", jobs["summary"]["steps"][0]["run"]],
        env={
            "GITHUB_STEP_SUMMARY": str(summary),
            "SHOULD_BUILD": should_build,
            "RECOVER": recover,
            "RESULTS": results,
            "DEPLOY_STATUS": deploy_status,
            "VERIFY_STATUS": verify_status,
            "CI_GATE": ci_gate,
            "RELEASE_RESULT": release,
            "PUBLISH": "true",
            "BUILD_RESULT": "success",
        },
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == code, result.stderr
    assert outcome in summary.read_text(encoding="utf-8")


def test_readme_module_table_matches_the_modules_the_build_uses():
    import modules_table
    from common import repo_root

    root = repo_root()
    rows = modules_table.module_rows(root / "config/modules.txt", root / "config/modules.lock")
    readme = (root / "README.md").read_text(encoding="utf-8")
    block = readme.split("<!-- modules-table:start", 1)[1].split("-->\n", 1)[1]
    block = block.split("<!-- modules-table:end -->", 1)[0]
    assert block == modules_table.readme_table(rows), (
        "regenerate: python3 scripts/modules_table.py readme-table --out FILE"
    )
    assert all(row["purpose"] for row in rows), "every module needs a '# purpose' in modules.txt"


def test_the_ci_workflow_never_publishes():
    assert [j for j, job in _load_workflow("01-ci.yml")["jobs"].items() if _publishes(job)] == []


def test_check_updates_can_only_dispatch_the_build():
    workflow = _load_workflow("02-check-updates.yml")
    assert workflow["permissions"] == {}
    dispatchers = {}
    for name, job in workflow["jobs"].items():
        assert "environment" not in job and "secrets." not in json.dumps(job)
        writes = {s: v for s, v in (job.get("permissions") or {}).items() if v == "write"}
        if writes:
            dispatchers[name] = writes
    assert dispatchers == {"trigger-build": {"actions": "write"}}


def test_the_release_workflow_starts_only_by_dispatch():
    triggers = _load_workflow("03-build.yml")[True]  # YAML 1.1 reads the key `on` as True
    assert set(triggers) == {"workflow_dispatch"}


def test_verify_state_binds_the_state_to_the_expected_release(env):
    repo, fpr, debs, tmp = env
    publish_version(repo, fpr, debs, "2.11.9+xcaddy.1", 1)
    manifest = publish.verify_state(repo, fpr)
    publish.verify_state(repo, fpr, manifest["release_id"], manifest["package_version"])
    with pytest.raises(ScriptError, match="expected"):
        publish.verify_state(repo, fpr, release_id="0" * 16)
    with pytest.raises(ScriptError, match="expected 2.11.10"):
        publish.verify_state(repo, fpr, package_version="2.11.10+xcaddy.1")


def test_a_state_rolled_back_to_an_older_signed_release_is_refused(env):
    repo, fpr, debs, tmp = env
    publish_version(repo, fpr, debs, "2.11.9+xcaddy.1", 1)
    older = tmp / "older"
    shutil.copytree(repo, older, ignore=shutil.ignore_patterns("db", "pool", "dists"))
    publish_version(repo, fpr, debs, "2.11.10+xcaddy.1", 1)
    # the apt-repo branch was reset: it validly signs 2.11.9 while 2.11.10 is expected
    with pytest.raises(ScriptError, match="expected 2.11.10"):
        publish.verify_state(older, fpr, package_version="2.11.10+xcaddy.1")


def test_a_status_of_another_release_is_refused(env):
    repo, fpr, debs, tmp = env
    publish_version(repo, fpr, debs, "2.11.9+xcaddy.1", 1)
    status = repo / "release-status.json"
    status.write_text(json.dumps({"release_id": "0" * 16, "status": "PUBLISHED"}))
    publish._detached(status, repo / "release-status.json.asc", fpr)
    with pytest.raises(ScriptError, match="different release"):
        publish.verify_state(repo, fpr)


def test_finalize_refuses_a_package_of_another_version(env):
    repo, fpr, debs, _ = env
    built = debs("2.11.9+xcaddy.0")
    publish.add_packages(repo, built)
    with pytest.raises(ScriptError, match="not version 2.11.9\\+xcaddy.1"):
        publish.finalize(repo, fpr, "2.11.9", 1, "hash", built)
    assert not (repo / "release-manifest.json").exists()


def test_verify_url_requires_the_expected_release_id(served):
    _, _, fpr, _ = served
    with pytest.raises(ScriptError, match="release id is required"):
        publish.verify_url("https://example.invalid", fingerprint=fpr, release_id="")


@pytest.mark.parametrize("marker", ["EXPKEYSIG", "REVKEYSIG", "EXPSIG", "BADSIG", "ERRSIG"])
def test_expired_revoked_or_bad_signatures_are_refused(marker):
    fpr = "A" * 40
    good = f"[GNUPG:] GOODSIG 1234 x\n[GNUPG:] VALIDSIG {fpr} 2026-01-01 1 0 4 0 22 8 00 {fpr}\n"
    publish._require_signer(good, fpr, "file")
    with pytest.raises(ScriptError, match="expired|bad"):
        publish._require_signer(f"[GNUPG:] {marker} 1234 x\n{good}", fpr, "file")
    with pytest.raises(ScriptError, match="no valid signature"):
        publish._require_signer(good.splitlines()[1], fpr, "file")
    with pytest.raises(ScriptError, match="unexpected key"):
        publish._require_signer(good, "B" * 40, "file")


def _git(path, *args):
    import subprocess

    return subprocess.run(
        ["git", "-C", str(path), "-c", "user.name=t", "-c", "user.email=t@example.invalid", *args],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()


@pytest.fixture
def commits(tmp_path):
    work = tmp_path / "work"
    work.mkdir()
    _git(work, "init", "--quiet")
    _git(work, "commit", "--quiet", "--allow-empty", "-m", "one")
    first = _git(work, "rev-parse", "HEAD")
    _git(work, "commit", "--quiet", "--allow-empty", "-m", "two")
    second = _git(work, "rev-parse", "HEAD")
    return work, first, second


def _state_from(tmp_path, commit):
    state = tmp_path / "state"
    state.mkdir(exist_ok=True)
    (state / "release-manifest.json").write_text(json.dumps({"source_commit": commit}))
    return state


def test_ancestry_accepts_the_same_or_an_older_state_commit(commits, tmp_path, monkeypatch):
    work, first, second = commits
    monkeypatch.chdir(work)
    publish.check_ancestry(tmp_path / "none", second)
    publish.check_ancestry(_state_from(tmp_path, first), second)
    publish.check_ancestry(_state_from(tmp_path, second), second)
    publish.check_ancestry(_state_from(tmp_path, "unknown"), second)


def test_ancestry_refuses_a_state_from_a_newer_or_foreign_commit(commits, tmp_path, monkeypatch):
    work, first, second = commits
    monkeypatch.chdir(work)
    with pytest.raises(ScriptError, match="not an ancestor"):
        publish.check_ancestry(_state_from(tmp_path, second), first)
    with pytest.raises(ScriptError, match="not a full commit id"):
        publish.check_ancestry(_state_from(tmp_path, "abc"), second)


def test_signing_secrets_are_not_inherited_by_child_processes(monkeypatch):
    monkeypatch.setenv("APT_GPG_PASSPHRASE", "secret")
    monkeypatch.setenv("APT_GPG_PRIVATE_KEY", "key")
    monkeypatch.setenv("GNUPGHOME", "/tmp/x")
    env = publish._clean_env()
    assert "APT_GPG_PASSPHRASE" not in env
    assert "APT_GPG_PRIVATE_KEY" not in env
    assert env["GNUPGHOME"] == "/tmp/x"


def test_run_filters_signing_secrets_from_every_child(monkeypatch):
    monkeypatch.setenv("APT_GPG_PASSPHRASE", "secret")
    printer = ["sh", "-c", 'printf %s "$APT_GPG_PASSPHRASE"']
    assert run(printer).stdout == ""
    assert run(printer, env={"APT_GPG_PASSPHRASE": "secret"}).stdout == ""


def test_init_discards_any_configuration_from_the_state_branch(tmp_path):
    (tmp_path / "conf").mkdir()
    (tmp_path / "conf/options").write_text("basedir /elsewhere\n", encoding="utf-8")
    publish.init_repo(tmp_path, "0" * 40)
    assert [p.name for p in (tmp_path / "conf").iterdir()] == ["distributions"]


@pytest.mark.parametrize("name", ["conf/options", "extra.sh", "pool/main/e/evil/evil_1_amd64.deb"])
def test_unexpected_paths_in_the_state_are_refused(tmp_path, name):
    (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
    (tmp_path / name).write_text("x", encoding="utf-8")
    with pytest.raises(ScriptError, match="unexpected path"):
        publish.check_layout(tmp_path)


def test_symlinks_and_unsigned_content_in_the_state_are_refused(tmp_path):
    (tmp_path / "db").mkdir()
    with pytest.raises(ScriptError, match="no signed release manifest"):
        publish.verify_repo(tmp_path, "0" * 40)
    (tmp_path / "gpg.key").symlink_to("/etc/passwd")
    with pytest.raises(ScriptError, match="symlink"):
        publish.verify_repo(tmp_path, "0" * 40)


def test_state_verification_rejects_foreign_packages_keys_and_databases(env, tmp_path, fake_elf):
    repo, fpr, debs, tmp = env
    publish_version(repo, fpr, debs, "2.11.9+xcaddy.1", 1)
    publish.verify_repo(repo, fpr)

    # A database changed behind the signed indexes, as a writer of the state branch could.
    signed = tmp_path / "dists-backup"
    shutil.copytree(repo / "dists", signed)
    publish.reprepro(repo, "remove", "stable", "xcaddy")
    shutil.rmtree(repo / "dists")
    shutil.copytree(signed, repo / "dists")
    with pytest.raises(ScriptError, match="does not match the signed"):
        publish.add_packages(repo, debs("2.11.9+xcaddy.2"))

    index = repo / "dists/stable/main/binary-amd64/Packages"
    original = index.read_bytes()
    index.write_text("Package: evil\n", encoding="utf-8")
    with pytest.raises(ScriptError, match="signed Release"):
        publish.verify_repo(repo, fpr)
    index.write_bytes(original)

    other = tmp_path / "other-home"
    publish.make_throwaway_key(other)
    extra = run(["gpg", "--batch", "--armor", "--export"], env={"GNUPGHOME": str(other)}).stdout
    with (repo / "gpg.key").open("a", encoding="utf-8") as handle:
        handle.write(extra)
    with pytest.raises(ScriptError, match="exactly the pinned"):
        publish.verify_state(repo, fpr)


def test_only_attested_packages_reach_the_signing_key():
    jobs = _load_workflow("03-build.yml")["jobs"]
    steps = [str(s.get("run", "")) for s in jobs["sign-and-publish"]["steps"]]
    attest = next(i for i, s in enumerate(steps) if "gh attestation verify" in s)
    key = next(i for i, s in enumerate(steps) if "import-key" in s)
    assert attest < key
    assert "--signer-workflow" in steps[attest] and "--source-digest" in steps[attest]
    assert "pattern" not in json.dumps(jobs["prepare-apt-repository"])


def _step_text(job):
    return "\n".join(
        str(step.get("run", "")) + json.dumps(step.get("env", {})) for step in job["steps"]
    )


def test_the_job_that_runs_the_built_binary_cannot_attest_or_sign():
    jobs = _load_workflow("03-build.yml")["jobs"]
    test_job, package_job = jobs["install-test"], jobs["package"]
    assert set(test_job["permissions"]) == {"contents"}
    assert "scripts/test.py" in _step_text(test_job)
    assert "attest-build-provenance" not in json.dumps(test_job)
    assert "scripts/test.py" not in _step_text(package_job)
    assert "attest-build-provenance" in json.dumps(package_job)
    assert {"package", "install-test"} <= set(_needs(jobs["prepare-apt-repository"]))


def test_recovery_and_confirmation_are_bound_to_the_expected_release():
    jobs = _load_workflow("03-build.yml")["jobs"]
    recover = _step_text(jobs["recover-stage"])
    assert "--expect-package-version" in recover
    assert "--expect-release-id" in recover
    confirm = jobs["confirm-published"]
    assert {"sign-and-publish", "recover-stage"} <= set(_needs(confirm))
    text = _step_text(confirm)
    assert "verify-state" in text
    assert text.count("--expect-release-id") >= 2
    verify = _step_text(jobs["verify-publication"])
    assert '[ -n "$RELEASE_ID" ]' in verify


def _write_index(path, entries):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        "".join(f"Package: xcaddy\nFilename: {f}\nSHA256: {d}\n\n" for f, d in entries),
        encoding="utf-8",
    )


@pytest.fixture
def hydrate_env(tmp_path):
    """A state without .deb files, a public site serving them, and their signed digests."""
    import hashlib

    repo, site = tmp_path / "repo", tmp_path / "site"
    files = {}
    for version in ("2.11.9+xcaddy.1", "2.11.10+xcaddy.1"):
        name = f"pool/main/x/xcaddy/xcaddy_{version}_amd64.deb"
        body = f"deb {version}".encode()
        (site / name).parent.mkdir(parents=True, exist_ok=True)
        (site / name).write_bytes(body)
        files[version] = (name, hashlib.sha256(body).hexdigest())
    binary = repo / "dists" / "stable" / "main" / "binary-amd64"
    _write_index(binary / "Packages", [files["2.11.10+xcaddy.1"]])
    _write_index(binary / "by-hash" / "SHA256" / "old", [files["2.11.9+xcaddy.1"]])
    return repo, site, files


def test_init_keeps_packages_out_of_the_state_branch(tmp_path):
    publish.init_repo(tmp_path, "0" * 40)
    assert (tmp_path / ".gitignore").read_text(encoding="utf-8") == "*.deb\n"


def test_hydrate_restores_current_and_retained_packages_from_the_site(hydrate_env):
    repo, site, files = hydrate_env
    publish.hydrate(repo, site.as_uri(), [], require_current=True)
    current, older = files["2.11.10+xcaddy.1"][0], files["2.11.9+xcaddy.1"][0]
    assert (repo / current).read_bytes() == (site / current).read_bytes()
    assert (repo / publish.RETAINED_DIR / older).read_bytes() == (site / older).read_bytes()
    assert not (repo / older).exists()


def test_hydrate_prefers_local_packages_over_the_site(hydrate_env, tmp_path):
    repo, site, files = hydrate_env
    current = files["2.11.10+xcaddy.1"][0]
    bundle = tmp_path / "bundle"
    bundle.mkdir()
    shutil.move(site / current, bundle / Path(current).name)
    publish.hydrate(repo, site.as_uri(), [bundle], require_current=True)
    assert (repo / current).read_bytes() == b"deb 2.11.10+xcaddy.1"


def test_hydrate_refuses_bytes_that_differ_from_the_signed_index(hydrate_env):
    repo, site, files = hydrate_env
    current = files["2.11.10+xcaddy.1"][0]
    (site / current).write_bytes(b"tampered")
    with pytest.raises(ScriptError, match="differs from the SHA256"):
        publish.hydrate(repo, site.as_uri(), [], require_current=False)
    assert not (repo / current).exists()


def test_hydrate_fails_only_when_a_missing_current_package_is_required(hydrate_env):
    repo, site, files = hydrate_env
    (site / files["2.11.10+xcaddy.1"][0]).unlink()
    (site / files["2.11.9+xcaddy.1"][0]).unlink()
    publish.hydrate(repo, site.as_uri(), [], require_current=False)
    with pytest.raises(ScriptError, match="not available"):
        publish.hydrate(repo, site.as_uri(), [], require_current=True)


def test_the_build_workflow_publishes_to_the_url_the_scripts_verify():
    from common import PUBLIC_URL

    assert _load_workflow("03-build.yml")["env"]["PUBLIC_URL"] == PUBLIC_URL


def test_the_release_job_runs_only_after_a_confirmed_publication_on_the_default_branch():
    workflow = _load_workflow("03-build.yml")
    jobs = workflow["jobs"]
    job = jobs["github-release"]
    condition = re.sub(r"^\$\{\{\s*(.*?)\s*\}\}$", r"\1", job["if"].strip())
    assert _directly_gated(condition)
    assert "needs.check-version.outputs.publish == 'true'" in condition
    assert "needs.verify-status.result == 'success'" in condition
    assert {"verify-status", "check-version"} <= set(_needs(job))
    assert "github-release" in _needs(jobs["summary"])
    assert job["permissions"] == {"contents": "write"}
    assert "environment" not in job
    assert "secrets." not in json.dumps(job)
    assert _gated_on_publish(jobs, "github-release")


def test_only_the_release_job_calls_the_release_script_and_no_workflow_knows_a_release_token():
    for path in (Path(__file__).resolve().parent.parent / ".github").rglob("*.y*ml"):
        text = path.read_text(encoding="utf-8")
        assert "RELEASE_TOKEN" not in text
        assert not re.search(r"environment:\s*\n?\s*(name:\s*)?github-release", text)
    for name, job in _load_workflow("03-build.yml")["jobs"].items():
        if name != "github-release" and "steps" in job:
            assert "github_release.py" not in _step_text(job)
    token_steps = [
        step
        for step in _load_workflow("03-build.yml")["jobs"]["github-release"]["steps"]
        if "github.token" in json.dumps(step.get("env", {}))
    ]
    assert [step["name"] for step in token_steps] == [
        "Create or complete the GitHub Release (draft first, then publish)"
    ]


def _manifest(version="2.10.2+xcaddy.1"):
    return {
        "release_id": "0123456789abcdef",
        "caddy_version": version.split("+", 1)[0],
        "package_version": version,
        "source_run_id": "42",
        "packages": {
            f"xcaddy_{version}_amd64.deb": "a" * 64,
            f"xcaddy_{version}_arm64.deb": "b" * 64,
            "xcaddy_2.10.1+xcaddy.1_amd64.deb": "c" * 64,
        },
    }


def test_release_assets_are_the_two_signed_debs_and_their_checksum_file():
    import github_release as gr

    debs = gr.expected_debs(_manifest(), "2.10.2+xcaddy.1")
    assert sorted(debs) == [
        "xcaddy_2.10.2+xcaddy.1_amd64.deb",
        "xcaddy_2.10.2+xcaddy.1_arm64.deb",
    ]
    assets = gr.expected_assets(debs, "c" * 64)
    assert sorted(assets) == [
        "SHA256SUMS",
        "xcaddy_2.10.2.xcaddy.1_amd64.deb",
        "xcaddy_2.10.2.xcaddy.1_arm64.deb",
    ]
    assert all(re.fullmatch(r"[A-Za-z0-9._-]+", name) for name in assets)
    lines = gr.checksums_text(debs).splitlines()
    assert lines[0] == f"{'a' * 64}  xcaddy_2.10.2.xcaddy.1_amd64.deb"
    assert {line.split("  ")[1] for line in lines} <= set(assets)
    with pytest.raises(ScriptError, match="not 2.10.3"):
        gr.expected_debs(_manifest(), "2.10.3+xcaddy.1")
    missing = _manifest()
    del missing["packages"]["xcaddy_2.10.2+xcaddy.1_arm64.deb"]
    with pytest.raises(ScriptError, match="lacks"):
        gr.expected_debs(missing, "2.10.2+xcaddy.1")


def test_release_plan_is_idempotent_and_never_overwrites_a_published_release():
    import github_release as gr

    expected = {"a.deb": "1" * 64, "SHA256SUMS": "2" * 64}
    title = gr.release_title("2.10.2")
    assert title == "xcaddy v2.10.2"
    published = {"draft": False, "name": title, "assets": dict(expected)}
    assert gr.plan_release(None, expected, title) == "create"
    assert gr.plan_release(published, expected, title) == "noop"
    assert gr.plan_release({**published, "name": "xcaddy 2.10.2+xcaddy.1"}, expected, title) == (
        "retitle"
    )
    draft = {"draft": True, "name": title, "assets": {"a.deb": "1" * 64}}
    assert gr.plan_release(draft, expected, title) == "complete"
    for assets in ({"a.deb": "1" * 64}, {**expected, "a.deb": "9" * 64}, {**expected, "x": "1"}):
        with pytest.raises(ScriptError, match="does not match"):
            gr.plan_release({**published, "assets": assets}, expected, title)


def test_only_the_newest_package_version_becomes_latest(monkeypatch):
    import github_release as gr

    assert gr.is_newest("2.10.2+xcaddy.2", ["2.10.2+xcaddy.1", "2.10.1+xcaddy.3"])
    assert not gr.is_newest("2.10.2+xcaddy.1", ["2.10.2+xcaddy.2"])
    assert gr.is_newest("2.10.2+xcaddy.1", [])


def test_release_notes_cover_summary_install_modules_scan_upstream_and_checksums(tmp_path):
    import github_release as gr
    import modules_table
    from common import repo_root

    root = repo_root()
    rows = modules_table.module_rows(root / "config/modules.txt", root / "config/modules.lock")
    manifest = _manifest()
    debs = gr.expected_debs(manifest, manifest["package_version"])
    notes = gr.render_notes(
        manifest=manifest,
        rows=rows,
        modules_markdown=modules_table.readme_table(rows),
        debs=debs,
        run_url="https://github.com/Gill-Bates/xcaddy/actions/runs/42",
        trivy={"amd64": (0, 0), "arm64": None},
    )
    for part in (
        "## Release Status",
        "apt install xcaddy",
        "https://gill-bates.github.io/xcaddy/gpg.key",
        modules_table.readme_table(rows).splitlines()[0],
        "| linux/amd64 | ✅ 0 | ✅ 0 |",
        "| linux/arm64 | Unknown | Unknown | Scan unavailable |",
        "https://github.com/caddyserver/caddy/releases/tag/v2.10.2",
        "/actions/runs/42",
        f"{'a' * 64}  xcaddy_2.10.2.xcaddy.1_amd64.deb",
        "`+` in the APT filename written as `.`",
    ):
        assert part in notes


TITLE = "xcaddy v2.10.2"


class _FakeGitHub:
    """GitHub's releases API where the list endpoint lags: it never shows a just-created draft."""

    def __init__(self, gr, monkeypatch, assets_dir, get_404s=0):
        self.releases = {}
        self.listed = set()
        self.calls = []
        self.get_404s = get_404s
        self.next_id = 100
        monkeypatch.setattr(gr, "_gh", self.gh)
        monkeypatch.setattr(gr, "_upload_asset", self.upload)
        monkeypatch.setattr(gr.time, "sleep", lambda _s: None)
        self.assets_dir = assets_dir

    def seed(self, tag, *, draft, assets=(), name=TITLE):
        release = {"id": self.next_id, "tag_name": tag, "name": name, "draft": draft, "assets": []}
        self.next_id += 1
        self.releases[release["id"]] = release
        self.listed.add(release["id"])
        for name, content in assets:
            self.add_asset(release["id"], name, content)
        return release["id"]

    def add_asset(self, release_id, name, content):
        digest = "sha256:" + hashlib.sha256(content).hexdigest()
        asset = {"id": self.next_id, "name": name, "digest": digest}
        self.next_id += 1
        self.releases[release_id]["assets"].append(asset)

    def upload(self, _repository, release_id, name, path):
        self.calls.append(("UPLOAD", release_id, name))
        self.add_asset(release_id, name, path.read_bytes())

    def gh(self, *args):
        if args[:2] == ("api", "--paginate"):
            return "".join(json.dumps(self.releases[i]) + "\n" for i in sorted(self.listed))
        method, path, extra = args[2], args[3].split("/", 3)[3], args[4:]
        self.calls.append((method, path, extra))
        if method == "POST":
            tag = next(v.split("=", 1)[1] for v in extra if v.startswith("tag_name="))
            name = next(v.split("=", 1)[1] for v in extra if v.startswith("name="))
            release_id = self.seed(tag, draft=True, name=name)
            self.listed.discard(release_id)
            return json.dumps(self.releases[release_id])
        if path.startswith("releases/assets/"):
            asset_id = int(path.rsplit("/", 1)[1])
            for release in self.releases.values():
                release["assets"] = [a for a in release["assets"] if a["id"] != asset_id]
            return ""
        release = self.releases[int(path.rsplit("/", 1)[1])]
        for value in extra:
            if method == "PATCH" and value.startswith("name="):
                release["name"] = value.split("=", 1)[1]
        if method == "PATCH" and "draft=false" in extra:
            release["draft"] = False
            self.listed.add(release["id"])
        if method == "GET" and self.get_404s:
            self.get_404s -= 1
            raise ScriptError("gh api failed: HTTP 404 Not Found")
        return json.dumps(release)


@pytest.fixture
def release_files(tmp_path):
    import github_release as gr

    version = "2.10.2+xcaddy.1"
    assets_dir = tmp_path / "assets"
    assets_dir.mkdir()
    debs = {}
    for arch, fill in zip(ARCHS, ("a", "b"), strict=True):
        name = gr.deb_name(version, arch)
        content = fill.encode() * 64
        (assets_dir / gr.asset_name(name)).write_bytes(content)
        debs[name] = hashlib.sha256(content).hexdigest()
    (assets_dir / gr.CHECKSUMS).write_text(gr.checksums_text(debs), encoding="utf-8")
    notes = tmp_path / "notes.md"
    notes.write_text("notes", encoding="utf-8")
    expected = gr.expected_assets(debs, sha256_file(assets_dir / gr.CHECKSUMS))
    return version, assets_dir, notes, expected


def test_a_fresh_draft_is_addressed_by_id_although_the_list_does_not_show_it_yet(
    monkeypatch, release_files
):
    import github_release as gr

    version, assets_dir, notes, expected = release_files
    fake = _FakeGitHub(gr, monkeypatch, assets_dir, get_404s=2)
    fake.seed("v2.10.1+xcaddy.3", draft=False)
    outcome = gr.publish_release("o/r", version, expected, assets_dir, notes, "f" * 40, TITLE)
    assert outcome == "created"
    created = next(r for r in fake.releases.values() if r["tag_name"] == f"v{version}")
    assert created["tag_name"] == f"v{version}" and not created["draft"]
    assert created["name"] == TITLE
    assert sorted(a["name"] for a in created["assets"]) == sorted(expected)
    assert [c[0] for c in fake.calls].count("POST") == 1
    assert (
        "PATCH",
        f"releases/{created['id']}",
        ("-F", "draft=false", "-f", "make_latest=true"),
    ) in fake.calls


def test_a_persistent_404_after_creation_is_an_error_not_a_retry_loop(monkeypatch, release_files):
    import github_release as gr

    version, assets_dir, notes, expected = release_files
    _FakeGitHub(gr, monkeypatch, assets_dir, get_404s=99)
    with pytest.raises(ScriptError, match="404"):
        gr.publish_release("o/r", version, expected, assets_dir, notes, "f" * 40, TITLE)


def test_an_existing_asset_less_draft_is_completed_and_a_stale_asset_replaced(
    monkeypatch, release_files
):
    import github_release as gr

    version, assets_dir, notes, expected = release_files
    fake = _FakeGitHub(gr, monkeypatch, assets_dir)
    release_id = fake.seed(f"v{version}", draft=True, assets=[("stale.txt", b"x")])
    outcome = gr.publish_release("o/r", version, expected, assets_dir, notes, "f" * 40, TITLE)
    assert outcome == "completed"
    release = fake.releases[release_id]
    assert not release["draft"]
    assert sorted(a["name"] for a in release["assets"]) == sorted(expected)
    assert not [c for c in fake.calls if c[0] == "POST"]
    assert any(c[0] == "PATCH" and "-F" in c[2] for c in fake.calls)
    uploaded = {c[2] for c in fake.calls if c[0] == "UPLOAD"}
    assert uploaded == set(expected)
    assert all(re.fullmatch(r"[A-Za-z0-9._-]+", name) for name in uploaded)


def test_a_complete_published_release_is_left_untouched(monkeypatch, release_files):
    import github_release as gr

    version, assets_dir, notes, expected = release_files
    fake = _FakeGitHub(gr, monkeypatch, assets_dir)
    fake.seed(
        f"v{version}",
        draft=False,
        assets=[(n, (assets_dir / n).read_bytes()) for n in expected],
    )
    assert (
        gr.publish_release("o/r", version, expected, assets_dir, notes, "f" * 40, TITLE)
        == "unchanged"
    )
    assert fake.calls == []


def test_a_published_release_with_an_old_title_is_only_renamed(monkeypatch, release_files):
    import github_release as gr

    version, assets_dir, notes, expected = release_files
    fake = _FakeGitHub(gr, monkeypatch, assets_dir)
    release_id = fake.seed(
        f"v{version}",
        draft=False,
        name=f"xcaddy {version}",
        assets=[(n, (assets_dir / n).read_bytes()) for n in expected],
    )
    outcome = gr.publish_release("o/r", version, expected, assets_dir, notes, "f" * 40, TITLE)
    assert outcome == "retitled"
    assert fake.releases[release_id]["name"] == TITLE
    assert fake.calls == [("PATCH", f"releases/{release_id}", ("-f", f"name={TITLE}"))]


def _can_run(jobs, name, *, heal, memo=None):
    """Whether a job runs in a publishing run with nothing to build or recover."""
    memo = {} if memo is None else memo
    if name in memo:
        return memo[name]
    memo[name] = False
    job = jobs[name]
    needs_ok = all(_can_run(jobs, n, heal=heal, memo=memo) for n in _needs(job))
    condition = job.get("if")
    if name == "check-version":
        result = True
    elif condition is None:
        result = needs_ok
    else:
        expr = re.sub(r"^\$\{\{\s*(.*?)\s*\}\}$", r"\1", condition.strip())
        status_function = "always()" in expr or "!cancelled()" in expr
        expr = SUCCESS_TERM.sub(
            lambda m: str(_can_run(jobs, m.group(1), heal=heal, memo=memo)), expr
        )
        expr = expr.replace("needs.check-version.outputs.heal_release == 'true'", str(heal))
        expr = re.sub(
            r"needs\.check-version\.outputs\.(should_build|recover) == 'true'", "False", expr
        )
        expr = expr.replace("needs.check-version.outputs.publish == 'true'", "True")
        expr = expr.replace(DEFAULT_BRANCH_GATE, "True").replace(
            "github.event_name != 'pull_request'", "True"
        )
        expr = expr.replace("always()", "True").replace("!cancelled()", "True")
        tree = ast.parse(expr.replace("&&", " and ").replace("||", " or "), mode="eval")
        result = _truth(tree.body) and (status_function or needs_ok)
    memo[name] = result
    return result


def _truth(node):
    if isinstance(node, ast.BoolOp):
        parts = [_truth(v) for v in node.values]
        return all(parts) if isinstance(node.op, ast.And) else any(parts)
    assert isinstance(node, ast.Constant), ast.dump(node)
    return bool(node.value)


def test_a_heal_only_run_completes_the_release_without_building_signing_or_deploying():
    jobs = _load_workflow("03-build.yml")["jobs"]
    ran = {n for n in jobs if n != "summary" and _can_run(jobs, n, heal=True)}
    assert ran == {"check-version", "verify-status", "github-release"}
    assert jobs["github-release"]["permissions"] == {"contents": "write"}
    assert jobs["check-version"]["permissions"] == {"contents": "read"}
    assert "outputs.heal_release == 'true'" in jobs["verify-status"]["if"]


def test_an_unchanged_run_with_a_complete_release_skips_the_release_job():
    jobs = _load_workflow("03-build.yml")["jobs"]
    ran = {n for n in jobs if n != "summary" and _can_run(jobs, n, heal=False)}
    assert ran == {"check-version"}


@pytest.mark.parametrize(
    ("env", "complete", "heal"),
    [
        ({"PUBLISH": "true", "SHOULD_BUILD": "false", "RECOVER": "false"}, "false", "true"),
        ({"PUBLISH": "true", "SHOULD_BUILD": "false", "RECOVER": "false"}, "true", "false"),
        ({"PUBLISH": "false", "SHOULD_BUILD": "true", "RECOVER": "false"}, "false", "false"),
        ({"PUBLISH": "true", "SHOULD_BUILD": "true", "RECOVER": "false"}, "false", "false"),
        ({"PUBLISH": "true", "SHOULD_BUILD": "false", "RECOVER": "true"}, "false", "false"),
    ],
)
def test_only_an_unchanged_publishing_run_without_a_complete_release_heals(
    tmp_path, env, complete, heal
):
    step = next(
        s
        for s in _load_workflow("03-build.yml")["jobs"]["check-version"]["steps"]
        if s.get("id") == "heal"
    )
    stub = tmp_path / "bin"
    stub.mkdir()
    (stub / "python3").write_text(f"#!/bin/sh\necho {complete}\n", encoding="utf-8")
    (stub / "python3").chmod(0o755)
    output = tmp_path / "out"
    result = subprocess.run(
        ["bash", "-euo", "pipefail", "-c", step["run"]],
        env={
            **env,
            "PATH": f"{stub}:/usr/bin:/bin",
            "PKG_VERSION": "2.10.2+xcaddy.1",
            "REPOSITORY": "o/r",
            "GITHUB_OUTPUT": str(output),
            "GITHUB_STEP_SUMMARY": str(tmp_path / "summary"),
        },
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert output.read_text(encoding="utf-8") == f"heal_release={heal}\n"


@pytest.mark.parametrize(
    ("release", "code", "outcome"),
    [
        ("success", 0, "GitHub Release completed for already published 2.10.2+xcaddy.1"),
        ("failure", 1, "already published, but its GitHub Release could not be completed"),
    ],
)
def test_the_summary_reports_a_heal_only_run(tmp_path, release, code, outcome):
    returncode, text = _run_summary(
        tmp_path,
        SHOULD_BUILD="false",
        RECOVER="false",
        RESULTS=f"success skipped skipped success {release}",
        DEPLOY_STATUS="skipped",
        VERIFY_STATUS="success",
        RELEASE_RESULT=release,
        PUBLISH="true",
        HEAL="true",
        PKG_VERSION="2.10.2+xcaddy.1",
        BUILD_RESULT="skipped",
    )
    assert returncode == code
    assert outcome in text


def test_release_completeness_counts_only_a_published_release_with_all_assets(monkeypatch):
    import check_version as cv
    import github_release as gr

    manifest = _manifest()
    version = manifest["package_version"]
    names = [gr.asset_name(n) for n in gr.expected_debs(manifest, version)] + [gr.CHECKSUMS]

    def answer(returncode, stdout="", stderr=""):
        proc = subprocess.CompletedProcess([], returncode, stdout, stderr)
        monkeypatch.setattr(cv, "run", lambda *_a, **_k: proc)

    title = gr.release_title(manifest["caddy_version"])
    answer(0, json.dumps({"name": title, "draft": False, "assets": names}))
    assert cv.release_complete("o/r", version, manifest)
    answer(0, json.dumps({"name": f"xcaddy {version}", "draft": False, "assets": names}))
    assert not cv.release_complete("o/r", version, manifest)
    answer(0, json.dumps({"name": title, "draft": True, "assets": names}))
    assert not cv.release_complete("o/r", version, manifest)
    answer(0, json.dumps({"name": title, "draft": False, "assets": names[:2]}))
    assert not cv.release_complete("o/r", version, manifest)
    answer(1, stderr="gh: Not Found (HTTP 404)")
    assert not cv.release_complete("o/r", version, manifest)
    answer(1, stderr="gh: Bad credentials (HTTP 401)")
    with pytest.raises(ScriptError, match="cannot read"):
        cv.release_complete("o/r", version, manifest)
