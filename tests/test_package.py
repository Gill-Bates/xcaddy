#!/usr/bin/env python3
#
# tests/test_package.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
#

import json
import shutil

import pytest

from common import ScriptError, elf_arch, repo_root, run, sha256_file
from package import build_package, validate_deb


def write_manifest(path, binary, arch="amd64", version="2.11.9"):
    path.write_text(
        json.dumps(
            {"caddy_version": version, "architecture": arch, "binary_sha256": sha256_file(binary)}
        )
    )


pytestmark = pytest.mark.skipif(shutil.which("dpkg-deb") is None, reason="dpkg-deb not installed")


def test_elf_arch_reads_header(fake_elf):
    assert elf_arch(fake_elf("amd64")) == "amd64"
    assert elf_arch(fake_elf("arm64", "other")) == "arm64"


def test_elf_arch_rejects_non_elf(tmp_path):
    path = tmp_path / "x"
    path.write_text("not elf")
    with pytest.raises(ScriptError):
        elf_arch(path)


@pytest.mark.parametrize("arch", ["amd64", "arm64"])
def test_package_uses_standard_caddy_paths(arch, fake_elf, tmp_path):
    binary = fake_elf(arch)
    manifest = tmp_path / "m.json"
    write_manifest(manifest, binary, arch)
    deb = build_package("2.11.9+xcaddy.2", arch, binary, manifest, tmp_path / "out")
    assert deb.name == f"xcaddy_2.11.9+xcaddy.2_{arch}.deb"
    names = run(["dpkg-deb", "--contents", deb]).stdout
    assert "./usr/bin/caddy\n" in names
    assert "./usr/lib/systemd/system/caddy.service" in names
    assert "./etc/caddy/Caddyfile" in names
    fields = run(["dpkg-deb", "--field", deb]).stdout
    assert "Package: xcaddy" in fields
    assert "Provides: caddy" in fields
    assert "Conflicts: caddy" in fields
    assert "Replaces: caddy" in fields
    unpacked = tmp_path / "unpacked"
    run(["dpkg-deb", "--extract", deb, unpacked])
    service = (unpacked / "usr/lib/systemd/system/caddy.service").read_text()
    assert "User=caddy" in service
    assert "Group=caddy" in service
    assert "ProtectSystem=full" in service
    assert "ProtectHome" not in service
    assert "XDG_DATA_HOME" not in service
    caddyfile = (unpacked / "etc/caddy/Caddyfile").read_text()
    assert ":80 {" in caddyfile
    assert "2020" not in caddyfile


def test_wrong_architecture_is_rejected(fake_elf, tmp_path):
    binary = fake_elf("amd64")
    manifest = tmp_path / "m.json"
    write_manifest(manifest, binary, "amd64")
    with pytest.raises(ScriptError, match="arm64"):
        build_package("2.11.9+xcaddy.1", "arm64", binary, manifest, tmp_path / "o")


def test_validation_detects_wrong_version(fake_elf, tmp_path):
    binary = fake_elf("amd64")
    manifest = tmp_path / "m.json"
    write_manifest(manifest, binary, "amd64")
    deb = build_package("2.11.9+xcaddy.1", "amd64", binary, manifest, tmp_path / "o")
    with pytest.raises(ScriptError, match="Version"):
        validate_deb(deb, "amd64", "2.11.9+xcaddy.2")


def test_maintainer_scripts_exist():
    for name in ("postinst", "prerm", "postrm"):
        assert (repo_root() / "packaging" / name).is_file()


def test_the_same_inputs_build_byte_identical_packages(tmp_path, fake_elf):
    import time

    binary = fake_elf("amd64")
    manifest = tmp_path / "m.json"
    write_manifest(manifest, binary, "amd64")
    first = build_package("2.11.9+xcaddy.1", "amd64", binary, manifest, tmp_path / "a")
    time.sleep(1.1)
    second = build_package("2.11.9+xcaddy.1", "amd64", binary, manifest, tmp_path / "b")
    assert first.read_bytes() == second.read_bytes()


@pytest.mark.parametrize(
    "extra",
    [
        "usr/bin/caddy-helper",
        "etc/caddy-malicious/config",
        "usr/lib/systemd/system/caddy.service.d/override.conf",
    ],
)
def test_validation_rejects_paths_that_only_share_a_name_prefix(extra, fake_elf, tmp_path):
    binary = fake_elf("amd64")
    manifest = tmp_path / "m.json"
    write_manifest(manifest, binary, "amd64")
    deb = build_package("2.11.9+xcaddy.1", "amd64", binary, manifest, tmp_path / "o")
    tree = tmp_path / "tree"
    run(["dpkg-deb", "--raw-extract", deb, tree])
    (tree / extra).parent.mkdir(parents=True, exist_ok=True)
    (tree / extra).write_text("x")
    tampered = tmp_path / "tampered.deb"
    run(["dpkg-deb", "--root-owner-group", "--build", tree, tampered])
    with pytest.raises(ScriptError, match="unexpected path"):
        validate_deb(tampered, "amd64", "2.11.9+xcaddy.1")


def test_a_manifest_of_another_build_is_refused(fake_elf, tmp_path):
    binary = fake_elf("amd64")
    other = fake_elf("amd64", "other-build")
    other.write_bytes(other.read_bytes() + b"x")
    manifest = tmp_path / "m.json"
    write_manifest(manifest, other)
    with pytest.raises(ScriptError, match="binary_sha256"):
        build_package("2.11.9+xcaddy.1", "amd64", binary, manifest, tmp_path / "o")
    write_manifest(manifest, binary, version="2.11.8")
    with pytest.raises(ScriptError, match="caddy_version"):
        build_package("2.11.9+xcaddy.1", "amd64", binary, manifest, tmp_path / "o")


def test_validation_rejects_a_package_whose_manifest_does_not_match_its_binary(fake_elf, tmp_path):
    binary = fake_elf("amd64")
    manifest = tmp_path / "m.json"
    write_manifest(manifest, binary)
    deb = build_package("2.11.9+xcaddy.1", "amd64", binary, manifest, tmp_path / "o")
    tree = tmp_path / "tree"
    run(["dpkg-deb", "--raw-extract", deb, tree])
    (tree / "usr/bin/caddy").write_bytes((tree / "usr/bin/caddy").read_bytes() + b"x")
    tampered = tmp_path / "tampered.deb"
    run(["dpkg-deb", "--root-owner-group", "--build", tree, tampered])
    with pytest.raises(ScriptError, match="binary_sha256"):
        validate_deb(tampered, "amd64", "2.11.9+xcaddy.1")
