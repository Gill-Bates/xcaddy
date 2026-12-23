#!/usr/bin/env python3
#
# scripts/toolchain.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
#

"""Pinned toolchain versions; the workflows read them via main()."""

XCADDY_VERSION = "v0.4.7"
GO_VERSION = "1.27.5"

BUILD_FLAGS = "GOOS=linux CGO_ENABLED=0"
# Mirrors Caddy PR #8368 until the dependency update reaches a stable Caddy release.
# x/net is unversioned because the selected version varies. Drop once Caddy requires v0.64.0.
BUILD_REPLACEMENTS = (
    "github.com/smallstep/certificates@v0.30.2=github.com/smallstep/certificates@v0.30.3-0.20261105213751-6d5a251fbe01",
    "go.step.sm/crypto@v0.92.0=go.step.sm/crypto@v0.92.1",
    "golang.org/x/net=golang.org/x/net@v0.64.0",
    "github.com/klauspost/compress@v1.20.1=github.com/klauspost/compress@v1.20.2",
)


def main() -> int:
    for key in ("XCADDY_VERSION", "GO_VERSION"):
        print(f"{key}={globals()[key]}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
