# .github

## Purpose
CI/CD for `xcaddy`: `workflows/01-ci.yml` (PR gate, no secrets), `02-check-updates.yml` (daily check, dispatches build), `03-build.yml` (check, build, scan, sign, publish),
`04-security.yml` (weekly read-only rescan), Renovate policy and the actionlint runner-label list.

## Rules
- Every third-party action is pinned to a full commit SHA with a version comment; verify new SHAs with `gh api repos/<owner>/<repo>/commits/<sha>`.
- Publishing and secrets only in the signing jobs `sign-and-publish` and `confirm-published` (environment `apt-publish`, `main` only) and the `github-release` job (`contents: write`; after `sign-and-publish` or `recover-stage`, which alone holds `actions: read`; `RELEASE_TOKEN` or `github.token`, `main` only); never `pull_request_target`.
- No `continue-on-error`, no Trivy ignore file, no weakened gate to get green. Exceptions need the user's agreement.
- Script logic is Python (standard library) in `scripts/`; Bash only in `packaging/` maintainer scripts and one-line workflow calls.
- Versions of Go, xcaddy and Trivy live in `scripts/toolchain.py` (Renovate regex manager); module pins in `config/modules.txt`.
- Agents do not push, tag or publish; the user does.

## Checks
`ruff check . && ruff format --check . && pytest -q`; `shellcheck -s sh packaging/postinst packaging/prerm packaging/postrm`; `actionlint -config-file .github/actionlint.yaml`.
- `03-build.yml` runs `01-ci.yml` as `ci-gate` (reusable, probe build skipped) before `build`; unchanged and recovery runs skip it.
- Run steps use `defaults.run.shell: bash` (pipefail); validate command substitutions before writing `$GITHUB_OUTPUT`.
- `github-release` uses no environment (`RELEASE_TOKEN` is a repository secret) and goes through `scripts/github_release.py` (draft, verify assets, publish; a complete release is never touched).
- A non-force dispatch can replace a still-waiting `force_build` run (one pending run per concurrency group); dispatch it again.
- `notify-failure` jobs open or update one issue per failing workflow (`issues: write` only there).
- zizmor reports `unpinned-tools` for the `setup-trivy` steps because the version comes from `scripts/toolchain.py`; no zizmor gate exists until the user agrees to that exception.
