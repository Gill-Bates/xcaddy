# .github

## Purpose
CI/CD for `xcaddy`: `workflows/01-ci.yml` (pushes to main and PRs, no secrets), `02-check-updates.yml` (daily check, dispatches build), `03-build.yml` (check, build, scan, sign, publish)
and the actionlint runner-label list.

## Rules
- Every third-party action is pinned to a full commit SHA with a version comment; verify new SHAs with `gh api repos/<owner>/<repo>/commits/<sha>`.
- Signing secrets and repository writes only in `sign-and-publish` and `confirm-published` (environment `apt-publish`, `main` only); the one other write scope is `contents: write` on `github-release` (default token, no environment, no extra secret); Pages deployment only in `deploy-pages` and `deploy-status` (environment `github-pages`). `recover-stage` alone holds `actions: read` to recover `release-bundle`; never `pull_request_target`.
- The `apt-repo` branch and run artifacts are untrusted: `publish.py verify-repo` runs before the state is used, `gh attestation verify` before the key import.
- A publish that adds packages removes the legacy `caddy-custom` from the index (`LEGACY_PACKAGE`). It stays in `ALLOWED_PACKAGES` while by-hash indexes on `apt-repo` still name it, because `verify-repo` checks those too.
- No `continue-on-error`, no weakened gate to get green. Exceptions need the user's agreement. The versioned `.trivyignore` stays empty (a test asserts it) and is passed to every Trivy scan.
- Agreed exception: unfixed vulnerabilities in the `.deb` scans do not block (`trivy_gate.py` evaluates `FixedVersion`; the full report and the gate summary list them). CRITICAL/HIGH with a fix, secrets and misconfigurations stay blocking.
- Script logic is Python (standard library) in `scripts/`; Bash only in `packaging/` maintainer scripts and one-line workflow calls.
- Versions of Go and xcaddy live in `scripts/toolchain.py` ; module pins in `config/modules.txt`.
- Agents do not push, tag or publish; the user does.

## Checks
`ruff check . && ruff format --check . && pytest -q`; `shellcheck -s sh packaging/postinst packaging/prerm packaging/postrm`; `actionlint -config-file .github/actionlint.yaml`.
- `03-build.yml` runs `01-ci.yml` as `ci-gate` (reusable, probe build skipped) before `build`; unchanged and recovery runs skip it.
- Run steps use `defaults.run.shell: bash` (pipefail); validate command substitutions before writing `$GITHUB_OUTPUT`.
- Publish through APT on GitHub Pages; keep `release-bundle` for APT recovery. `github-release` runs after `verify-status` and mirrors each published package version 1:1 as a GitHub Release (tag `v<package_version>`, the two signed `.deb` files plus `SHA256SUMS`, checked against the signed manifest). `scripts/github_release.py` is idempotent: draft first, an existing matching release is skipped, a leftover draft is completed, a published release with different assets fails the job; after the draft is created the release is addressed by id only (the list endpoint lags), assets go up through the id-based uploads endpoint; re-run the failed job to retry. An unchanged publishing run (also the daily one) whose published version lacks a complete published GitHub Release runs only `github-release` (`check-version` output `heal_release`, `verify-status` still confirms PUBLISHED). Only the newest version is marked latest. Test runs and unchanged runs create none. The summary requires the verified public PUBLISHED status.
- A non-force dispatch can replace a still-waiting `force_build` run (one pending run per concurrency group); dispatch it again.
- zizmor is a blocking gate in `01-ci.yml`. The user agreed to inline `# zizmor: ignore[unpinned-tools]` on the three `setup-trivy` steps, which deliberately use `version: 'latest'`; no other zizmor exception.
- `03-build.yml` has no `push` trigger; it starts only by `workflow_dispatch`. A test pins the trigger set.
- Seven `# zizmor: ignore[self-repository]` comments sit on the `uses: ./...` lines because the pinned actionlint rejects `$/` (rhysd/actionlint#711, #780). Remove them once the pinned actionlint supports `$/`, then switch the lines to the `$/` syntax.
- `03-build.yml` publishes only when `override_release` is true (output `publish` of `check-version`, gating `sign-and-publish` and `recover-stage`; the later jobs follow through `needs`). A test run forces the build decision, uses its own concurrency group and writes no state; recovery cannot pick it up because only a published run records `source_run_id` in the signed staged manifest.
