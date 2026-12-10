<p align="center">
  <img src=".github/static/logo-dark.svg" alt="Caddy logo" width="300">
</p>

<h1 align="center">xcaddy</h1>

<p align="center">
  <a href="https://github.com/Gill-Bates/xcaddy/actions/workflows/02-check-updates.yml"><img src="https://github.com/Gill-Bates/xcaddy/actions/workflows/02-check-updates.yml/badge.svg" alt="Check Updates"></a>
  <a href="https://github.com/Gill-Bates/xcaddy/actions/workflows/03-build.yml"><img src="https://github.com/Gill-Bates/xcaddy/actions/workflows/03-build.yml/badge.svg" alt="Build"></a>
</p>

Daily-checked, module-extended Caddy as the Debian package `xcaddy`, built with xcaddy on
GitHub-hosted runners and served from a GPG-signed APT repository on GitHub Pages:
`https://gill-bates.github.io/xcaddy/`.

## Install (Debian, Ubuntu)

```bash
sudo install -d -m 0755 /etc/apt/keyrings
sudo curl -fsSL https://gill-bates.github.io/xcaddy/gpg.key -o /etc/apt/keyrings/xcaddy.asc
sudo tee /etc/apt/sources.list.d/xcaddy.sources >/dev/null <<'SRC'
Types: deb
URIs: https://gill-bates.github.io/xcaddy
Suites: stable
Components: main
Signed-By: /etc/apt/keyrings/xcaddy.asc
SRC
sudo apt update && sudo apt install xcaddy
```

Upgrade with `sudo apt update && sudo apt upgrade`. The package replaces the official `caddy` package and keeps its paths
(`/usr/bin/caddy`, `caddy.service`, `/etc/caddy/Caddyfile`, `/var/lib/caddy`). `apt remove` keeps configuration and data;
`apt purge` deletes them, **including TLS certificates and ACME account keys**.

## Modules

`config/modules.txt` lists one module per line (`github.com/owner/repo[/vN][@version]`, `@version` is `vX.Y.Z` or a 40-character
commit). Every entry must be in the official [Caddy module registry](https://caddyserver.com/docs/modules). After editing, run
`python3 scripts/modules.py validate` and `python3 scripts/lock.py update`; builds use only `config/modules.lock`. A trailing `# text` on an entry is its purpose in the table below and in the release notes.

<!-- modules-table:start (python3 scripts/release_notes.py readme-table --out FILE) -->
| Module | Adds | Version | Caddy module IDs |
| --- | --- | --- | --- |
| [`github.com/hslatman/caddy-crowdsec-bouncer`](https://github.com/hslatman/caddy-crowdsec-bouncer) | Blocks requests from IPs that CrowdSec flags; optional AppSec handler | `v0.15.0` | `admin.api.crowdsec`, `crowdsec`, `http.handlers.appsec`, `http.handlers.crowdsec`, `layer4.matchers.crowdsec` |
| [`github.com/mholt/caddy-ratelimit`](https://github.com/mholt/caddy-ratelimit) | Rate limiting for HTTP handlers | `v0.1.0` | `http.handlers.rate_limit` |
| [`github.com/ueffel/caddy-brotli`](https://github.com/ueffel/caddy-brotli) | Brotli response compression | `v1.7.0` | `http.encoders.br` |
<!-- modules-table:end -->

## How it works

- `02-check-updates.yml` runs daily at 04:23 UTC and dispatches `03-build.yml` only when the latest stable Caddy release,
  the build inputs or an unconfirmed publication call for a build.
- `03-build.yml` builds, tests, scans and signs the packages, publishes them to GitHub Pages, verifies the public result and
  then creates the GitHub Release `v<version>+xcaddy.<revision>`. It runs on that dispatch, on pushes to `main` that touch
  `config/`, `scripts/`, `packaging/`, `apt/` or the workflow, and manually. It publishes from `main` only.
- Idempotent: every run first compares the published state with the latest Caddy release and the build inputs. An unchanged
  run builds, uploads and releases nothing, and runs are serialized, so a queued run decides on what the previous one published.
- Exception: `workflow_dispatch` with `force_build` deliberately publishes the next revision.
- `01-ci.yml` checks pull requests; `04-security.yml` rescans the published packages weekly.

Pipeline details and conventions: [.github/AGENTS.md](.github/AGENTS.md).

## Repository setup

1. Settings, Pages: Source "GitHub Actions".
2. Settings, Actions, General: workflow permissions "Read repository contents" (jobs raise it themselves).
3. Environments `apt-publish` (holds the signing secrets), `github-pages` and `github-release` (holds `RELEASE_TOKEN`, see 6); restrict all three to `main`.
4. Branch protection on `main`: no force pushes. Do not protect the `apt-repo` branch against the workflow token.
5. Secrets in `apt-publish`: `APT_GPG_PRIVATE_KEY`, `APT_GPG_PASSPHRASE`. Repository variable `APT_GPG_KEY_ID`: the full 40-hex
   primary fingerprint, required before the first release; every workflow trusts only that signer.
6. Optional secret `RELEASE_TOKEN` (environment `github-release`): a fine-grained token with `contents: write` and `workflows: write` (classic: `repo` and
   `workflow`). `github-release` uses it, else `GITHUB_TOKEN`, which GitHub can reject (403) when the tagged commit changes
   workflow files.

Create the signing key once:

```bash
export GNUPGHOME="$(mktemp -d)"
gpg --quick-generate-key "xcaddy APT <apt@example.invalid>" ed25519 sign 5y   # asks for a passphrase
gpg --list-secret-keys --with-colons | awk -F: '/^fpr/ {print $10; exit}'      # fingerprint
gpg --armor --export-secret-keys "<fingerprint>" | gh secret set APT_GPG_PRIVATE_KEY --env apt-publish
gh secret set APT_GPG_PASSPHRASE --env apt-publish
rm -rf "$GNUPGHOME"
```

Set the fingerprint as `APT_GPG_KEY_ID` **before the first release** (bootstrap: it is read from your own local key,
never from the published `gpg.key`); every workflow, including the weekly rescan, fails without it and trusts only
manifests and indexes signed by exactly that key.