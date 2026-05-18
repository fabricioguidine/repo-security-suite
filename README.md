# repo-security-suite

`rss` — one CLI, two scanners:

- `rss secrets` — scan local clones and remote GitHub repos for leaked API keys, tokens, and credentials (gitleaks + git-filter-repo). Originally [secrets-audit-toolkit](https://github.com/fabricioguidine/secrets-audit-toolkit) (merged into this repo).
- `rss deps` — scan lockfiles, manifests, install hooks, and lockfile history for known-compromised dependencies (Shai-Hulud, Chalk/Debug, Nx, Axios, etc.) via OSV + GHSA + curated IoC feeds. Originally [breach-radar](https://github.com/fabricioguidine/breach-radar) (merged into this repo).

## Quickstart

```powershell
# Requires Python 3.12+ and uv. PowerShell 7 (pwsh) for the secrets subcommand.
git clone https://github.com/fabricioguidine/repo-security-suite.git
cd repo-security-suite
uv sync

# Verify environment
uv run rss deps doctor

# --- Supply-chain scanning ---
$env:GITHUB_TOKEN = "ghp_..."        # optional; raises rate limit
uv run rss deps inventory            # list remote+local repos
uv run rss deps fetch-feeds          # refresh OSV / GHSA / Shai-Hulud
uv run rss deps scan --all           # scan every repo from inventory
uv run rss deps patch --dry-run      # emit .patch files for clean fixes

# --- Secret scanning ---
uv run rss secrets install           # downloads gitleaks + git-filter-repo
uv run rss secrets scan              # scan local clones under ~\Documents\repos
uv run rss secrets scan --remote     # also scan every repo accessible to $GITHUB_TOKEN
# After a real leak is found AND rotated at the provider:
uv run rss secrets purge --repo C:\path\to\repo --secret "leaked-value" --rotated --push
```

## What `rss secrets` scans for

Uses gitleaks' built-in ruleset (~150 patterns) covering AWS, GCP, Azure, GitHub PATs, OpenAI/Anthropic keys, Stripe, Twilio, Slack, SendGrid, JWTs, private keys, and many more.

- Custom rules and false-positive suppressions live in [`.gitleaks.toml`](.gitleaks.toml).
- Known-false-positive fingerprints are pinned in [`.gitleaksignore`](.gitleaksignore).
- See [`BASELINE.md`](BASELINE.md) for the 2026-05-17 baseline sweep (36 repos scanned, 0 real secrets).

Critical workflow if a real leak is found:

1. **Rotate the secret at the provider FIRST.** Bots scrape pushed secrets within minutes.
2. **Then** run `rss secrets purge ... --rotated` to rewrite git history with `git-filter-repo`.
3. **Force-push** (the purge command will prompt). Anyone who cloned the repo must re-clone.
4. Check the GitHub security log (`https://github.com/settings/security-log`) for unauthorized access during the exposure window.

## What `rss deps` scans for

- **Lockfiles first** (the truth): `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, `poetry.lock`, `uv.lock`, `Pipfile.lock`, `Cargo.lock`, `go.sum`.
- **Manifests** (fallback when no lockfile): `package.json`, `requirements*.txt`, `pyproject.toml`, `Pipfile`, `Cargo.toml`, `go.mod`, `pom.xml`, `build.gradle*`, `Gemfile`, `composer.json`, `*.csproj`, `Dockerfile`, GitHub Actions workflows.
- **Install hooks**: suspicious `preinstall`/`postinstall` in `package.json`, `setup.py` `cmdclass`, `pyproject` build hooks, Cargo `build.rs`, custom registries in `.npmrc`/`pip.conf`.
- **Lockfile history**: silent version-pin bumps in recent commits + typosquat heuristic on newly added deps.
- **IoCs**: known-bad SHA256, suspicious domains, and `package@version` pairs from active campaign feeds.

Stacks are re-detected every run.

### Threat feeds

| Feed | TTL |
|---|---|
| OSV.dev API | live |
| OSV `MAL-` malicious packages | 1h |
| GHSA REST (ETag-conditional) | 6h |
| Shai-Hulud IoC list (Cobenian/shai-hulud-detect) | 6h |
| Vendor RSS (Socket / Snyk / AWS) | 24h, links only |

`--max-feed-age 24h` exits with code 2 if feeds are stale. `--offline` bypasses freshness.

### Patching guardrails (`rss deps patch`)

- **Dry-run by default**, `--apply` opt-in.
- `--apply` creates a local branch `rss-deps/patch-YYYYMMDD-<repo>`; **never pushes**, **never touches default branch**.
- Post-apply verifier re-runs scanners on the patched tree; if any new finding appears, the patch commit is reverted.
- pnpm workspaces, yarn berry PnP, and lockless projects emit `manual_review` rather than risking corrupt lockfiles.

## Commands

```
rss --version
rss --help

rss deps doctor                              # environment check
rss deps inventory [--skip-remote]           # list remote+local repos
rss deps fetch-feeds [--force]               # refresh threat feeds
rss deps scan [--repo <name>] [--all]        # scan + correlate
              [--ecosystem npm,pypi,...]
              [--offline] [--skip-osv]
rss deps report [--last|--date <ts>]         # rerender a previous run
rss deps patch  [--dry-run|--apply]          # produce / apply patches
                [--strategy clean-only|allow-range-widening]

rss secrets install                          # install gitleaks + git-filter-repo
rss secrets scan [--remote] [--owned-only]   # gitleaks scan
                 [--local-root <path>]
rss secrets purge --repo <path> --secret <s> # redact secret from git history
                  --rotated [--push]
```

## Layout

```
src/repo_security_suite/
  cli.py                       # mounts rss deps + rss secrets
  commands/
    deps/                      # supply-chain scanning subapp (ex-breach-radar)
      doctor.py
      fetch_feeds.py
      inventory.py
      scan.py
      patch.py
      report.py
    secrets/                   # secret-leak scanning subapp (ex-secrets-audit-toolkit)
      install.py               # wraps scripts/install-tools.ps1
      scan.py                  # wraps scripts/secret-scan.ps1
      purge.py                 # wraps scripts/secret-purge.ps1
  engine/ feeds/ inventory/ normalize/ patch/ report/ scanners/ stacks/ state/
scripts/
  install-tools.ps1
  secret-scan.ps1
  secret-purge.ps1
.gitleaks.toml
.gitleaksignore
BASELINE.md
tests/                         # pytest + vcrpy + hypothesis
.github/workflows/
  ci.yml
  scheduled-deps-scan.yml      # weekly rss deps scan
  scheduled-secrets-scan.yml   # weekly gitleaks sweep
```

## Development

```powershell
uv sync
uv run ruff check .
uv run ruff format --check .
uv run mypy src
uv run pytest --cov
uv run pre-commit install
```

## History

This repo is the merge of two predecessors. Their commit history is preserved via
`git subtree add`:

- [`breach-radar`](https://github.com/fabricioguidine/breach-radar) → `rss deps`
- [`secrets-audit-toolkit`](https://github.com/fabricioguidine/secrets-audit-toolkit) → `rss secrets`

`git log --follow <file>` continues to work across the merge boundary.

## License

MIT (c) 2026 fabricioguidine
