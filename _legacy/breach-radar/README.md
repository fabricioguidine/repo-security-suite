# breach-radar

Supply-chain compromise scanner + safe patcher for your local and remote repos.

Sibling to [`secrets-audit-toolkit`](https://github.com/fabricioguidine/secrets-audit-toolkit): that one finds leaked secrets, this one finds backdoored / compromised dependencies and known-malicious package versions (Shai-Hulud, Chalk/Debug, Nx, Axios, @bitwarden/cli, TanStack, SAP CAP-JS, and whatever lands next week).

## Quickstart

```powershell
# Requires Python 3.12+ and uv
git clone https://github.com/fabricioguidine/breach-radar.git
cd breach-radar
uv sync

# 1. Verify environment
uv run breach-radar doctor

# 2. List your repos (remote via GitHub API + local under ~\Documents\repos)
$env:GITHUB_TOKEN = "ghp_..."   # optional; raises rate limit
uv run breach-radar inventory

# 3. Pull threat feeds (OSV, GHSA, malicious packages, Shai-Hulud IoCs)
uv run breach-radar fetch-feeds

# 4. Scan everything
uv run breach-radar scan --all

# 5. Review what could be auto-fixed (dry-run; emits .patch files)
uv run breach-radar patch --dry-run --all
```

## What it scans

- **Lockfiles first** (the truth): `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, `poetry.lock`, `uv.lock`, `Pipfile.lock`, `Cargo.lock`, `go.sum`.
- **Manifests** (fallback when no lockfile): `package.json`, `requirements*.txt`, `pyproject.toml`, `Pipfile`, `Cargo.toml`, `go.mod`, `pom.xml`, `build.gradle*`, `Gemfile`, `composer.json`, `*.csproj`, `Dockerfile`, GitHub Actions workflows.
- **Install hooks**: suspicious `preinstall`/`postinstall` in `package.json`, `setup.py` `cmdclass`, `pyproject` build hooks, Cargo `build.rs`, custom registries in `.npmrc`/`pip.conf`.
- **Lockfile history**: silent version-pin bumps in recent commits + typosquat heuristic on newly added deps.
- **IoCs**: known-bad SHA256, suspicious domains, and `package@version` pairs from active campaign feeds.

Stacks are re-detected every run — add a new language and the next scan picks it up.

## Threat feeds

| Feed | TTL |
|---|---|
| OSV.dev API | live |
| OSV `MAL-` malicious packages | 1h |
| GHSA REST (ETag-conditional) | 6h |
| Shai-Hulud IoC list (Cobenian/shai-hulud-detect) | 6h |
| Vendor RSS (Socket / Snyk / AWS) | 24h, links only |

`--max-feed-age 24h` exits with code 2 if feeds are stale. `--offline` bypasses freshness.

## Patching guardrails

- **Dry-run by default**, `--apply` opt-in.
- `--apply` creates a local branch `breach-radar/patch-YYYYMMDD-<repo>`; **never pushes**, **never touches default branch**.
- Post-apply verifier re-runs scanners on the patched tree; if any new finding appears, the patch commit is reverted.
- pnpm workspaces, yarn berry PnP, and lockless projects emit `manual_review` rather than risking corrupt lockfiles.

## Commands

```
breach-radar doctor                              # environment check
breach-radar inventory                           # list remote+local repos
breach-radar fetch-feeds [--force]               # refresh threat feeds
breach-radar scan [--repo <name>] [--all]        # scan + correlate
                  [--ecosystem npm,pypi,...]
                  [--offline] [--max-feed-age 24h]
breach-radar report [--last|--date <ts>]         # rerender a previous run
breach-radar patch  [--dry-run|--apply]          # produce / apply patches
                    [--strategy clean-only|allow-range-widening]
```

## Files

```
bin/                  # osv-scanner binary (auto-downloaded; gitignored)
.cache/               # cloned remotes + sqlite state (gitignored)
reports/              # reports/<yyyy-MM-dd_HHmmss>/<repo>.{md,json,patch} (gitignored)
src/breach_radar/     # the package
tests/                # pytest + vcrpy + hypothesis
.github/workflows/    # ci.yml + scheduled-scan.yml
```

## Development

```powershell
uv sync
uv run ruff check .
uv run mypy src
uv run pytest --cov
uv run pre-commit install
```

## License

MIT © 2026 fabricioguidine
