# Architecture

`repo-security-suite` ships one CLI, `rss`, that mounts two independent Typer
subapps over a shared configuration and normalization layer:

- `rss secrets` — leaked-credential scanning (ex-`secrets-audit-toolkit`).
- `rss deps` — supply-chain compromise scanning (ex-`breach-radar`).

Both run on Linux, macOS, and Windows (Python 3.11–3.13). All external tools are
discovered through `PATH` (`shutil.which`) and invoked with argument lists; all
filesystem work goes through `pathlib`; all text I/O is `encoding="utf-8"`.

## Top-level flow

```
rss <subapp> <command>
        │
        ▼
cli.py  ──mounts──►  commands/deps/*      commands/secrets/*
        │                  │                       │
        ▼                  ▼                       ▼
   logging_.py        engine/pipeline          scanners/secret_patterns
   config.py          + scanners/*             (native)  ── or ──► scripts/*.ps1 + gitleaks
                      + feeds/*                                    (when present)
                      + normalize/finding
                      + report/markdown
                      + state/db
```

## Configuration (`config.py`)

`Settings` is a `pydantic-settings` model. Environment overrides use the `RSS_`
prefix (e.g. `RSS_PROJECT_ROOT`, `RSS_LOCAL_ROOTS`); an optional TOML config is
read from the platform config dir (`platformdirs.user_config_dir`) or
`~/.config/repo-security-suite/config.toml`. Derived paths (`cache_dir`,
`reports_dir`, `bin_dir`, `clones_dir`, `state_db_path`) hang off `project_root`
and can be redirected via `*_override` fields — this is how tests isolate runs
into a `tmp_path`.

`_default_local_roots()` probes common repo locations under `Path.home()`
(`Documents/repos`, `source/repos`, `repos`, `projects`, `dev`) so the default
local-scan target is correct on every OS.

## `rss secrets` — secret scanning

Two interchangeable backends, selected in `commands/secrets/scan.py`:

1. **gitleaks** (preferred): if PowerShell (`pwsh`/`powershell`) *and* a gitleaks
   binary (`bin/gitleaks[.exe]` or on `PATH`) are both available, `scan.py`
   shells out to `scripts/secret-scan.ps1`, which runs gitleaks over each local
   clone (and, with `--remote`, over freshly cloned remote repos). Full git
   history, gitleaks' ~150-rule ruleset, `.gitleaks.toml` allowlists.
2. **native** (portable default, or forced with `--native`): when gitleaks is
   absent, `scanners/secret_patterns.py:scan_path()` walks the working tree and
   applies a curated set of high-confidence regexes (AWS access/secret keys,
   GitHub PATs, PEM private keys, Slack/Stripe/Google keys, and high-entropy
   `key = "..."` assignments). It honors a placeholder allowlist mirroring
   `.gitleaks.toml`, redacts every matched value, and writes a stable JSON report
   (`reports/secrets-<root>.json`) with `{root, files_scanned, total, findings}`.

`rss secrets purge` wraps `scripts/secret-purge.ps1` (git-filter-repo); it refuses
to run without `--rotated` and never pushes unless `--push` is passed.

## `rss deps` — supply-chain scanning

`engine/pipeline.py` orchestrates the scan: for each repo from the inventory it
detects the stack (`stacks/detect.py`), then runs the registered scanners:

- `scanners/known_bad.py` — matches manifest/lockfile `package@version` pairs
  against the curated malicious-package feed.
- `scanners/install_hooks.py` — flags suspicious `pre/postinstall`, build hooks,
  custom registries.
- `scanners/ioc.py` — matches known-bad SHA256s, domains, and IoC pairs.
- `scanners/osv_scanner.py` — wraps Google's `osv-scanner` binary, auto-detecting
  the right release asset per `sys.platform` + CPU arch and `chmod +x`-ing it on
  POSIX. Disabled with `--skip-osv`.

Feeds (`feeds/*`) fetch and cache OSV malicious-package data, GHSA, and the
Shai-Hulud IoC list into the SQLite state DB (`state/db.py`) with per-feed TTLs.

Findings are normalized to a single `normalize/finding.Finding` model (stable
content-hash `id`, severity, category, advisory IDs, fix status). `report/markdown.py`
renders per-repo and summary Markdown; raw findings are also persisted as JSON
under `reports/<timestamp>/`.

`rss deps patch` (`patch/*`) is dry-run by default. `--apply` is gated and, when
enabled, only writes clean lockfile bumps on a dedicated branch — it never pushes
and never touches the default branch.

## Inventory (`inventory/*`)

`orchestrator.py` merges remote repos (GitHub REST via `httpx`, `inventory/github.py`)
with local clones discovered by walking `local_roots` (`inventory/local.py`, which
reads the last-commit timestamp via `git`). Results are cached to
`inventory.json`. `--skip-remote` makes the whole pipeline offline.

## Testing

`tests/unit/*` cover parsers, scanners, normalization, and the state DB.
`tests/integration/*` are end-to-end: `tests/fixtures/malicious_repos.py` builds
synthetic repos in `tmp_path` (axios compromise, install-hook, IoC domain, clean,
and a **dummy-secret** tree), and the tests run the real scanners — both the
public APIs and the `rss` CLI via `CliRunner`/subprocess — asserting detections,
clean-repo zero-findings, and report formats. Hermetic (no network), OS-agnostic.
