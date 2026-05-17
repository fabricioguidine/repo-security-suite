# secrets-audit-toolkit

Personal secret-scanning toolkit. Scans every GitHub repo you have access to (or just local clones) for leaked API keys, tokens, and credentials — including full git history. Built around [gitleaks](https://github.com/gitleaks/gitleaks) and [git-filter-repo](https://github.com/newren/git-filter-repo).

## Quick start

```powershell
# One-time setup (downloads gitleaks, installs git-filter-repo)
.\scripts\install-tools.ps1

# Scan all local clones under C:\Users\<you>\Documents\repos
.\scripts\scan.ps1

# Scan every GitHub repo accessible to your PAT (clones each to .\.cache\)
$env:GITHUB_TOKEN = "ghp_yourTokenHere"
.\scripts\scan.ps1 -Remote

# Purge a confirmed-leaked secret from a repo's history
# (ONLY AFTER you have rotated the secret at the provider!)
.\scripts\purge.ps1 -Repo C:\path\to\repo -Secret "leaked-value-here"
```

## What this scans for

Uses gitleaks' built-in ruleset (~150 patterns) covering AWS, GCP, Azure, GitHub PATs, OpenAI/Anthropic keys, Stripe, Twilio, Slack, SendGrid, JWTs, private keys, and many more.

Custom rules and false-positive suppressions live in [`.gitleaks.toml`](.gitleaks.toml). Known-false-positive fingerprints are pinned in [`.gitleaksignore`](.gitleaksignore).

## Critical workflow if a real leak is found

1. **Rotate the secret at the provider FIRST.** Revoke the key in AWS/OpenAI/GitHub/etc. before anything else. Removing the file does nothing — bots scrape pushed secrets within minutes.
2. **Then** run `purge.ps1` to rewrite git history with `git-filter-repo`.
3. **Force-push** (`scripts/purge.ps1` will prompt before doing this). Anyone who cloned the repo will need to re-clone.
4. Check the GitHub security log (`https://github.com/settings/security-log`) for unauthorized access during the exposure window.

## Files

- `.gitleaks.toml` — gitleaks config: extends default rules, adds project-specific allowlists.
- `.gitleaksignore` — pinned fingerprints of confirmed false positives.
- `scripts/install-tools.ps1` — downloads gitleaks binary, installs git-filter-repo via pip.
- `scripts/scan.ps1` — runs gitleaks against local repos and/or remote repos via GitHub API.
- `scripts/purge.ps1` — wraps `git-filter-repo --replace-text` to redact a secret across all history.
- `.github/workflows/audit.yml` — optional weekly scheduled scan on a repo where this toolkit is checked out.

## Baseline scan (2026-05-17)

Initial sweep of all 36 accessible repos for fabricioguidine: **0 real secrets found**. 141 findings, all confirmed false positives — see `BASELINE.md`.
