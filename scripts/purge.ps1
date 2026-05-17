#requires -Version 5.1
<#
.SYNOPSIS
  Purge a confirmed-leaked secret from a repo's entire git history.

.DESCRIPTION
  Wraps git-filter-repo --replace-text to redact $Secret across every commit
  in $Repo. WARNING: this rewrites history. After running, you must force-push,
  and every collaborator must re-clone.

  This script REFUSES to run unless you pass -SecretRotated, because removing
  a secret from history without rotating it at the provider is theatre — bots
  scrape pushed secrets within minutes.

.PARAMETER Repo
  Path to the local clone of the repo to clean. Must be a full clone (not
  shallow), otherwise filter-repo can't rewrite all refs.

.PARAMETER Secret
  The exact literal string to redact from history. Will be replaced with
  ***REMOVED***.

.PARAMETER SecretRotated
  Required confirmation that you have already rotated the secret at the
  provider (revoked the AWS key, regenerated the OpenAI token, etc.).

.PARAMETER Push
  After rewriting, force-push every ref to origin. Prompts before pushing.

.EXAMPLE
  .\scripts\purge.ps1 -Repo C:\path\to\repo -Secret 'sk-abc123' -SecretRotated -Push
#>

[CmdletBinding()]
param(
  [Parameter(Mandatory)] [string]$Repo,
  [Parameter(Mandatory)] [string]$Secret,
  [Parameter(Mandatory)] [switch]$SecretRotated,
  [switch]$Push
)

$ErrorActionPreference = 'Stop'

if (-not (Test-Path (Join-Path $Repo '.git'))) {
  throw "$Repo is not a git repo."
}
if (-not (Get-Command git-filter-repo -ErrorAction SilentlyContinue)) {
  throw 'git-filter-repo not on PATH. Run .\scripts\install-tools.ps1 first.'
}
if (-not $SecretRotated) {
  throw 'Refusing to run without -SecretRotated. Revoke the key at the provider first.'
}

Push-Location $Repo
try {
  # Sanity: refuse if working tree is dirty.
  $status = git status --porcelain
  if ($status) {
    throw "Working tree is not clean. Commit or stash before rewriting history."
  }

  # filter-repo expects a literal-pattern file with the substitution rule.
  $rules = New-TemporaryFile
  Set-Content -Path $rules -Value "${Secret}==>***REMOVED***" -NoNewline
  Write-Host "Rewriting history in $Repo to redact secret..." -ForegroundColor Cyan
  git filter-repo --replace-text $rules --force
  Remove-Item $rules

  Write-Host 'History rewritten. Verify with: git log --all -p | Select-String "***REMOVED***"' -ForegroundColor Green

  if ($Push) {
    $remote = (git remote) | Select-Object -First 1
    if (-not $remote) {
      Write-Warning 'No remote configured — skipping push.'
      return
    }
    Write-Warning "About to force-push every ref to '$remote'."
    Write-Warning 'This will rewrite published history. Collaborators will need to re-clone.'
    $resp = Read-Host "Type 'FORCE PUSH' to confirm"
    if ($resp -ne 'FORCE PUSH') {
      Write-Host 'Cancelled. You can push manually later with: git push --force --all && git push --force --tags' -ForegroundColor Yellow
      return
    }
    git push --force --all $remote
    git push --force --tags $remote
  } else {
    Write-Host ''
    Write-Host 'To publish the cleaned history:' -ForegroundColor Yellow
    Write-Host '  git push --force --all && git push --force --tags'
  }
} finally {
  Pop-Location
}
