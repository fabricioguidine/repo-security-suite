#requires -Version 5.1
<#
.SYNOPSIS
  Scan local clones and/or remote GitHub repos for leaked secrets.

.DESCRIPTION
  Runs gitleaks against every repo found under -LocalRoot (default:
  C:\Users\<you>\Documents\repos). With -Remote, additionally enumerates every
  repo accessible to $env:GITHUB_TOKEN, shallow-clones each into .\.cache\,
  and scans those too.

  Findings are written to .\reports\<timestamp>\<repo>.json plus a summary
  table to the console.

.PARAMETER LocalRoot
  Directory tree to walk for local clones. Defaults to ~\Documents\repos.

.PARAMETER Remote
  Also fetch and scan every repo accessible to the PAT in $env:GITHUB_TOKEN.

.PARAMETER OwnedOnly
  When -Remote is set, scan only repos owned by the authenticated user.

.EXAMPLE
  .\scripts\scan.ps1
  .\scripts\scan.ps1 -Remote -OwnedOnly
#>

[CmdletBinding()]
param(
  [string]$LocalRoot = (Join-Path $HOME 'Documents\repos'),
  [switch]$Remote,
  [switch]$OwnedOnly
)

$ErrorActionPreference = 'Stop'
$root      = Split-Path -Parent $PSScriptRoot
$gitleaks  = Join-Path $root 'bin\gitleaks.exe'
$config    = Join-Path $root '.gitleaks.toml'
$ignore    = Join-Path $root '.gitleaksignore'
$cacheDir  = Join-Path $root '.cache'
$stamp     = (Get-Date).ToString('yyyy-MM-dd_HHmmss')
$reportDir = Join-Path $root "reports\$stamp"

if (-not (Test-Path $gitleaks)) {
  throw "gitleaks not found at $gitleaks — run .\scripts\install-tools.ps1 first."
}
New-Item -ItemType Directory -Force -Path $reportDir | Out-Null

$findings = New-Object System.Collections.Generic.List[object]

function Invoke-Scan {
  param([string]$Source, [string]$Label)
  $reportPath = Join-Path $reportDir "$Label.json"
  $args = @(
    'detect',
    '--source', $Source,
    '--config', $config,
    '--report-format', 'json',
    '--report-path', $reportPath,
    '--no-banner',
    '--redact'
  )
  if (Test-Path $ignore) {
    $args += @('--gitleaks-ignore-path', $ignore)
  }
  & $gitleaks @args 2>&1 | Out-Null

  $count = 0
  if (Test-Path $reportPath) {
    try {
      $json = Get-Content $reportPath -Raw | ConvertFrom-Json
      if ($json -is [array]) { $count = $json.Count }
      elseif ($null -ne $json) { $count = 1 }
    } catch { $count = 0 }
  }
  $findings.Add([pscustomobject]@{
    Repo     = $Label
    Findings = $count
    Report   = $reportPath
  })
}

# ---- Local clones ----------------------------------------------------------
if (Test-Path $LocalRoot) {
  Write-Host "Scanning local clones under $LocalRoot..." -ForegroundColor Cyan
  Get-ChildItem -Path $LocalRoot -Directory | Where-Object {
    Test-Path (Join-Path $_.FullName '.git')
  } | ForEach-Object {
    Write-Host "  $($_.Name)" -ForegroundColor DarkGray
    Invoke-Scan -Source $_.FullName -Label "local-$($_.Name)"
  }
} else {
  Write-Warning "LocalRoot not found: $LocalRoot"
}

# ---- Remote repos via GitHub API ------------------------------------------
if ($Remote) {
  if (-not $env:GITHUB_TOKEN) {
    throw "-Remote requires `$env:GITHUB_TOKEN to be set (fine-grained PAT with repo:read scope)."
  }
  Write-Host 'Enumerating remote repos...' -ForegroundColor Cyan
  $headers = @{ Authorization = "Bearer $env:GITHUB_TOKEN"; 'User-Agent' = 'secrets-audit-toolkit' }
  $me = Invoke-RestMethod -Headers $headers 'https://api.github.com/user'
  $repos = @()
  $page = 1
  while ($true) {
    $batch = Invoke-RestMethod -Headers $headers "https://api.github.com/user/repos?per_page=100&type=all&page=$page"
    if (-not $batch) { break }
    $repos += $batch
    if ($batch.Count -lt 100) { break }
    $page++
  }
  if ($OwnedOnly) {
    $repos = $repos | Where-Object { $_.owner.login -eq $me.login }
  }
  Write-Host "  $($repos.Count) repos to fetch" -ForegroundColor DarkGray

  New-Item -ItemType Directory -Force -Path $cacheDir | Out-Null
  foreach ($r in $repos) {
    $safe = ($r.full_name -replace '/', '__')
    $target = Join-Path $cacheDir $safe
    if (Test-Path $target) {
      Push-Location $target
      git fetch --quiet --all 2>&1 | Out-Null
      Pop-Location
    } else {
      $url = "https://${env:GITHUB_TOKEN}@github.com/$($r.full_name).git"
      git clone --quiet $url $target 2>&1 | Out-Null
    }
    if (Test-Path $target) {
      Write-Host "  $($r.full_name)" -ForegroundColor DarkGray
      Invoke-Scan -Source $target -Label "remote-$safe"
    }
  }
}

# ---- Summary ---------------------------------------------------------------
Write-Host ''
Write-Host "=== Scan complete: $reportDir ===" -ForegroundColor Green
$findings | Sort-Object -Property Findings -Descending | Format-Table Repo, Findings -AutoSize

$total = ($findings | Measure-Object -Property Findings -Sum).Sum
if ($total -eq 0) {
  Write-Host 'No findings.' -ForegroundColor Green
} else {
  Write-Host "Total findings: $total" -ForegroundColor Yellow
  Write-Host 'Review the JSON reports above. Triage each finding — if a real secret leaked:'
  Write-Host '  1. Rotate it at the provider first.'
  Write-Host '  2. Then run .\scripts\purge.ps1 -Repo <path> -Secret "<value>"'
  Write-Host '  3. Force-push (purge.ps1 will prompt).'
}
