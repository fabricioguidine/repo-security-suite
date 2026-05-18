#requires -Version 5.1
<#
.SYNOPSIS
  Installs gitleaks (binary) and git-filter-repo (via pip) for this toolkit.

.DESCRIPTION
  Downloads the latest gitleaks Windows binary into .\bin\ and installs
  git-filter-repo from PyPI. Idempotent — re-running upgrades to the latest.

.EXAMPLE
  .\scripts\install-tools.ps1
#>

[CmdletBinding()]
param(
  [string]$BinDir = (Join-Path $PSScriptRoot '..\bin')
)

$ErrorActionPreference = 'Stop'

if (-not (Test-Path $BinDir)) {
  New-Item -ItemType Directory -Path $BinDir -Force | Out-Null
}
$BinDir = (Resolve-Path $BinDir).Path

# ---- gitleaks --------------------------------------------------------------
Write-Host 'Fetching latest gitleaks release info...' -ForegroundColor Cyan
$release = Invoke-RestMethod 'https://api.github.com/repos/gitleaks/gitleaks/releases/latest'
$version = $release.tag_name.TrimStart('v')
$arch    = if ([Environment]::Is64BitOperatingSystem) { 'x64' } else { 'x32' }
$asset   = $release.assets | Where-Object { $_.name -eq "gitleaks_${version}_windows_${arch}.zip" }
if (-not $asset) { throw "No gitleaks Windows ${arch} asset found in release $version" }

$zip = Join-Path $env:TEMP "gitleaks_$version.zip"
Write-Host "Downloading gitleaks $version ($arch)..." -ForegroundColor Cyan
Invoke-WebRequest -Uri $asset.browser_download_url -OutFile $zip

Expand-Archive -Path $zip -DestinationPath $BinDir -Force
Remove-Item $zip

$gitleaksExe = Join-Path $BinDir 'gitleaks.exe'
$installedVersion = (& $gitleaksExe version).Trim()
Write-Host "gitleaks $installedVersion installed at $gitleaksExe" -ForegroundColor Green

# ---- git-filter-repo -------------------------------------------------------
Write-Host 'Installing git-filter-repo via pip...' -ForegroundColor Cyan
$pip = (Get-Command pip -ErrorAction SilentlyContinue) ?? (Get-Command pip3 -ErrorAction SilentlyContinue)
if (-not $pip) {
  Write-Warning 'pip not found on PATH. Install Python 3, then rerun this script.'
} else {
  & $pip.Source install --upgrade git-filter-repo | Out-Null
  $gfr = Get-Command git-filter-repo -ErrorAction SilentlyContinue
  if ($gfr) {
    Write-Host "git-filter-repo installed at $($gfr.Source)" -ForegroundColor Green
  } else {
    Write-Warning 'git-filter-repo installed but not on PATH. Check your pip Scripts directory.'
  }
}

Write-Host ''
Write-Host 'Done. Next: .\scripts\scan.ps1' -ForegroundColor Green
