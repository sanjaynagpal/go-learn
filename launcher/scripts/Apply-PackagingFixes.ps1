<#
.SYNOPSIS
    Apply the SKE packaging fixes to a fresh "extract" folder and add the guides.

.DESCRIPTION
    Checks that patches/ske-packaging-fixes.patch applies cleanly, applies it, then copies
    the guides from bundle/ into the extract root. Use -WhatIf style dry run with -CheckOnly.
    Requires git on PATH (used only as a patch tool; the extract need not be a repository).

.EXAMPLE
    .\Apply-PackagingFixes.ps1 -ExtractDir C:\ske\extract
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$ExtractDir,
    [switch]$CheckOnly
)
$ErrorActionPreference = 'Stop'
$repo  = Split-Path $PSScriptRoot -Parent
$patch = Join-Path $repo 'patches\ske-packaging-fixes.patch'
$ExtractDir = (Resolve-Path -LiteralPath $ExtractDir).Path

foreach ($f in 'package-spec.json','psadt\Deploy-Application.ps1','wix\product-wix3.wxs','wix\product-wix4.wxs') {
    if (-not (Test-Path -LiteralPath (Join-Path $ExtractDir $f))) { throw "Not an extract folder: missing $f" }
}

Push-Location $ExtractDir
try {
    git apply --check --ignore-whitespace -p1 $patch
    if ($LASTEXITCODE -ne 0) { throw "Patch does not apply. The extract differs from the version the patch was made for (check waxVersion in package-spec.json; patch was made for 2.0.0+ske2524.20261031)." }
    if ($CheckOnly) { Write-Host 'Patch applies cleanly.'; return }
    git apply --ignore-whitespace -p1 $patch
    if ($LASTEXITCODE -ne 0) { throw 'git apply failed.' }
    Copy-Item (Join-Path $repo 'bundle\*.md') $ExtractDir -Force
    Write-Host "Patched $ExtractDir and copied the guides."
} finally { Pop-Location }
