<#
.SYNOPSIS
  Builds the release of Aegis and makes the Windows package (step 8.1, D29/D115).

.DESCRIPTION
  The package is one portable aegis.exe (no installer, no second program) and a short README.txt, in
  dist\aegis-<version>-windows-x64\, plus the zip of that folder and the SHA-256 of the exe.
  Run it from anywhere:  powershell -File tools\package-windows.ps1
  -SkipBuild uses the aegis.exe already in target\release.
#>
param([switch]$SkipBuild)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

$cargo = Get-Content (Join-Path $root 'Cargo.toml') -Raw
if ($cargo -notmatch '(?ms)\[workspace\.package\].*?^version\s*=\s*"([^"]+)"') {
    throw 'the version is not in the [workspace.package] table of Cargo.toml'
}
$version = $Matches[1]

if (-not $SkipBuild) {
    cargo build --release -p aegis
    if ($LASTEXITCODE -ne 0) { throw 'cargo build failed' }
}
$exe = Join-Path $root 'target\release\aegis.exe'
if (-not (Test-Path $exe)) { throw "$exe is not there" }

# the resources the build script embeds must be there: a package without them is wrong
$info = (Get-Item $exe).VersionInfo
if ($info.ProductName -ne 'Aegis' -or -not $info.FileVersion.StartsWith($version)) {
    throw "the version information of $exe is not the one of Cargo.toml ($version)"
}

$name = "aegis-$version-windows-x64"
$folder = Join-Path $root "dist\$name"
if (Test-Path $folder) { Remove-Item $folder -Recurse -Force }
New-Item -ItemType Directory -Path $folder | Out-Null
Copy-Item $exe (Join-Path $folder 'aegis.exe')
Copy-Item (Join-Path $PSScriptRoot 'package\README.txt') (Join-Path $folder 'README.txt')

$zip = Join-Path $root "dist\$name.zip"
if (Test-Path $zip) { Remove-Item $zip -Force }
Compress-Archive -Path (Join-Path $folder '*') -DestinationPath $zip

$sha = [System.Security.Cryptography.SHA256]::Create()
$bytes = [System.IO.File]::ReadAllBytes((Join-Path $folder 'aegis.exe'))
$hash = ([System.BitConverter]::ToString($sha.ComputeHash($bytes)) -replace '-', '').ToLower()
Set-Content -Path (Join-Path $root "dist\$name.sha256") -Value "$hash  aegis.exe" -Encoding ascii

Write-Host "Package: $folder"
Write-Host "Zip:     $zip"
Write-Host ("aegis.exe: {0:N1} MB, SHA-256 {1}" -f ((Get-Item $exe).Length / 1MB), $hash)
