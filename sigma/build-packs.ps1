<#
.SYNOPSIS
    Builds the Sigma rule packs on Windows. Same result as build-packs.sh.
.DESCRIPTION
    Writes sigma\packs\ (git ignores it):
      windows\          every SigmaHQ Windows rule
      linux\            every SigmaHQ Linux rule
      windows-triage\   Windows rules at level high or critical, status stable or test
      linux-triage\     Linux rules at level high or critical, status stable or test
    Fetch the rules first with:  ..\tools\fetch-tools.ps1
#>
$ErrorActionPreference = 'Stop'
$src = Join-Path $PSScriptRoot '../tools/bin/sigma-rules/rules'
$packs = Join-Path $PSScriptRoot 'packs'

if (-not (Test-Path $src)) {
    Write-Error "Sigma rules not found at $src. Run ..\tools\fetch-tools.ps1 first."
}
$src = (Resolve-Path $src).Path
if (Test-Path $packs) { Remove-Item $packs -Recurse -Force }
New-Item -ItemType Directory -Path $packs | Out-Null

foreach ($os in 'windows', 'linux') {
    Copy-Item -Path (Join-Path $src $os) -Destination (Join-Path $packs $os) -Recurse
    $root = Join-Path $src $os
    Get-ChildItem -Path $root -Filter '*.yml' -Recurse -File | ForEach-Object {
        $text = [IO.File]::ReadAllText($_.FullName)
        # Same test as build-packs.sh: top-level level and status lines both qualify.
        if ($text -match '(?m)^level: (high|critical)\s*$' -and $text -match '(?m)^status: (stable|test)\s*$') {
            $rel = $_.FullName.Substring($root.Length).TrimStart('\', '/')
            $dest = Join-Path (Join-Path $packs "$os-triage") $rel
            New-Item -ItemType Directory -Path (Split-Path -Parent $dest) -Force | Out-Null
            Copy-Item -LiteralPath $_.FullName -Destination $dest
        }
    }
}

$ver = Join-Path $src '../version.txt'
if (Test-Path $ver) { Copy-Item $ver (Join-Path $packs 'SIGMA-VERSION.txt') }
foreach ($p in 'windows', 'windows-triage', 'linux', 'linux-triage') {
    $n = (Get-ChildItem -Path (Join-Path $packs $p) -Filter '*.yml' -Recurse -File).Count
    '{0,-16} {1,5} rules' -f $p, $n
}
