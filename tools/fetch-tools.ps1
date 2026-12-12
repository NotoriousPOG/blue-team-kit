#Requires -Version 5.1
<#
.SYNOPSIS
    Download the pinned tools in manifest.tsv for Windows, verify each SHA-256,
    and unpack them under tools\bin\<name>\. Also fetches Sysinternals Autoruns
    and Sigcheck and checks their Microsoft signatures.

.DESCRIPTION
    Run this on your ANALYSIS workstation (or to stage a USB kit), not on a suspect
    endpoint. Downloads that fail the hash check are deleted and reported.

.PARAMETER Name
    Only fetch these tools (names from manifest.tsv, or 'sysinternals').

.EXAMPLE
    .\fetch-tools.ps1
.EXAMPLE
    .\fetch-tools.ps1 -Name hayabusa,chainsaw
#>
[CmdletBinding()]
param([string[]]$Name)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$manifest = Join-Path $here 'manifest.tsv'
$dl = Join-Path $here 'downloads'
$bin = Join-Path $here 'bin'
New-Item -ItemType Directory -Path $dl, $bin -Force | Out-Null
$failed = 0

function Expand-Gz {
    param([string]$Source, [string]$Destination)
    $in = [IO.File]::OpenRead($Source)
    try {
        $gz = New-Object IO.Compression.GZipStream($in, [IO.Compression.CompressionMode]::Decompress)
        $out = [IO.File]::Create($Destination)
        try { $gz.CopyTo($out) } finally { $out.Dispose(); $gz.Dispose() }
    }
    finally { $in.Dispose() }
}

$rows = Import-Csv -LiteralPath $manifest -Delimiter "`t"
foreach ($r in $rows) {
    if ($r.platform -ne 'windows-x64' -and $r.platform -ne 'any') { continue }
    if ($Name -and ($Name -notcontains $r.name)) { continue }

    $dest = Join-Path $bin $r.name
    $stamp = Join-Path $dest '.installed'
    if ((Test-Path -LiteralPath $stamp) -and ((Get-Content -LiteralPath $stamp -Raw).Trim() -eq "$($r.version) $($r.sha256)")) {
        Write-Host ("ok       {0} {1} (already installed)" -f $r.name, $r.version)
        continue
    }

    Write-Host ("fetch    {0} {1}" -f $r.name, $r.version)
    $file = Join-Path $dl ([IO.Path]::GetFileName(([uri]$r.url).LocalPath))
    Invoke-WebRequest -Uri $r.url -OutFile "$file.part" -UseBasicParsing
    $actual = (Get-FileHash -LiteralPath "$file.part" -Algorithm SHA256).Hash
    if ($actual -ne $r.sha256.ToUpperInvariant()) {
        Write-Warning ("FAILED   {0}: SHA-256 mismatch (got {1}), file discarded" -f $r.name, $actual)
        Remove-Item -LiteralPath "$file.part" -Force
        $failed = 1
        continue
    }
    Move-Item -LiteralPath "$file.part" -Destination $file -Force

    if (Test-Path -LiteralPath $dest) { Remove-Item -LiteralPath $dest -Recurse -Force }
    New-Item -ItemType Directory -Path $dest -Force | Out-Null
    switch ($r.type) {
        'zip'    { Expand-Archive -LiteralPath $file -DestinationPath $dest -Force }
        'tar.gz' { & tar.exe -xzf $file -C $dest }
        'gz'     { Expand-Gz -Source $file -Destination (Join-Path $dest ([IO.Path]::GetFileNameWithoutExtension($file))) }
        default  { Copy-Item -LiteralPath $file -Destination $dest }
    }
    Set-Content -LiteralPath $stamp -Value "$($r.version) $($r.sha256)"
    Write-Host ("verified {0} {1} -> bin\{0}" -f $r.name, $r.version)
}

# Sysinternals publishes no hashes for its zips; Microsoft signs every binary instead.
if (-not $Name -or $Name -contains 'sysinternals') {
    $si = Join-Path $bin 'sysinternals'
    New-Item -ItemType Directory -Path $si -Force | Out-Null
    foreach ($z in 'Autoruns', 'Sigcheck') {
        Write-Host "fetch    sysinternals $z (latest)"
        $zip = Join-Path $dl "$z.zip"
        Invoke-WebRequest -Uri "https://download.sysinternals.com/files/$z.zip" -OutFile $zip -UseBasicParsing
        Expand-Archive -LiteralPath $zip -DestinationPath $si -Force
    }
    foreach ($exe in Get-ChildItem -LiteralPath $si -Filter *.exe) {
        $sig = Get-AuthenticodeSignature -LiteralPath $exe.FullName
        if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch 'O=Microsoft Corporation') {
            Write-Warning ("FAILED   {0}: signature {1} ({2}); removed" -f $exe.Name, $sig.Status, $sig.SignerCertificate.Subject)
            Remove-Item -LiteralPath $exe.FullName -Force
            $failed = 1
        }
    }
    Write-Host 'verified sysinternals (Microsoft-signed) -> bin\sysinternals'
}

exit $failed
