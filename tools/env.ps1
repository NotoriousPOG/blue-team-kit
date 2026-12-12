<#
.SYNOPSIS
    Sets one variable per tool, so the PowerShell commands in the docs work as written.
.DESCRIPTION
    Dot-source it (note the leading dot and space) after running tools\fetch-tools.ps1:

        . C:\blue-team-kit\tools\env.ps1

    Then run a tool with the call operator, for example:  & $HAYABUSA help
#>
# Dot-sourced on purpose: every variable below is for the caller's session.
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseDeclaredVarsMoreThanAssignments', '')]
param()

$K = Split-Path -Parent $PSScriptRoot
$_b = Join-Path $K 'tools\bin'
function _First([string]$Pattern) {
    Get-ChildItem -Path $Pattern -ErrorAction SilentlyContinue |
        Sort-Object FullName | Select-Object -First 1 -ExpandProperty FullName
}

$HAYABUSA         = _First "$_b\hayabusa\hayabusa-*-win-x64.exe"
$CHAINSAW         = "$_b\chainsaw\chainsaw\chainsaw.exe"
$CHAINSAW_MAPPING = "$_b\chainsaw\chainsaw\mappings\sigma-event-logs-all.yml"
$ZIRCOLITE        = _First "$_b\zircolite\Zircolite-*-windows-x64\Zircolite.exe"
$ZIRCOLITE_RULES  = if ($ZIRCOLITE) { Join-Path (Split-Path -Parent $ZIRCOLITE) 'rules' } else { $null }
$YR               = "$_b\yara-x\yr.exe"
$YARA_RULES       = "$_b\yara-forge-core\packages\core\yara-rules-core.yar"
$LOKI_DIR         = "$_b\loki-rs"
$VELOCIRAPTOR     = _First "$_b\velociraptor\velociraptor-*-windows-amd64.exe"
$AUTORUNSC        = "$_b\sysinternals\autorunsc64.exe"
$SIGCHECK         = "$_b\sysinternals\sigcheck64.exe"
$SIGMA_PACKS      = Join-Path $K 'sigma\packs'
Remove-Item Function:\_First
Remove-Variable _b

foreach ($v in 'HAYABUSA', 'CHAINSAW', 'ZIRCOLITE', 'YR', 'LOKI_DIR', 'VELOCIRAPTOR', 'AUTORUNSC') {
    $p = Get-Variable $v -ValueOnly
    if (-not $p -or -not (Test-Path $p)) { Write-Warning "env.ps1: $v not found; run $K\tools\fetch-tools.ps1" }
}
if (-not (Test-Path "$SIGMA_PACKS\windows-triage")) { Write-Warning "env.ps1: no Sigma packs yet; run $K\sigma\build-packs.ps1" }
