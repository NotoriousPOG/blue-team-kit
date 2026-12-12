#Requires -Version 5.1
<#
.SYNOPSIS
    Read-only live triage of a Windows endpoint. Collects volatile state,
    persistence locations, suspicious files and event logs into one folder and zip.

.DESCRIPTION
    Use this when the EDR cannot answer the question (no agent, agent broken,
    or you need a portable copy for offline analysis). It changes nothing on the
    host: no installs, no registry or service changes, no deletions. It does write
    its output to -OutputPath, so point that at removable media or a share when
    you can, to avoid overwriting free space on the suspect disk.

    Collection order follows volatility: processes and network first, then
    persistence, then files on disk, then event logs.

    Every CSV row that deserves a look carries a Flags column:
      user-writable-path   binary or script lives where any user can write
      signature:<status>   not validly signed (NotSigned, HashMismatch, ...)
      target-missing       the referenced file no longer exists
      suspicious-cmdline   encoded PowerShell, download cradles, LOLBin abuse
      double-extension     e.g. invoice.pdf.exe
      hidden-task          scheduled task with its security descriptor removed

.PARAMETER OutputPath
    Folder to write results to. Default: .\triage-<HOST>-<yyyyMMdd-HHmmss>

.PARAMETER SkipEventLogs
    Do not export event logs (faster, smaller output).

.PARAMETER SkipFileSweep
    Do not sweep user-writable folders for unsigned executables and scripts.

.PARAMETER FileSweepDays
    Only sweep files modified in the last N days. 0 (default) sweeps everything.

.PARAMETER NoZip
    Leave the output as a folder; do not create a zip.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\Invoke-Triage.ps1 -OutputPath E:\cases\INC1234

.EXAMPLE
    Invoke-Command -ComputerName WS-0142 -FilePath .\Invoke-Triage.ps1 -ArgumentList 'C:\Windows\Temp\triage'

.NOTES
    Run as Administrator. Without admin rights the Security log, other users'
    data, some services and some task details are not visible.
    Part of blue-team-kit. See triage/windows/README.md.
#>
[CmdletBinding()]
param(
    [string]$OutputPath = (Join-Path -Path (Get-Location) -ChildPath ('triage-{0}-{1}' -f $env:COMPUTERNAME, (Get-Date -Format 'yyyyMMdd-HHmmss'))),
    [switch]$SkipEventLogs,
    [switch]$SkipFileSweep,
    [int]$FileSweepDays = 0,
    [switch]$NoZip
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'
$script:Started = Get-Date

# ---------------------------------------------------------------- helpers

New-Item -ItemType Directory -Path $OutputPath -Force | Out-Null
$OutputPath = (Resolve-Path -LiteralPath $OutputPath).Path
$LogFile = Join-Path $OutputPath 'collection.log'

function Write-TriageLog {
    param([string]$Message, [string]$Level = 'INFO')
    $line = '{0} [{1}] {2}' -f (Get-Date).ToString('s'), $Level, $Message
    Add-Content -LiteralPath $LogFile -Value $line -Encoding UTF8
    if ($Level -eq 'WARN') { Write-Warning $Message } else { Write-Host $line }
}

function Invoke-Step {
    param([string]$Name, [scriptblock]$Block)
    $t = Get-Date
    try { & $Block }
    catch { Write-TriageLog ("{0} failed: {1}" -f $Name, $_.Exception.Message) 'WARN' }
    Write-TriageLog ("{0} done in {1:n1}s" -f $Name, ((Get-Date) - $t).TotalSeconds)
}

function Save-Csv {
    param($Data, [string]$Name)
    $rows = @($Data)
    $file = Join-Path $OutputPath ($Name + '.csv')
    if ($rows.Count -gt 0) { $rows | Export-Csv -LiteralPath $file -NoTypeInformation -Encoding UTF8 }
    else { Set-Content -LiteralPath $file -Value '' -Encoding UTF8 }
    $flagged = @($rows | Where-Object { $_.PSObject.Properties['Flags'] -and $_.Flags }).Count
    Write-TriageLog ('{0,-22} {1,6} rows, {2,5} flagged' -f $Name, $rows.Count, $flagged)
}

function Save-Text {
    param([string]$Name, [scriptblock]$Block)
    $dir = Join-Path $OutputPath 'commands'
    New-Item -ItemType Directory -Path $dir -Force | Out-Null
    try { & $Block 2>&1 | Out-String -Width 4096 | Set-Content -LiteralPath (Join-Path $dir ($Name + '.txt')) -Encoding UTF8 }
    catch { Write-TriageLog ("{0} failed: {1}" -f $Name, $_.Exception.Message) 'WARN' }
}

$script:SigCache = @{}
function Get-SigStatus {
    param([string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path)) { return '' }
    if ($script:SigCache.ContainsKey($Path)) { return $script:SigCache[$Path] }
    $r = 'FileNotFound'
    if (Test-Path -LiteralPath $Path -PathType Leaf) {
        try {
            $s = Get-AuthenticodeSignature -LiteralPath $Path -ErrorAction Stop
            if ($s.Status -eq 'Valid') { $r = 'Valid: ' + $s.SignerCertificate.GetNameInfo('SimpleName', $false) }
            else { $r = [string]$s.Status }
        }
        catch { $r = 'Error' }
    }
    $script:SigCache[$Path] = $r
    return $r
}

$script:HashCache = @{}
function Get-Sha256 {
    param([string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path)) { return '' }
    if ($script:HashCache.ContainsKey($Path)) { return $script:HashCache[$Path] }
    $h = ''
    try { $h = (Get-FileHash -LiteralPath $Path -Algorithm SHA256 -ErrorAction Stop).Hash } catch { $h = '' }
    $script:HashCache[$Path] = $h
    return $h
}

# Pull the executable path out of a command line such as
#   "C:\Program Files\x\x.exe" -arg     C:\Windows\system32\svchost.exe -k netsvcs
#   %SystemRoot%\System32\x.exe          \??\C:\Windows\x.sys     system32\drivers\x.sys
function Resolve-ExePath {
    param([string]$Command)
    if ([string]::IsNullOrWhiteSpace($Command)) { return '' }
    $c = [Environment]::ExpandEnvironmentVariables($Command.Trim())
    if ($c -match '^"([^"]+)"') { $p = $Matches[1] }
    elseif ($c -match '^(.+?\.(exe|com|bat|cmd|ps1|vbs|js|dll|scr|hta|sys|cpl|msi))(\s|,|$)') { $p = $Matches[1] }
    else { $p = ($c -split '\s+')[0] }
    if ($p -match '^\\\?\?\\') { $p = $p.Substring(4) }
    if ($p -match '^(?i)\\SystemRoot\\') { $p = $env:windir + $p.Substring(11) }
    if ($p -match '^(?i)system32\\') { $p = Join-Path $env:windir $p }
    if (-not [IO.Path]::IsPathRooted($p)) {
        $found = Get-Command -Name $p -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($found) { $p = $found.Path }
    }
    return $p
}

$UserWritable = '(?i)\\(Users\\[^\\]+\\(AppData|Downloads|Desktop|Documents|Music|Pictures|Videos)|ProgramData|Users\\Public|Windows\\Temp|Temp|PerfLogs|\$Recycle\.Bin|Windows\\Tasks|Windows\\Tracing|spool\\drivers\\color)\\'
$SuspiciousCmd = @(
    '(?i)\s-e(c|nc|ncodedcommand)?\s+[A-Za-z0-9+/=]{40,}',
    '(?i)(iex|invoke-expression).*(downloadstring|downloadfile|invoke-webrequest|iwr|net\.webclient|start-bitstransfer)',
    '(?i)-(w|windowstyle)\s+h(idden)?\b',
    '(?i)-(ep|exec\w*)\s+bypass',
    '(?i)certutil.*-(urlcache|decode)',
    '(?i)bitsadmin.*/transfer',
    '(?i)mshta(\.exe)?\s+["'']?(https?:|javascript:|vbscript:)',
    '(?i)regsvr32.*/i:https?:',
    '(?i)rundll32(\.exe)?\s+["'']?javascript:',
    '(?i)(wscript|cscript)(\.exe)?\s.*\\(AppData|Temp|ProgramData|Users\\Public)\\'
)
$DoubleExt = '(?i)\.(pdf|docx?|xlsx?|pptx?|jpe?g|png|txt|rtf|zip)\.(exe|scr|com|js|jse|vbs|vbe|hta|lnk|bat|cmd|ps1|wsf)$'

function Get-RowFlag {
    param([string]$Path, [string]$CommandLine, [string]$Signature)
    $f = New-Object System.Collections.Generic.List[string]
    if ($Path -and $Path -match $UserWritable) { $f.Add('user-writable-path') }
    if ($Path -and $Path -match $DoubleExt) { $f.Add('double-extension') }
    if ($Signature -eq 'FileNotFound') { $f.Add('target-missing') }
    elseif ($Signature -and $Signature -notlike 'Valid*') { $f.Add('signature:' + $Signature) }
    if ($CommandLine) {
        foreach ($rx in $SuspiciousCmd) { if ($CommandLine -match $rx) { $f.Add('suspicious-cmdline'); break } }
    }
    return ($f -join ';')
}

function New-TriageRow {
    # One row for anything that launches a program: autoruns, tasks, services, WMI.
    param([string]$Source, [string]$Location, [string]$Name, [string]$Command, [hashtable]$Extra)
    $path = Resolve-ExePath $Command
    $sig = Get-SigStatus $path
    $o = [ordered]@{
        Source    = $Source
        Location  = $Location
        Name      = $Name
        Command   = $Command
        Path      = $path
        Signature = $sig
        SHA256    = $(if ($sig -ne 'FileNotFound') { Get-Sha256 $path } else { '' })
        Flags     = Get-RowFlag $path $Command $sig
    }
    if ($Extra) { foreach ($k in $Extra.Keys) { $o[$k] = $Extra[$k] } }
    return [pscustomobject]$o
}

# ---------------------------------------------------------------- context

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
Write-TriageLog ("blue-team-kit Invoke-Triage on {0} as {1}\{2} (admin={3}) -> {4}" -f $env:COMPUTERNAME, $env:USERDOMAIN, $env:USERNAME, $isAdmin, $OutputPath)
if (-not $isAdmin) { Write-TriageLog 'Not running as Administrator: Security log, other users and some services will be missing.' 'WARN' }

$Profiles = @(Get-CimInstance Win32_UserProfile -ErrorAction SilentlyContinue |
    Where-Object { -not $_.Special -and $_.LocalPath -and (Test-Path -LiteralPath $_.LocalPath) } |
    Select-Object -ExpandProperty LocalPath)

Invoke-Step 'system' {
    $os = Get-CimInstance Win32_OperatingSystem
    $cs = Get-CimInstance Win32_ComputerSystem
    [pscustomobject]@{
        Hostname       = $env:COMPUTERNAME
        Domain         = $cs.Domain
        OS             = $os.Caption
        Version        = $os.Version
        InstallDate    = $os.InstallDate.ToString('o')
        LastBoot       = $os.LastBootUpTime.ToString('o')
        TimeZone       = (Get-TimeZone).Id
        CollectedLocal = $script:Started.ToString('o')
        CollectedUtc   = $script:Started.ToUniversalTime().ToString('o')
        CollectedBy    = "$env:USERDOMAIN\$env:USERNAME"
        IsAdmin        = $isAdmin
        UserProfiles   = $Profiles
    } | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $OutputPath 'system.json') -Encoding UTF8
}

# ---------------------------------------------------------------- volatile

Invoke-Step 'processes' {
    $all = @(Get-CimInstance Win32_Process)
    $names = @{}
    foreach ($p in $all) { $names[[int]$p.ProcessId] = $p.Name }
    $rows = foreach ($p in $all) {
        $sig = Get-SigStatus $p.ExecutablePath
        [pscustomobject]@{
            ProcessId       = $p.ProcessId
            Name            = $p.Name
            ParentProcessId = $p.ParentProcessId
            ParentName      = $names[[int]$p.ParentProcessId]
            Created         = $(if ($p.CreationDate) { $p.CreationDate.ToString('o') } else { '' })
            Path            = $p.ExecutablePath
            CommandLine     = $p.CommandLine
            Signature       = $sig
            SHA256          = Get-Sha256 $p.ExecutablePath
            Flags           = Get-RowFlag $p.ExecutablePath $p.CommandLine $sig
        }
    }
    Save-Csv ($rows | Sort-Object Flags -Descending) 'processes'
}

Invoke-Step 'network' {
    $names = @{}
    foreach ($p in Get-Process) { $names[[int]$p.Id] = $p.ProcessName }
    $tcp = Get-NetTCPConnection -ErrorAction SilentlyContinue | ForEach-Object {
        [pscustomobject]@{
            Protocol = 'TCP'; State = [string]$_.State
            LocalAddress = $_.LocalAddress; LocalPort = $_.LocalPort
            RemoteAddress = $_.RemoteAddress; RemotePort = $_.RemotePort
            ProcessId = $_.OwningProcess; ProcessName = $names[[int]$_.OwningProcess]
            Created = $(if ($_.CreationTime) { $_.CreationTime.ToString('o') } else { '' })
        }
    }
    $udp = Get-NetUDPEndpoint -ErrorAction SilentlyContinue | ForEach-Object {
        [pscustomobject]@{
            Protocol = 'UDP'; State = 'Listen'
            LocalAddress = $_.LocalAddress; LocalPort = $_.LocalPort
            RemoteAddress = ''; RemotePort = ''
            ProcessId = $_.OwningProcess; ProcessName = $names[[int]$_.OwningProcess]
            Created = $(if ($_.CreationTime) { $_.CreationTime.ToString('o') } else { '' })
        }
    }
    Save-Csv (@($tcp) + @($udp)) 'network'
    Save-Csv (Get-DnsClientCache -ErrorAction SilentlyContinue | Select-Object Entry, Name, Data, Type, TimeToLive) 'dns-cache'
    Save-Text 'ipconfig' { ipconfig /all }
    Save-Text 'route' { route print }
    Save-Text 'arp' { arp -a }
    Save-Text 'netstat' { netstat -anob }
    Save-Text 'sessions' { quser }
    Save-Text 'smb-sessions' { Get-SmbSession -ErrorAction SilentlyContinue | Format-Table -AutoSize }
}

# ---------------------------------------------------------------- persistence

$UserSids = @(Get-ChildItem -Path 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue |
    Where-Object { $_.PSChildName -match '^S-1-5-21-[\d-]+$' } | Select-Object -ExpandProperty PSChildName)

function Get-RegistryRow {
    param([string]$Key, [string]$Source, [string[]]$Only)
    $item = Get-Item -LiteralPath ('Registry::' + $Key) -ErrorAction SilentlyContinue
    if (-not $item) { return }
    foreach ($name in $item.GetValueNames()) {
        if ($Only -and ($Only -notcontains $name)) { continue }
        $data = $item.GetValue($name, $null, 'DoNotExpandEnvironmentNames')
        if ($null -eq $data) { continue }
        if ($data -is [array]) { $data = ($data | Where-Object { $_ }) -join ' ' }
        $label = $name
        if (-not $label) { $label = '(Default)' }
        New-TriageRow -Source $Source -Location $Key -Name $label -Command ([string]$data)
    }
}

Invoke-Step 'autoruns-registry' {
    $hklm = 'HKEY_LOCAL_MACHINE\SOFTWARE'
    $runKeys = @(
        "$hklm\Microsoft\Windows\CurrentVersion\Run",
        "$hklm\Microsoft\Windows\CurrentVersion\RunOnce",
        "$hklm\Microsoft\Windows\CurrentVersion\RunOnceEx",
        "$hklm\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
        "$hklm\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
        "$hklm\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce"
    )
    foreach ($sid in $UserSids) {
        $u = "HKEY_USERS\$sid\Software"
        $runKeys += "$u\Microsoft\Windows\CurrentVersion\Run",
                    "$u\Microsoft\Windows\CurrentVersion\RunOnce",
                    "$u\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
                    "$u\WOW6432Node\Microsoft\Windows\CurrentVersion\Run"
    }
    $rows = @()
    foreach ($k in $runKeys) { $rows += @(Get-RegistryRow -Key $k -Source 'RunKey') }

    $winlogon = "$hklm\Microsoft\Windows NT\CurrentVersion\Winlogon"
    $rows += @(Get-RegistryRow -Key $winlogon -Source 'Winlogon' -Only @('Shell', 'Userinit', 'Taskman', 'AppSetup'))
    foreach ($sid in $UserSids) {
        $rows += @(Get-RegistryRow -Key "HKEY_USERS\$sid\Software\Microsoft\Windows NT\CurrentVersion\Winlogon" -Source 'Winlogon' -Only @('Shell'))
        $rows += @(Get-RegistryRow -Key "HKEY_USERS\$sid\Software\Microsoft\Windows NT\CurrentVersion\Windows" -Source 'WindowsLoad' -Only @('Load', 'Run'))
    }
    $rows += @(Get-RegistryRow -Key "$hklm\Microsoft\Windows NT\CurrentVersion\Windows" -Source 'AppInit' -Only @('AppInit_DLLs'))
    $rows += @(Get-RegistryRow -Key "$hklm\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Windows" -Source 'AppInit' -Only @('AppInit_DLLs'))
    $rows += @(Get-RegistryRow -Key 'HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Session Manager' -Source 'BootExecute' -Only @('BootExecute'))
    $rows += @(Get-RegistryRow -Key 'HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Lsa' -Source 'LsaPackages' -Only @('Authentication Packages', 'Security Packages', 'Notification Packages'))

    # Image File Execution Options debuggers and SilentProcessExit monitors (hijack a program's launch).
    foreach ($base in @("$hklm\Microsoft\Windows NT\CurrentVersion\Image File Execution Options",
                        "$hklm\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Image File Execution Options")) {
        foreach ($sub in @(Get-ChildItem -LiteralPath ('Registry::' + $base) -ErrorAction SilentlyContinue)) {
            $rows += @(Get-RegistryRow -Key ($base + '\' + $sub.PSChildName) -Source 'IFEO-Debugger' -Only @('Debugger'))
        }
    }
    $spe = "$hklm\Microsoft\Windows NT\CurrentVersion\SilentProcessExit"
    foreach ($sub in @(Get-ChildItem -LiteralPath ('Registry::' + $spe) -ErrorAction SilentlyContinue)) {
        $rows += @(Get-RegistryRow -Key ($spe + '\' + $sub.PSChildName) -Source 'SilentProcessExit' -Only @('MonitorProcess'))
    }

    # Per-user COM registrations override machine-wide ones: a classic hijack.
    foreach ($sid in $UserSids) {
        $clsid = "HKEY_USERS\$sid\Software\Classes\CLSID"
        foreach ($c in @(Get-ChildItem -LiteralPath ('Registry::' + $clsid) -ErrorAction SilentlyContinue)) {
            foreach ($srv in 'InprocServer32', 'LocalServer32') {
                $rows += @(Get-RegistryRow -Key ($clsid + '\' + $c.PSChildName + '\' + $srv) -Source ('UserCOM-' + $srv) -Only @(''))
            }
        }
    }
    Save-Csv ($rows | Sort-Object Flags -Descending) 'autoruns-registry'
}

Invoke-Step 'startup-folders' {
    $folders = @("$env:ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp")
    foreach ($p in $Profiles) { $folders += Join-Path $p 'AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup' }
    $shell = New-Object -ComObject WScript.Shell
    $rows = foreach ($f in $folders) {
        foreach ($file in @(Get-ChildItem -LiteralPath $f -File -Force -ErrorAction SilentlyContinue)) {
            if ($file.Name -eq 'desktop.ini') { continue }
            $cmd = $file.FullName
            if ($file.Extension -eq '.lnk') {
                # CreateShortcut on an existing .lnk only reads it; nothing is saved.
                $lnk = $shell.CreateShortcut($file.FullName)
                $cmd = ('"{0}" {1}' -f $lnk.TargetPath, $lnk.Arguments).Trim()
            }
            New-TriageRow -Source 'StartupFolder' -Location $f -Name $file.Name -Command $cmd -Extra @{
                Created = $file.CreationTime.ToString('o'); Modified = $file.LastWriteTime.ToString('o') }
        }
    }
    Save-Csv $rows 'startup-folders'
}

Invoke-Step 'scheduled-tasks' {
    $rows = foreach ($t in @(Get-ScheduledTask -ErrorAction SilentlyContinue)) {
        foreach ($a in @($t.Actions)) {
            $exec = ''; $taskArgs = ''
            if ($a.PSObject.Properties['Execute']) { $exec = $a.Execute; $taskArgs = $a.Arguments }
            elseif ($a.PSObject.Properties['ClassId']) { $exec = 'COM handler ' + $a.ClassId; $taskArgs = $a.Data }
            $cmd = $exec
            if ($exec -and $exec -notmatch '^"' -and $exec -match '\s') { $cmd = '"' + $exec + '"' }
            if ($taskArgs) { $cmd = "$cmd $taskArgs" }
            New-TriageRow -Source 'ScheduledTask' -Location $t.TaskPath -Name $t.TaskName -Command $cmd -Extra @{
                State     = [string]$t.State
                RunAs     = $t.Principal.UserId
                Author    = $t.Author
                Registered = $t.Date
                Hidden    = $t.Settings.Hidden
                Microsoft = ($t.TaskPath -like '\Microsoft\*')
            }
        }
    }
    # Tasks whose SD value was deleted from TaskCache are invisible to Get-ScheduledTask
    # and schtasks (the "Tarrask" technique). Find them in the registry instead.
    $tree = 'HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree'
    $hidden = foreach ($k in @(Get-ChildItem -LiteralPath ('Registry::' + $tree) -Recurse -ErrorAction SilentlyContinue)) {
        $names = $k.GetValueNames()
        if (($names -contains 'Id') -and ($names -notcontains 'SD')) {
            [pscustomobject]@{ Source = 'ScheduledTask'; Location = $k.Name; Name = $k.PSChildName; Command = ''; Path = ''
                Signature = ''; SHA256 = ''; Flags = 'hidden-task'; State = ''; RunAs = ''; Author = ''; Registered = ''; Hidden = $true; Microsoft = $false }
        }
    }
    Save-Csv (@($rows) + @($hidden) | Sort-Object @{e = { [bool]$_.Flags }; Descending = $true }, Microsoft, Location) 'scheduled-tasks'
}

Invoke-Step 'services' {
    $svcKey = 'HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services'
    $rows = foreach ($s in @(Get-CimInstance Win32_Service)) {
        # svchost-hosted services run a DLL; that DLL is what to check.
        $dll = (Get-ItemProperty -LiteralPath ("Registry::$svcKey\$($s.Name)\Parameters") -Name ServiceDll -ErrorAction SilentlyContinue).ServiceDll
        $cmd = $s.PathName
        if ($dll) { $cmd = $dll }
        New-TriageRow -Source 'Service' -Location $svcKey -Name $s.Name -Command $cmd -Extra @{
            DisplayName = $s.DisplayName; State = $s.State; StartMode = $s.StartMode
            StartName = $s.StartName; ImagePath = $s.PathName; ServiceDll = $dll }
    }
    Save-Csv ($rows | Sort-Object Flags -Descending) 'services'

    $drivers = foreach ($d in @(Get-CimInstance Win32_SystemDriver)) {
        New-TriageRow -Source 'Driver' -Location $svcKey -Name $d.Name -Command $d.PathName -Extra @{
            DisplayName = $d.DisplayName; State = $d.State; StartMode = $d.StartMode }
    }
    Save-Csv ($drivers | Sort-Object Flags -Descending) 'drivers'
}

Invoke-Step 'wmi-persistence' {
    $ns = 'root/subscription'
    $rows = @()
    foreach ($f in @(Get-CimInstance -Namespace $ns -ClassName __EventFilter -ErrorAction SilentlyContinue)) {
        $rows += [pscustomobject]@{ Type = '__EventFilter'; Name = $f.Name; Detail = $f.Query; Flags = '' }
    }
    foreach ($c in @(Get-CimInstance -Namespace $ns -ClassName __EventConsumer -ErrorAction SilentlyContinue)) {
        $cls = $c.CimClass.CimClassName
        $detail = ''
        $flag = ''
        if ($cls -eq 'CommandLineEventConsumer') { $detail = ('{0} {1}' -f $c.ExecutablePath, $c.CommandLineTemplate).Trim(); $flag = 'runs-command' }
        elseif ($cls -eq 'ActiveScriptEventConsumer') { $detail = ('{0} {1}' -f $c.ScriptFileName, $c.ScriptText).Trim(); $flag = 'runs-script' }
        $rows += [pscustomobject]@{ Type = $cls; Name = $c.Name; Detail = $detail; Flags = $flag }
    }
    foreach ($b in @(Get-CimInstance -Namespace $ns -ClassName __FilterToConsumerBinding -ErrorAction SilentlyContinue)) {
        $rows += [pscustomobject]@{ Type = '__FilterToConsumerBinding'; Name = ''; Detail = ('{0} -> {1}' -f $b.Filter, $b.Consumer); Flags = '' }
    }
    Save-Csv $rows 'wmi-persistence'
}

Invoke-Step 'accounts' {
    $users = Get-LocalUser -ErrorAction SilentlyContinue | Select-Object Name, Enabled, LastLogon, PasswordLastSet, PasswordRequired, Description, SID
    Save-Csv $users 'local-users'
    Save-Text 'local-admins' { net localgroup administrators }
}

# ---------------------------------------------------------------- files on disk

if (-not $SkipFileSweep) {
    Invoke-Step 'file-sweep' {
        $roots = @("$env:ProgramData", "$env:SystemDrive\Users\Public", "$env:windir\Temp", "$env:SystemDrive\PerfLogs",
                   "$env:SystemDrive\`$Recycle.Bin", "$env:windir\Tasks", "$env:windir\Tracing",
                   "$env:windir\System32\spool\drivers\color")
        foreach ($p in $Profiles) {
            $roots += (Join-Path $p 'AppData'), (Join-Path $p 'Downloads'), (Join-Path $p 'Desktop'), (Join-Path $p 'Documents')
        }
        $ext = @('.exe', '.dll', '.scr', '.sys', '.com', '.cpl', '.ps1', '.psm1', '.vbs', '.vbe', '.js', '.jse',
                 '.wsf', '.hta', '.bat', '.cmd', '.lnk', '.jar', '.msi', '.iso', '.img', '.one')
        $cutoff = [datetime]::MinValue
        if ($FileSweepDays -gt 0) { $cutoff = (Get-Date).AddDays(-$FileSweepDays) }
        $seen = 0
        $rows = foreach ($r in $roots) {
            if (-not (Test-Path -LiteralPath $r)) { continue }
            foreach ($file in @(Get-ChildItem -LiteralPath $r -Recurse -File -Force -ErrorAction SilentlyContinue)) {
                if ($ext -notcontains $file.Extension.ToLowerInvariant()) { continue }
                if ($file.LastWriteTime -lt $cutoff) { continue }
                $seen++
                $sig = Get-SigStatus $file.FullName
                if ($sig -like 'Valid*') { continue }   # report only what is not validly signed
                [pscustomobject]@{
                    Path      = $file.FullName
                    Size      = $file.Length
                    Created   = $file.CreationTime.ToString('o')
                    Modified  = $file.LastWriteTime.ToString('o')
                    Signature = $sig
                    SHA256    = Get-Sha256 $file.FullName
                    Flags     = Get-RowFlag $file.FullName '' $sig
                }
            }
        }
        Write-TriageLog ("file-sweep checked {0} candidate files" -f $seen)
        Save-Csv ($rows | Sort-Object Created -Descending) 'unsigned-files'
    }
}

Invoke-Step 'execution-artifacts' {
    $pf = Join-Path $env:windir 'Prefetch'
    $rows = Get-ChildItem -LiteralPath $pf -Filter *.pf -ErrorAction SilentlyContinue |
        Select-Object Name, @{n = 'FirstSeen'; e = { $_.CreationTime.ToString('o') } }, @{n = 'LastRun'; e = { $_.LastWriteTime.ToString('o') } }
    Save-Csv ($rows | Sort-Object LastRun -Descending) 'prefetch'
    $dest = Join-Path $OutputPath 'prefetch'
    New-Item -ItemType Directory -Path $dest -Force | Out-Null
    Copy-Item -Path (Join-Path $pf '*.pf') -Destination $dest -ErrorAction SilentlyContinue

    $hist = Join-Path $OutputPath 'powershell-history'
    New-Item -ItemType Directory -Path $hist -Force | Out-Null
    foreach ($p in $Profiles) {
        $h = Join-Path $p 'AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt'
        if (Test-Path -LiteralPath $h) { Copy-Item -LiteralPath $h -Destination (Join-Path $hist ((Split-Path $p -Leaf) + '.txt')) }
    }

    try {
        Save-Csv (Get-MpThreatDetection -ErrorAction Stop | Select-Object InitialDetectionTime, ThreatID, ActionSuccess,
            @{n = 'Resources'; e = { $_.Resources -join ' | ' } }, ProcessName, DomainUser) 'defender-detections'
    }
    catch { Write-TriageLog 'Defender detections unavailable (Defender not active or another AV is primary).' }
}

# ---------------------------------------------------------------- event logs

if (-not $SkipEventLogs) {
    Invoke-Step 'event-logs' {
        $dest = Join-Path $OutputPath 'evtx'
        New-Item -ItemType Directory -Path $dest -Force | Out-Null
        $channels = @(
            'Security', 'System', 'Application', 'Windows PowerShell',
            'Microsoft-Windows-PowerShell/Operational',
            'Microsoft-Windows-Sysmon/Operational',
            'Microsoft-Windows-TaskScheduler/Operational',
            'Microsoft-Windows-TerminalServices-LocalSessionManager/Operational',
            'Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational',
            'Microsoft-Windows-Windows Defender/Operational',
            'Microsoft-Windows-WMI-Activity/Operational',
            'Microsoft-Windows-Bits-Client/Operational',
            'Microsoft-Windows-WinRM/Operational',
            'Microsoft-Windows-SMBServer/Security'
        )
        foreach ($c in $channels) {
            $file = Join-Path $dest (($c -replace '[/ ]', '_') + '.evtx')
            $out = & wevtutil.exe epl $c $file 2>&1
            if ($LASTEXITCODE -ne 0) { Write-TriageLog ("event log {0}: {1}" -f $c, ($out -join ' ')) }
        }
        Write-TriageLog ("exported {0} event logs" -f @(Get-ChildItem -LiteralPath $dest -Filter *.evtx).Count)
    }
}

# ---------------------------------------------------------------- finish

$elapsed = ((Get-Date) - $script:Started).TotalMinutes
Write-TriageLog ("collection finished in {0:n1} min" -f $elapsed)

$hashFile = Join-Path $OutputPath 'hashes.csv'
Get-ChildItem -LiteralPath $OutputPath -Recurse -File |
    Where-Object { $_.FullName -ne $hashFile -and $_.FullName -ne $LogFile } |
    ForEach-Object { [pscustomobject]@{ File = $_.FullName.Substring($OutputPath.Length + 1); SHA256 = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash } } |
    Export-Csv -LiteralPath $hashFile -NoTypeInformation -Encoding UTF8

if (-not $NoZip) {
    $zip = $OutputPath.TrimEnd('\') + '.zip'
    try {
        Compress-Archive -Path (Join-Path $OutputPath '*') -DestinationPath $zip -Force -ErrorAction Stop
        $zh = (Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash
        Write-Host ''
        Write-Host "Archive: $zip"
        Write-Host "SHA256:  $zh"
        Write-Host 'Record this hash in your case notes before moving the archive.'
    }
    catch { Write-TriageLog ("zip failed ({0}); the folder is complete." -f $_.Exception.Message) 'WARN' }
}

Write-Host ''
Write-Host 'Start with the Flags column in: processes, autoruns-registry, scheduled-tasks, services, startup-folders, unsigned-files.'
