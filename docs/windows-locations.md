# Windows: where malware lives

Three rules cover most of it:

1. **Malware goes where a normal user can write** (AppData, Temp, ProgramData, Public, Downloads).
2. **Malware needs a way to survive a reboot** (Run keys, Startup folders, scheduled tasks, services, WMI).
3. **Windows records what ran** (Prefetch, Amcache, event logs), even after the file is deleted.

`triage/windows/Invoke-Triage.ps1` checks every location on this page.

## Where malware gets dropped

| Path | Why |
|---|---|
| `C:\Users\<u>\AppData\Local\Temp\`, `C:\Windows\Temp\` | First-stage droppers, unpacked payloads |
| `C:\Users\<u>\AppData\Roaming\` | The usual install folder for commodity malware (RATs, stealers), often in a made-up vendor folder |
| `C:\Users\<u>\AppData\Local\` (incl. `Programs\`) | Same idea; per-user installs don't need admin |
| `C:\Users\<u>\AppData\LocalLow\` | Low-integrity location used by browser exploits |
| `C:\Users\<u>\Downloads\`, `Desktop\`, `Documents\` | Phishing lures: ISO, IMG, LNK, ZIP, OneNote, double extensions |
| `C:\ProgramData\` | Hidden by default and writable. Staging and persistence. |
| `C:\Users\Public\` | Writable by everyone; lateral-movement drops |
| `C:\$Recycle.Bin\`, `C:\PerfLogs\` | Hiding places. PerfLogs is normally empty. |
| `C:\Windows\Tasks\`, `C:\Windows\Tracing\`, `C:\Windows\System32\spool\drivers\color\` | Writable folders under `Windows\` that attackers use to get around AppLocker |

## Persistence

| Location | Notes |
|---|---|
| `HKLM\` and `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`, `RunOnce`, `RunOnceEx`, `Policies\Explorer\Run` (+ `WOW6432Node`) | The classics |
| `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon`: `Shell`, `Userinit` | Should be `explorer.exe` and `C:\Windows\system32\userinit.exe,` |
| `...\Image File Execution Options\<exe>\Debugger`, `...\SilentProcessExit\<exe>\MonitorProcess` | Hijack another program's launch or exit |
| `...\Windows NT\CurrentVersion\Windows\AppInit_DLLs` | DLL loaded into every GUI process |
| `HKLM\SYSTEM\CurrentControlSet\Control\Lsa`: `Authentication/Security/Notification Packages` | DLLs inside LSASS (password filters, SSPs) |
| `HKCU\Software\Classes\CLSID\{...}\InprocServer32` | Per-user COM hijack |
| Startup folders: `%AppData%\Microsoft\Windows\Start Menu\Programs\Startup\`, `C:\ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp\` | |
| `C:\Windows\System32\Tasks\` and `HKLM\...\Schedule\TaskCache\Tree` | Scheduled tasks. A Tree key without an `SD` value is a hidden task. |
| `HKLM\SYSTEM\CurrentControlSet\Services` | Services and drivers; check `ImagePath` and `Parameters\ServiceDll` |
| WMI `root\subscription` (`__EventFilter`, `CommandLineEventConsumer`, `ActiveScriptEventConsumer`) | Fileless persistence. The repository lives in `C:\Windows\System32\wbem\Repository\`. |
| PowerShell profiles (`$PROFILE` locations) | Runs whenever PowerShell starts |

## Evidence of execution

| Artifact | Location | Parse with |
|---|---|---|
| Prefetch | `C:\Windows\Prefetch\*.pf` | PECmd |
| Amcache | `C:\Windows\AppCompat\Programs\Amcache.hve` (locked: use Velociraptor or KAPE) | AmcacheParser |
| Shimcache | `SYSTEM` hive, `AppCompatCache` | AppCompatCacheParser, Chainsaw |
| Event logs | `C:\Windows\System32\winevt\Logs\` | Hayabusa, Chainsaw, EvtxECmd |
| PowerShell history | `%AppData%\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt` | Any text editor |
| Recent files | `%AppData%\Microsoft\Windows\Recent\*.lnk` | LECmd |
| Defender | `C:\ProgramData\Microsoft\Windows Defender\Support\`, `Get-MpThreatDetection` | |

## Event IDs worth knowing

| ID | Log | Meaning |
|---|---|---|
| 4624 / 4625 | Security | Logon success / failure (type 3 = network, 10 = RDP) |
| 4688 | Security | Process created (needs command-line auditing enabled) |
| 4698 / 4702 | Security | Scheduled task created / updated |
| 4720, 4728, 4732 | Security | Account created; added to a global or local group |
| 1102 | Security | Audit log cleared |
| 7045 | System | Service installed |
| 4104 | PowerShell/Operational | Script block logged |
| 1, 3, 11, 13 | Sysmon | Process create, network connect, file create, registry set |
