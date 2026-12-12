# Windows live triage: `Invoke-Triage.ps1`

A read-only PowerShell script that collects what you need to decide whether a Windows
machine is compromised. It runs on Windows PowerShell 5.1, which ships with Windows 10,
Windows 11 and Server 2016+, so nothing has to be installed on the suspect host.

## What it collects

Collection follows volatility order: the things that disappear first are collected first.

| Output | Contents |
|---|---|
| `system.json` | Host, OS, install and boot time, time zone, who collected and when (local and UTC) |
| `processes.csv` | Every process with parent, command line, path, signature, SHA-256 |
| `network.csv`, `dns-cache.csv` | TCP connections and UDP listeners with the owning process; DNS cache |
| `commands/` | `ipconfig /all`, `route print`, `arp -a`, `netstat -anob`, `quser`, SMB sessions, local admins |
| `autoruns-registry.csv` | Run/RunOnce (machine and every loaded user hive), Winlogon Shell/Userinit, AppInit_DLLs, BootExecute, LSA packages, IFEO debuggers, SilentProcessExit, per-user COM hijacks |
| `startup-folders.csv` | All-users and per-user Startup folders, with `.lnk` targets resolved |
| `scheduled-tasks.csv` | Every task action, its account, author and registration date, plus **hidden tasks** whose security descriptor was removed (the "Tarrask" technique) |
| `services.csv`, `drivers.csv` | Services (including the ServiceDll behind svchost services) and kernel drivers, with signatures |
| `wmi-persistence.csv` | WMI event filters, consumers and bindings in `root\subscription` |
| `local-users.csv` | Local accounts, last logon, password age |
| `unsigned-files.csv` | Executables, scripts, shortcuts and disk images in user-writable folders that are **not** validly signed |
| `prefetch.csv`, `prefetch/` | Prefetch file list (first and last run) and copies of the `.pf` files |
| `powershell-history/` | Each user's PSReadLine history |
| `defender-detections.csv` | Microsoft Defender detections, if Defender is active |
| `evtx/` | Exported event logs: Security, System, Application, PowerShell, Sysmon, Task Scheduler, RDP, Defender, WMI, BITS, WinRM, SMB |
| `hashes.csv`, `collection.log` | SHA-256 of every output file; what ran, how long it took and what failed |

## Running it

Run it elevated. Without admin rights the Security log, other users' data and some
service details are missing, and the script warns you about this.

**Locally, from removable media** (keeps output off the suspect disk):

```powershell
powershell -ExecutionPolicy Bypass -File E:\blue-team-kit\triage\windows\Invoke-Triage.ps1 -OutputPath E:\cases\INC1234
```

**Remotely, with PowerShell remoting.** This uses a network logon, so no reusable
credentials are left on the suspect host:

```powershell
$s = New-PSSession -ComputerName WS-0142
Invoke-Command -Session $s -FilePath .\Invoke-Triage.ps1 -ArgumentList 'C:\Windows\Temp\INC1234'
Copy-Item -FromSession $s -Path 'C:\Windows\Temp\INC1234.zip' -Destination .\cases\
Invoke-Command -Session $s { Remove-Item 'C:\Windows\Temp\INC1234*' -Recurse -Force }   # after you've verified the copy
Remove-PSSession $s
```

**Through an EDR's live-response shell:** most EDRs (Defender, CrowdStrike, Cortex,
SentinelOne) let you put a script on the host and run it with PowerShell. Use the
same command line as the local example.

### Options

| Parameter | Effect |
|---|---|
| `-OutputPath <dir>` | Where to write. Default: `.\triage-<HOST>-<timestamp>` |
| `-SkipEventLogs` | Skip the event-log export (faster and much smaller) |
| `-SkipFileSweep` | Skip the user-writable folder sweep. This is the slowest step on machines with large profiles |
| `-FileSweepDays <n>` | Only sweep files modified in the last *n* days. Default `0` sweeps everything |
| `-NoZip` | Leave a folder instead of a zip |

### What you get

With `-OutputPath E:\cases\INC1234`, the script writes the folder `E:\cases\INC1234\`
and then `E:\cases\INC1234.zip`, and prints the zip's SHA-256. Without `-OutputPath`,
both go in the current folder as `triage-<HOST>-<timestamp>`. The zip holds the
folder's contents with no top-level folder, so unpack it into a folder of its own:

```powershell
Expand-Archive C:\cases\INC1234.zip -DestinationPath C:\cases\INC1234
```

```bash
mkdir -p ~/cases/INC1234 && unzip -q INC1234.zip -d ~/cases/INC1234
```

Typical runtime is 2 to 10 minutes. The file sweep and signature checks take most of
it. Compress-Archive in Windows PowerShell 5.1 can't build zips over 2 GB. If the
event logs are huge, the zip step fails but the folder is still complete, and the log
says so.

## Reading the results

Do this on your analysis workstation, against the unpacked copy. Open the CSVs in Excel,
LibreOffice or [Timeline Explorer](https://ericzimmerman.github.io/). Most files are
already sorted with flagged rows at the top. Filter the **Flags** column to non-empty,
and work through the files in this order:

1. `processes.csv`: anything with `user-writable-path`, `signature:NotSigned` or `suspicious-cmdline`.
   Also check the `ParentName` column for odd pairs, such as `winword.exe` → `powershell.exe`.
2. `autoruns-registry.csv`, `scheduled-tasks.csv`, `services.csv`, `startup-folders.csv`,
   `wmi-persistence.csv`: these are persistence. Anything flagged, plus any non-Microsoft
   task, any `IFEO-Debugger`, `SilentProcessExit` or `UserCOM-*` row, and every
   `CommandLineEventConsumer` or `ActiveScriptEventConsumer`.
3. `unsigned-files.csv`, sorted newest first. Look at what appeared around the time of the alert.
4. Then put `evtx/` through Hayabusa (see [analysis](../../analysis/README.md#hayabusa-timeline-and-detections-start-here)).

[Where Windows malware lives](../../docs/windows-locations.md) explains each persistence
location, and the [glossary](../../docs/glossary.md) covers terms such as IFEO, Tarrask
and Authenticode.

What the flags mean:

| Flag | Meaning |
|---|---|
| `user-writable-path` | The binary or script is in AppData, Temp, ProgramData, Public, Downloads and similar. Many legitimate apps install per-user (Teams, Zoom, OneDrive), so this is a pointer, not a verdict. |
| `signature:<status>` | Not validly signed: `NotSigned`, `HashMismatch`, `NotTrusted`, `UnknownError`. `HashMismatch` on a file that should be signed is serious. |
| `target-missing` | The entry points to a file that no longer exists. Malware that cleaned up after itself often leaves this behind. |
| `suspicious-cmdline` | Encoded PowerShell, download cradles, hidden windows, execution-policy bypass, certutil/bitsadmin/mshta/regsvr32/rundll32 abuse |
| `double-extension` | e.g. `invoice.pdf.exe` |
| `hidden-task` | A scheduled task registered in TaskCache but with no security descriptor, so it's invisible to Task Scheduler and `schtasks` |

### Worked examples

| Row (abridged) | Verdict |
|---|---|
| `processes.csv`: `C:\Users\amy\AppData\Local\Microsoft\Teams\current\Teams.exe`, Signature `Valid`, Flags `user-writable-path` | Normal. Teams installs per-user and is validly signed by Microsoft. |
| `processes.csv`: `C:\Users\amy\AppData\Roaming\NvSmart.exe`, Signature `NotSigned`, parent `Flash_update.exe` from `Downloads` | Investigate. An NVIDIA-named binary has no business being unsigned in Roaming, and its parent came from Downloads. |
| `autoruns-registry.csv`: HKCU Run value `OneDrive` → `C:\Users\amy\AppData\Local\Microsoft\OneDrive\OneDrive.exe /background`, Signature `Valid` | Normal. |
| `autoruns-registry.csv`: HKCU Run value `Updater` → `powershell -w hidden -enc SQBFAFgA…`, Flags `suspicious-cmdline` | Malicious until proven otherwise. A hidden window running encoded PowerShell at every logon. |
| `scheduled-tasks.csv`: `\Microsoft\Windows\UpdateOrchestrator\Reboot`, Flags `target-missing` | Usually benign: some built-in tasks point at files that only exist on certain builds. Check the author and the registration date. |
| `scheduled-tasks.csv`: any row with Flags `hidden-task` | Serious. Legitimate software doesn't remove a task's security descriptor. |

To check a flagged file, copy its value from the `SHA256` column and search it on
[VirusTotal](https://www.virustotal.com/). Searching a hash reveals nothing about the
file. Don't upload the file itself if it might contain sensitive data.

## What it does not do

- It doesn't read locked files (Amcache.hve, NTUSER.DAT of logged-off users, `$MFT`) or
  capture memory. For those, use a Velociraptor offline collector or KAPE (see
  [analysis](../../analysis/README.md#deeper-collection-velociraptor-and-uac)), and a
  memory acquisition tool if memory matters.
- It doesn't copy executables. To scan a flagged file with YARA-X or Loki-RS, copy it
  off separately (see [what to scan](../../analysis/README.md#files-on-disk-yara-x-and-loki-rs)).
- Only **loaded** user hives are checked for Run keys, so users who aren't logged on are
  skipped. Their persistence shows up in Autoruns run offline or in a Velociraptor collection.
- It doesn't remediate. Collect first, decide later.
