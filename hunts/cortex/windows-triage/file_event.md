# Sigma hunts for Cortex XDR: windows-triage: file_event

87 hunts, highest level first. Back to [index](README.md).

## [CRITICAL] HackTool - Dumpert Process Dumper Default File

Detects the creation of the default dump file used by Outflank Dumpert tool. A process dumper, which dumps the lsass process memory

author: Florian Roth (Nextron Systems) | status: test | rule: `file/file_event/file_event_win_hktl_dumpert.yml` | id: `93d94efc-d7ad-4161-ad7d-1638c4f908d8` | tags: attack.credential-access, attack.t1003.001

False positives: Very unlikely

```sql
config case_sensitive = false | preset=xdr_file | filter event_type = ENUM.FILE and (agent_os_type = ENUM.AGENT_OS_WINDOWS and action_file_path contains "dumpert.dmp")
```

## [CRITICAL] HackTool - Inveigh Execution Artefacts

Detects the presence and execution of Inveigh via dropped artefacts

author: Nasreddine Bencherchali (Nextron Systems) | status: test | rule: `file/file_event/file_event_win_hktl_inveigh_artefacts.yml` | id: `bb09dd3e-2b78-4819-8e35-a7c1b874e449` | tags: attack.command-and-control, attack.t1219.002

False positives: Unlikely

```sql
config case_sensitive = false | preset=xdr_file | filter event_type = ENUM.FILE and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_file_path in ("*\Inveigh-Log.txt", "*\Inveigh-Cleartext.txt", "*\Inveigh-NTLMv1Users.txt", "*\Inveigh-NTLMv2Users.txt", "*\Inveigh-NTLMv1.txt", "*\Inveigh-NTLMv2.txt", "*\Inveigh-FormInput.txt", "*\Inveigh.dll", "*\Inveigh.exe", "*\Inveigh.ps1", "*\Inveigh-Relay.ps1")))
```

## [CRITICAL] HackTool - Mimikatz Kirbi File Creation

Detects the creation of files created by mimikatz such as ".kirbi", "mimilsa.log", etc.

author: Florian Roth (Nextron Systems), David ANDRE | status: test | rule: `file/file_event/file_event_win_hktl_mimikatz_files.yml` | id: `9e099d99-44c2-42b6-a6d8-54c3545cab29` | tags: attack.credential-access, attack.t1558

False positives: Unlikely

```sql
config case_sensitive = false | preset=xdr_file | filter event_type = ENUM.FILE and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_file_path in ("*.kirbi", "*mimilsa.log")))
```

## [CRITICAL] HackTool - QuarksPwDump Dump File

Detects a dump file written by QuarksPwDump password dumper

author: Florian Roth (Nextron Systems) | status: test | rule: `file/file_event/file_event_win_hktl_quarkspw_filedump.yml` | id: `847def9e-924d-4e90-b7c4-5f581395a2b4` | tags: attack.credential-access, attack.t1003.002

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_file | filter event_type = ENUM.FILE and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_file_path contains "\AppData\Local\Temp\SAM-" and action_file_path contains ".dmp"))
```

## [CRITICAL] Potential DCOM InternetExplorer.Application DLL Hijack

Detects potential DLL hijack of "iertutil.dll" found in the DCOM InternetExplorer.Application Class over the network

author: Roberto Rodriguez @Cyb3rWard0g, Open Threat Research (OTR), wagga | status: test | rule: `file/file_event/file_event_win_dcom_iertutil_dll_hijack.yml` | id: `2f7979ae-f82b-45af-ac1d-2b10e93b0baa` | tags: attack.lateral-movement, attack.t1021.002, attack.t1021.003

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_file | filter event_type = ENUM.FILE and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (actor_process_image_path = "System" and action_file_path contains "\Internet Explorer\iertutil.dll"))
```

## [CRITICAL] Wmiexec Default Output File

Detects the creation of the default output filename used by the wmiexec tool

author: Nasreddine Bencherchali (Nextron Systems) | status: test | rule: `file/file_event/file_event_win_wmiexec_default_filename.yml` | id: `8d5aca11-22b3-4f22-b7ba-90e60533e1fb` | tags: attack.lateral-movement, attack.execution, attack.t1047

False positives: Unlikely

```sql
config case_sensitive = false | preset=xdr_file | filter event_type = ENUM.FILE and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_file_path ~= "\\Windows\\__1\d{9}\.\d{1,7}$" or action_file_path ~= "C:\\__1\d{9}\.\d{1,7}$" or action_file_path ~= "D:\\__1\d{9}\.\d{1,7}$"))
```

## [CRITICAL] Wmiprvse Wbemcomn DLL Hijack - File

Detects a threat actor creating a file named `wbemcomn.dll` in the `C:\Windows\System32\wbem\` directory over the network and loading it for a WMI DLL Hijack scenario.

author: Roberto Rodriguez (Cyb3rWard0g), OTR (Open Threat Research) | status: test | rule: `file/file_event/file_event_win_wmiprvse_wbemcomn_dll_hijack.yml` | id: `614a7e17-5643-4d89-b6fe-f9df1a79641c` | tags: attack.execution, attack.t1047, attack.lateral-movement, attack.t1021.002

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_file | filter event_type = ENUM.FILE and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (actor_process_image_path = "System" and action_file_path contains "\wbem\wbemcomn.dll"))
```

## [HIGH] .RDP File Created By Uncommon Application

Detects creation of a file with an ".rdp" extension by an application that doesn't commonly create such files.

author: Nasreddine Bencherchali (Nextron Systems) | status: test | rule: `file/file_event/file_event_win_rdp_file_susp_creation.yml` | id: `fccfb43e-09a7-4bd2-8b37-a5a7df33386d` | tags: attack.stealth

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_file | filter event_type = ENUM.FILE and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_file_path contains ".rdp" and (actor_process_image_path in ("*\brave.exe", "*\CCleaner Browser\Application\CCleanerBrowser.exe", "*\chromium.exe", "*\firefox.exe", "*\Google\Chrome\Application\chrome.exe", "*\iexplore.exe", "*\microsoftedge.exe", "*\msedge.exe", "*\Opera.exe", "*\Vivaldi.exe", "*\Whale.exe", "*\olk.exe", "*\Outlook.exe", "*\RuntimeBroker.exe", "*\Thunderbird.exe", "*\Discord.exe", "*\Keybase.exe", "*\msteams.exe", "*\Slack.exe", "*\teams.exe"))))
```

## [HIGH] Adwind RAT / JRAT File Artifact

Detects javaw.exe in AppData folder as used by Adwind / JRAT

author: Florian Roth (Nextron Systems), Tom Ueltschi, Jonhnathan Ribeiro, oscd.community | status: test | rule: `file/file_event/file_event_win_mal_adwind.yml` | id: `0bcfabcb-7929-47f4-93d6-b33fb67d34d1` | tags: attack.execution, attack.t1059.005, attack.t1059.007

```sql
config case_sensitive = false | preset=xdr_file | filter event_type = ENUM.FILE and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((action_file_path contains "\AppData\Roaming\Oracle\bin\java" and action_file_path contains ".exe") or (action_file_path contains "\Retrive" and action_file_path contains ".vbs")))
```

## [HIGH] BloodHound Collection Files

Detects default file names outputted by the BloodHound collection tool SharpHound

author: C.J. May | status: test | rule: `file/file_event/file_event_win_bloodhound_collection.yml` | id: `02773bed-83bf-469f-b7ff-e676e7d78bab` | tags: attack.discovery, attack.t1087.001, attack.t1087.002, attack.t1482, attack.t1069.001, attack.t1069.002, attack.execution, attack.t1059.001

False positives: Some false positives may arise in some environment and this may require some tuning. Add additional filters or reduce level depending on the level of noise

```sql
config case_sensitive = false | preset=xdr_file | filter event_type = ENUM.FILE and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((action_file_path in ("*BloodHound.zip", "*_computers.json", "*_containers.json", "*_gpos.json", "*_groups.json", "*_ous.json", "*_users.json")) and (not (actor_process_image_path contains "\svchost.exe" and action_file_path contains "C:\Program Files\WindowsApps\Microsoft." and action_file_path contains "\pocket_containers.json"))))
```

## [HIGH] Creation Exe for Service with Unquoted Path

Adversaries may execute their own malicious payloads by hijacking vulnerable file path references.
Adversaries can take advantage of paths that lack surrounding quotations by placing an executable in a higher level directory within the path, so that Windows will choose the adversary's executable to launch.

author: frack113 | status: test | rule: `file/file_event/file_event_win_creation_unquoted_service_path.yml` | id: `8c3c76ca-8f8b-4b1d-aaf3-81aebcd367c9` | tags: attack.privilege-escalation, attack.persistence, attack.t1547.009

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_file | filter event_type = ENUM.FILE and (agent_os_type = ENUM.AGENT_OS_WINDOWS and action_file_path = "C:\program.exe")
```

## [HIGH] Cred Dump Tools Dropped Files

Files with well-known filenames (parts of credential dump software or files produced by them) creation

author: Teymur Kheirkhabarov, oscd.community | status: test | rule: `file/file_event/file_event_win_cred_dump_tools_dropped_files.yml` | id: `8fbf3271-1ef6-4e94-8210-03c2317947f6` | tags: attack.credential-access, attack.t1003.001, attack.t1003.002, attack.t1003.003, attack.t1003.004, attack.t1003.005

False positives: Legitimate Administrator using tool for password recovery

```sql
config case_sensitive = false | preset=xdr_file | filter event_type = ENUM.FILE and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((action_file_path in ("*\fgdump-log*", "*\kirbi*", "*\pwdump*", "*\pwhashes*", "*\wce_ccache*", "*\wce_krbtkts*")) or (action_file_path in ("*\cachedump.exe", "*\cachedump64.exe", "*\DumpExt.dll", "*\DumpSvc.exe", "*\Dumpy.exe", "*\fgexec.exe", "*\lsremora.dll", "*\lsremora64.dll", "*\NTDS.out", "*\procdump.exe", "*\procdump64.exe", "*\procdump64a.exe", "*\pstgdump.exe", "*\pwdump.exe", "*\SAM.out", "*\SECURITY.out", "*\servpw.exe", "*\servpw64.exe", "*\SYSTEM.out", "*\test.pwd", "*\wceaux.dll"))))
```

## [HIGH] DLL Search Order Hijackig Via Additional Space in Path

Detects when an attacker create a similar folder structure to windows system folders such as (Windows, Program Files...)
but with a space in order to trick DLL load search order and perform a "DLL Search Order Hijacking" attack

author: frack113, Nasreddine Bencherchali (Nextron Systems) | status: test | rule: `file/file_event/file_event_win_dll_sideloading_space_path.yml` | id: `b6f91281-20aa-446a-b986-38a92813a18f` | tags: attack.persistence, attack.privilege-escalation, attack.execution, attack.stealth, attack.t1574.001

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_file | filter event_type = ENUM.FILE and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((action_file_path in ("C:\Windows \*", "C:\Program Files \*", "C:\Program Files (x86) \*")) and action_file_path contains ".dll"))
```

## [HIGH] DPAPI Backup Keys And Certificate Export Activity IOC

Detects file names with specific patterns seen generated and used by tools such as Mimikatz and DSInternals related to exported or stolen DPAPI backup keys and certificates.

author: Nounou Mbeiri, Nasreddine Bencherchali (Nextron Systems) | status: test | rule: `file/file_event/file_event_win_susp_dpapi_backup_and_cert_export_ioc.yml` | id: `7892ec59-c5bb-496d-8968-e5d210ca3ac4` | tags: attack.credential-access, attack.t1555, attack.t1552.004

False positives: Unlikely

```sql
config case_sensitive = false | preset=xdr_file | filter event_type = ENUM.FILE and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((action_file_path in ("*ntds_capi_*", "*ntds_legacy_*", "*ntds_unknown_*")) and (action_file_path in ("*.cer", "*.key", "*.pfx", "*.pvk"))))
```

## [HIGH] File Creation In Suspicious Directory By Msdt.EXE

Detects msdt.exe creating files in suspicious directories which could be a sign of exploitation of either Follina or Dogwalk vulnerabilities

author: Vadim Varganov, Florian Roth (Nextron Systems) | status: test | rule: `file/file_event/file_event_win_msdt_susp_directories.yml` | id: `318557a5-150c-4c8d-b70e-a9910e199857` | tags: attack.privilege-escalation, attack.persistence, attack.t1547.001

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_file | filter event_type = ENUM.FILE and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (actor_process_image_path contains "\msdt.exe" and (action_file_path in ("*\Desktop\*", "*\Start Menu\Programs\Startup\*", "*C:\PerfLogs\*", "*C:\ProgramData\*", "*C:\Users\Public\*"))))
```

## [HIGH] File With Uncommon Extension Created By An Office Application

Detects the creation of files with an executable or script extension by an Office application.

author: Vadim Khrykov (ThreatIntel), Cyb3rEng (Rule), Nasreddine Bencherchali (Nextron Systems) | status: test | rule: `file/file_event/file_event_win_office_susp_file_extension.yml` | id: `c7a74c80-ba5a-486e-9974-ab9e682bc5e4` | tags: attack.t1204.002, attack.execution

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_file | filter event_type = ENUM.FILE and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (((actor_process_image_path in ("*\excel.exe", "*\msaccess.exe", "*\mspub.exe", "*\powerpnt.exe", "*\visio.exe", "*\winword.exe")) and (action_file_path in ("*.bat", "*.cmd", "*.com", "*.dll", "*.exe", "*.hta", "*.ocx", "*.proj", "*.ps1", "*.scf", "*.scr", "*.sys", "*.vbe", "*.vbs", "*.wsf", "*.wsh"))) and (not (action_file_path contains "\AppData\Local\assembly\tmp\" and action_file_path contains ".dll")) and (not (((action_file_path contains "C:\Users\" and action_file_path contains "\AppData\Local\Microsoft\Office\" and action_file_path contains "\WebServiceCache\AllUsers") and action_file_path contains ".com") or (actor_process_image_path contains "\winword.exe" and action_file_path contains "\AppData\Local\Temp\webexdelta\" and (action_file_path in ("*.dll", "*.exe"))) or ((action_file_path contains "C:\Users\" and action_file_path contains "\AppData\Local\Microsoft\Office\" and action_file_path contains "\BackstageInAppNavCache\") and action_file_path contains ".com")))))
```

## [HIGH] HackTool - CrackMapExec File Indicators

Detects file creation events with filename patterns used by CrackMapExec.

author: Nasreddine Bencherchali (Nextron Systems) | status: test | rule: `file/file_event/file_event_win_hktl_crackmapexec_indicators.yml` | id: `736ffa74-5f6f-44ca-94ef-1c0df4f51d2a` | tags: attack.credential-access, attack.t1003.001

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_file | filter event_type = ENUM.FILE and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_file_path contains "C:\Windows\Temp\" and ((action_file_path in ("*\temp.ps1", "*\msol.ps1")) or (action_file_path ~= "\\[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\.txt$" or action_file_path ~= "\\[a-zA-Z]{8}\.tmp$"))))
```

## [HIGH] HackTool - NPPSpy Hacktool Usage

Detects the use of NPPSpy hacktool that stores cleartext passwords of users that logged in to a local file

author: Florian Roth (Nextron Systems) | status: test | rule: `file/file_event/file_event_win_hktl_nppspy.yml` | id: `cad1fe90-2406-44dc-bd03-59d0b58fe722` | tags: attack.credential-access

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_file | filter event_type = ENUM.FILE and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_file_path in ("*\NPPSpy.txt", "*\NPPSpy.dll")))
```

## [HIGH] HackTool - Potential Remote Credential Dumping Activity Via CrackMapExec Or Impacket-Secretsdump

Detects default filenames output from the execution of CrackMapExec and Impacket-secretsdump against an endpoint.

author: SecurityAura | status: test | rule: `file/file_event/file_event_win_hktl_remote_cred_dump.yml` | id: `6e2a900a-ced9-4e4a-a9c2-13e706f9518a` | tags: attack.credential-access, attack.t1003

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_file | filter event_type = ENUM.FILE and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (actor_process_image_path contains "\svchost.exe" and action_file_path ~= "\\Windows\\System32\\[a-zA-Z0-9]{8}\.tmp$"))
```

## [HIGH] HackTool - Powerup Write Hijack DLL

Powerup tool's Write Hijack DLL exploits DLL hijacking for privilege escalation.
In it's default mode, it builds a self deleting .bat file which executes malicious command.
The detection rule relies on creation of the malicious bat file (debug.bat by default).

author: Subhash Popuri (@pbssubhash) | status: test | rule: `file/file_event/file_event_win_hktl_powerup_dllhijacking.yml` | id: `602a1f13-c640-4d73-b053-be9a2fa58b96` | tags: attack.persistence, attack.privilege-escalation, attack.execution, attack.stealth, attack.t1574.001

False positives: Any powershell script that creates bat files

```sql
config case_sensitive = false | preset=xdr_file | filter event_type = ENUM.FILE and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((actor_process_image_path in ("*\powershell.exe", "*\pwsh.exe")) and action_file_path contains ".bat"))
```

## [HIGH] HackTool - RemoteKrbRelay SMB Relay Secrets Dump Module Indicators

Detects the creation of file with specific names used by RemoteKrbRelay SMB Relay attack module.

author: Nasreddine Bencherchali (Nextron Systems) | status: test | rule: `file/file_event/file_event_win_hktl_krbrelay_remote_ioc.yml` | id: `3ab79e90-9fab-4cdf-a7b2-6522bc742adb` | tags: attack.command-and-control, attack.t1219.002

False positives: Unlikely

```sql
config case_sensitive = false | preset=xdr_file | filter event_type = ENUM.FILE and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_file_path in ("*:\windows\temp\sam.tmp", "*:\windows\temp\sec.tmp", "*:\windows\temp\sys.tmp")))
```

## [HIGH] HackTool - SafetyKatz Dump Indicator

Detects default lsass dump filename generated by SafetyKatz.

author: Markus Neis | status: test | rule: `file/file_event/file_event_win_hktl_safetykatz.yml` | id: `e074832a-eada-4fd7-94a1-10642b130e16` | tags: attack.credential-access, attack.t1003.001

False positives: Rare legitimate files with similar filename structure

```sql
config case_sensitive = false | preset=xdr_file | filter event_type = ENUM.FILE and (agent_os_type = ENUM.AGENT_OS_WINDOWS and action_file_path contains "\Temp\debug.bin")
```

## [HIGH] HackTool - Typical HiveNightmare SAM File Export

Detects files written by the different tools that exploit HiveNightmare

author: Florian Roth (Nextron Systems) | status: test | rule: `file/file_event/file_event_win_hktl_hivenightmare_file_exports.yml` | id: `6ea858a8-ba71-4a12-b2cc-5d83312404c7` | tags: attack.credential-access, attack.t1552.001

False positives: Files that accidentally contain these strings

```sql
config case_sensitive = false | preset=xdr_file | filter event_type = ENUM.FILE and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((action_file_path in ("*\hive_sam_*", "*\SAM-2021-*", "*\SAM-2022-*", "*\SAM-2023-*", "*\SAM-haxx*", "*\Sam.save*")) or action_file_path = "C:\windows\temp\sam"))
```

## [HIGH] Hijack Legit RDP Session to Move Laterally

Detects the usage of tsclient share to place a backdoor on the RDP source machine's startup folder

author: Samir Bousseaden | status: test | rule: `file/file_event/file_event_win_tsclient_filewrite_startup.yml` | id: `52753ea4-b3a0-4365-910d-36cff487b789` | tags: attack.command-and-control, attack.t1219.002

False positives: Unlikely

```sql
config case_sensitive = false | preset=xdr_file | filter event_type = ENUM.FILE and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (actor_process_image_path contains "\mstsc.exe" and action_file_path contains "\Microsoft\Windows\Start Menu\Programs\Startup\"))
```

## [HIGH] ISO File Created Within Temp Folders

Detects the creation of a ISO file in the Outlook temp folder or in the Appdata temp folder. Typical of Qakbot TTP from end-July 2022.

author: @sam0x90 | status: test | rule: `file/file_event/file_event_win_iso_file_mount.yml` | id: `2f9356ae-bf43-41b8-b858-4496d83b2acb` | tags: attack.initial-access, attack.t1566.001

False positives: Potential FP by sysadmin opening a zip file containing a legitimate ISO file

```sql
config case_sensitive = false | preset=xdr_file | filter event_type = ENUM.FILE and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (((action_file_path contains "\AppData\Local\Temp\" and action_file_path contains ".zip\") and action_file_path contains ".iso") or (action_file_path contains "\AppData\Local\Microsoft\Windows\INetCache\Content.Outlook\" and action_file_path contains ".iso")))
```

## [HIGH] LSASS Process Dump Artefact In CrashDumps Folder

Detects the presence of an LSASS dump file in the "CrashDumps" folder. This could be a sign of LSASS credential dumping. Techniques such as the LSASS Shtinkering have been seen abusing the Windows Error Reporting to dump said process.

author: @pbssubhash | status: test | rule: `file/file_event/file_event_win_lsass_shtinkering.yml` | id: `6902955a-01b7-432c-b32a-6f5f81d8f625` | tags: attack.credential-access, attack.t1003.001

False positives: Rare legitimate dump of the process by the operating system due to a crash of lsass

```sql
config case_sensitive = false | preset=xdr_file | filter event_type = ENUM.FILE and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_file_path contains "C:\Windows\System32\config\systemprofile\AppData\Local\CrashDumps\" and action_file_path contains "lsass.exe." and action_file_path contains ".dmp"))
```

## [HIGH] LSASS Process Memory Dump Creation Via Taskmgr.EXE

Detects the creation of an "lsass.dmp" file by the taskmgr process. This indicates a manual dumping of the LSASS.exe process memory using Windows Task Manager.

author: Swachchhanda Shrawan Poudel | status: test | rule: `file/file_event/file_event_win_taskmgr_lsass_dump.yml` | id: `69ca12af-119d-44ed-b50f-a47af0ebc364` | tags: attack.credential-access, attack.t1003.001

False positives: Rare case of troubleshooting by an administrator or support that has to be investigated regardless

```sql
config case_sensitive = false | preset=xdr_file | filter event_type = ENUM.FILE and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((actor_process_image_path in ("*:\Windows\system32\taskmgr.exe", "*:\Windows\SysWOW64\taskmgr.exe")) and (action_file_path contains "\AppData\Local\Temp\" and action_file_path contains "\lsass" and action_file_path contains ".DMP")))
```

## [HIGH] LSASS Process Memory Dump Files

Detects creation of files with names used by different memory dumping tools to create a memory dump of the LSASS process memory, which contains user credentials.

author: Florian Roth (Nextron Systems) | status: test | rule: `file/file_event/file_event_win_lsass_default_dump_file_names.yml` | id: `a5a2d357-1ab8-4675-a967-ef9990a59391` | tags: attack.credential-access, attack.t1003.001

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_file | filter event_type = ENUM.FILE and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((action_file_path in ("*\Andrew.dmp", "*\Coredump.dmp", "*\lsass.dmp", "*\lsass.rar", "*\lsass.zip", "*\NotLSASS.zip", "*\PPLBlade.dmp", "*\rustive.dmp")) or (action_file_path in ("*\lsass_2*", "*\lsassdmp*", "*\lsassdump*")) or (action_file_path contains "\lsass" and action_file_path contains ".dmp") or (action_file_path contains "SQLDmpr" and action_file_path contains ".mdmp") or ((action_file_path in ("*\nanodump*", "*\proc_*")) and action_file_path contains ".dmp")))
```

## [HIGH] Legitimate Application Dropped Archive

Detects programs on a Windows system that should not write an archive to disk

author: frack113, Florian Roth | status: test | rule: `file/file_event/file_event_win_susp_legitimate_app_dropping_archive.yml` | id: `654fcc6d-840d-4844-9b07-2c3300e54a26` | tags: attack.stealth, attack.t1218

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_file | filter event_type = ENUM.FILE and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((actor_process_image_path in ("*\winword.exe", "*\excel.exe", "*\powerpnt.exe", "*\msaccess.exe", "*\mspub.exe", "*\eqnedt32.exe", "*\visio.exe", "*\wordpad.exe", "*\wordview.exe", "*\certutil.exe", "*\certoc.exe", "*\CertReq.exe", "*\Desktopimgdownldr.exe", "*\esentutl.exe", "*\finger.exe", "*\notepad.exe", "*\AcroRd32.exe", "*\RdrCEF.exe", "*\mshta.exe", "*\hh.exe")) and (action_file_path in ("*.zip", "*.rar", "*.7z", "*.diagcab", "*.appx"))))
```

## [HIGH] Legitimate Application Dropped Executable

Detects LOLBINs and applications that should not legitimately drop executable or executable-equivalent files to disk.
This may indicate malware staging, process injection, or abuse of a trusted binary for payload delivery.

author: frack113, Florian Roth (Nextron Systems) | status: test | rule: `file/file_event/file_event_win_susp_legitimate_app_dropping_exe.yml` | id: `f0540f7e-2db3-4432-b9e0-3965486744bc` | tags: attack.stealth, attack.t1218

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_file | filter event_type = ENUM.FILE and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((actor_process_image_path in ("*\eqnedt32.exe", "*\wordpad.exe", "*\wordview.exe", "*\certutil.exe", "*\certoc.exe", "*\CertReq.exe", "*\Desktopimgdownldr.exe", "*\esentutl.exe", "*\mshta.exe", "*\AcroRd32.exe", "*\RdrCEF.exe", "*\hh.exe", "*\finger.exe")) and (action_file_path in ("*.com", "*.dll", "*.exe", "*.jar", "*.ocx", "*.pyc"))))
```

## [HIGH] Legitimate Application Dropped Script

Detects LOLBINs and applications that should not legitimately drop script files to disk.
This may indicate malware staging or abuse of a trusted binary for script-based code execution.

author: frack113, Florian Roth (Nextron Systems) | status: test | rule: `file/file_event/file_event_win_susp_legitimate_app_dropping_script.yml` | id: `7d604714-e071-49ff-8726-edeb95a70679` | tags: attack.stealth, attack.t1218

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_file | filter event_type = ENUM.FILE and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (((actor_process_image_path in ("*\eqnedt32.exe", "*\wordpad.exe", "*\wordview.exe", "*\certutil.exe", "*\certoc.exe", "*\CertReq.exe", "*\Desktopimgdownldr.exe", "*\esentutl.exe", "*\mshta.exe", "*\AcroRd32.exe", "*\RdrCEF.exe", "*\hh.exe", "*\finger.exe")) and (action_file_path in ("*.bat", "*.chm", "*.csproj", "*.hta", "*.js", "*.jse", "*.proj", "*.ps1", "*.py", "*.scf", "*.vbe", "*.vbs", "*.wsf", "*.wsh"))) and (not (actor_process_image_path contains "\mshta.exe" and action_file_path contains ".hta"))))
```

## [HIGH] LiveKD Driver Creation By Uncommon Process

Detects the creation of the LiveKD driver by a process image other than "livekd.exe".

author: Nasreddine Bencherchali (Nextron Systems) | status: test | rule: `file/file_event/file_event_win_sysinternals_livekd_driver_susp_creation.yml` | id: `059c5af9-5131-4d8d-92b2-de4ad6146712` | tags: attack.privilege-escalation, attack.stealth

False positives: Administrators might rename LiveKD before its usage which could trigger this. Add additional names you use to the filter

```sql
config case_sensitive = false | preset=xdr_file | filter event_type = ENUM.FILE and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_file_path = "C:\Windows\System32\drivers\LiveKdD.SYS" and (not (actor_process_image_path in ("*\livekd.exe", "*\livek64.exe")))))
```

## [HIGH] LiveKD Kernel Memory Dump File Created

Detects the creation of a file that has the same name as the default LiveKD kernel memory dump.

author: Nasreddine Bencherchali (Nextron Systems) | status: test | rule: `file/file_event/file_event_win_sysinternals_livekd_default_dump_name.yml` | id: `814ddeca-3d31-4265-8e07-8cc54fb44903` | tags: attack.privilege-escalation, attack.stealth

False positives: In rare occasions administrators might leverage LiveKD to perform live kernel debugging. This should not be allowed on production systems. Investigate and apply additional filters where necessary.

```sql
config case_sensitive = false | preset=xdr_file | filter event_type = ENUM.FILE and (agent_os_type = ENUM.AGENT_OS_WINDOWS and action_file_path = "C:\Windows\livekd.dmp")
```

## [HIGH] Malicious DLL File Dropped in the Teams or OneDrive Folder

Detects creation of a malicious DLL file in the location where the OneDrive or Team applications
Upon execution of the Teams or OneDrive application, the dropped malicious DLL file ("iphlpapi.dll") is sideloaded

author: frack113 | status: test | rule: `file/file_event/file_event_win_iphlpapi_dll_sideloading.yml` | id: `1908fcc1-1b92-4272-8214-0fbaf2fa5163` | tags: attack.persistence, attack.privilege-escalation, attack.execution, attack.stealth, attack.t1574.001

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_file | filter event_type = ENUM.FILE and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_file_path contains "iphlpapi.dll" and action_file_path contains "\AppData\Local\Microsoft"))
```

## [HIGH] Malicious PowerShell Scripts - FileCreation

Detects the creation of known offensive powershell scripts used for exploitation

author: Markus Neis, Nasreddine Bencherchali (Nextron Systems), Mustafa Kaan Demir, Georg Lauenstein | status: test | rule: `file/file_event/file_event_win_powershell_exploit_scripts.yml` | id: `f331aa1f-8c53-4fc3-b083-cc159bc971cb` | tags: attack.execution, attack.t1059.001

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_file | filter event_type = ENUM.FILE and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((action_file_path in ("*\Add-ConstrainedDelegationBackdoor.ps1", "*\Add-Exfiltration.ps1", "*\Add-Persistence.ps1", "*\Add-RegBackdoor.ps1", "*\Add-RemoteRegBackdoor.ps1", "*\Add-ScrnSaveBackdoor.ps1", "*\ADRecon.ps1", "*\AzureADRecon.ps1", "*\BadSuccessor.ps1", "*\Check-VM.ps1", "*\ConvertTo-ROT13.ps1", "*\Copy-VSS.ps1", "*\Create-MultipleSessions.ps1", "*\DNS_TXT_Pwnage.ps1", "*\dnscat2.ps1", "*\Do-Exfiltration.ps1", "*\DomainPasswordSpray.ps1", "*\Download_Execute.ps1", "*\Download-Execute-PS.ps1", "*\Enable-DuplicateToken.ps1", "*\Enabled-DuplicateToken.ps1", "*\Execute-Command-MSSQL.ps1", "*\Execute-DNSTXT-Code.ps1", "*\Execute-OnTime.ps1", "*\ExetoText.ps1", "*\Exploit-Jboss.ps1", "*\Find-AVSignature.ps1", "*\Find-Fruit.ps1", "*\Find-GPOLocation.ps1", "*\Find-TrustedDocuments.ps1", "*\FireBuster.ps1", "*\FireListener.ps1", "*\Get-ApplicationHost.ps1", "*\Get-ChromeDump.ps1", "*\Get-ClipboardContents.ps1", "*\Get-ComputerDetail.ps1", "*\Get-FoxDump.ps1", "*\Get-GPPAutologon.ps1", "*\Get-GPPPassword.ps1", "*\Get-IndexedItem.ps1", "*\Get-Keystrokes.ps1", "*\Get-LSASecret.ps1", "*\Get-MicrophoneAudio.ps1", "*\Get-PassHashes.ps1", "*\Get-PassHints.ps1", "*\Get-RegAlwaysInstallElevated.ps1", "*\Get-RegAutoLogon.ps1", "*\Get-RickAstley.ps1", "*\Get-Screenshot.ps1", "*\Get-SecurityPackages.ps1", "*\Get-ServiceFilePermission.ps1", "*\Get-ServicePermission.ps1", "*\Get-ServiceUnquoted.ps1", "*\Get-SiteListPassword.ps1", "*\Get-System.ps1", "*\Get-TimedScreenshot.ps1", "*\Get-UnattendedInstallFile.ps1", "*\Get-Unconstrained.ps1", "*\Get-USBKeystrokes.ps1", "*\Get-VaultCredential.ps1", "*\Get-VulnAutoRun.ps1", "*\Get-VulnSchTask.ps1", "*\Get-WebConfig.ps1", "*\Get-WebCredentials.ps1", "*\Get-WLAN-Keys.ps1", "*\Gupt-Backdoor.ps1", "*\HTTP-Backdoor.ps1", "*\HTTP-Login.ps1", "*\Install-ServiceBinary.ps1", "*\Install-SSP.ps1", "*\Invoke-ACLScanner.ps1", "*\Invoke-ADSBackdoor.ps1", "*\Invoke-AmsiBypass.ps1", "*\Invoke-ARPScan.ps1", "*\Invoke-BackdoorLNK.ps1", "*\Invoke-BadPotato.ps1", "*\Invoke-BetterSafetyKatz.ps1", "*\Invoke-BruteForce.ps1", "*\Invoke-BypassUAC.ps1", "*\Invoke-Carbuncle.ps1", "*\Invoke-Certify.ps1", "*\Invoke-ConPtyShell.ps1", "*\Invoke-CredentialInjection.ps1", "*\Invoke-CredentialsPhish.ps1", "*\Invoke-DAFT.ps1", "*\Invoke-DCSync.ps1", "*\Invoke-Decode.ps1", "*\Invoke-DinvokeKatz.ps1", "*\Invoke-DllInjection.ps1", "*\Invoke-DNSExfiltrator.ps1", "*\Invoke-DNSUpdate.ps1", "*\Invoke-DowngradeAccount.ps1", "*\Invoke-EgressCheck.ps1", "*\Invoke-Encode.ps1", "*\Invoke-EventViewer.ps1", "*\Invoke-Eyewitness.ps1", "*\Invoke-FakeLogonScreen.ps1", "*\Invoke-Farmer.ps1", "*\Invoke-Get-RBCD-Threaded.ps1", "*\Invoke-Gopher.ps1", "*\Invoke-Grouper2.ps1", "*\Invoke-Grouper3.ps1", "*\Invoke-HandleKatz.ps1", "*\Invoke-Interceptor.ps1", "*\Invoke-Internalmonologue.ps1", "*\Invoke-Inveigh.ps1", "*\Invoke-InveighRelay.ps1", "*\Invoke-JSRatRegsvr.ps1", "*\Invoke-JSRatRundll.ps1", "*\Invoke-KrbRelay.ps1", "*\Invoke-KrbRelayUp.ps1", "*\Invoke-LdapSignCheck.ps1", "*\Invoke-Lockless.ps1", "*\Invoke-MalSCCM.ps1", "*\Invoke-Mimikatz.ps1", "*\Invoke-MimikatzWDigestDowngrade.ps1", "*\Invoke-Mimikittenz.ps1", "*\Invoke-MITM6.ps1", "*\Invoke-NanoDump.ps1", "*\Invoke-NetRipper.ps1", "*\Invoke-NetworkRelay.ps1", "*\Invoke-NinjaCopy.ps1", "*\Invoke-OxidResolver.ps1", "*\Invoke-P0wnedshell.ps1", "*\Invoke-P0wnedshellx86.ps1", "*\Invoke-Paranoia.ps1", "*\Invoke-PortScan.ps1", "*\Invoke-PoshRatHttp.ps1", "*\Invoke-PoshRatHttps.ps1", "*\Invoke-PostExfil.ps1", "*\Invoke-PowerDump.ps1", "*\Invoke-PowerDPAPI.ps1", "*\Invoke-PowerShellIcmp.ps1", "*\Invoke-PowerShellTCP.ps1", "*\Invoke-PowerShellTcpOneLine.ps1", "*\Invoke-PowerShellTcpOneLineBind.ps1", "*\Invoke-PowerShellUdp.ps1", "*\Invoke-PowerShellUdpOneLine.ps1", "*\Invoke-PowerShellWMI.ps1", "*\Invoke-PowerThIEf.ps1", "*\Invoke-PPLDump.ps1", "*\Invoke-Prasadhak.ps1", "*\Invoke-PsExec.ps1", "*\Invoke-PsGcat.ps1", "*\Invoke-PsGcatAgent.ps1", "*\Invoke-PSInject.ps1", "*\Invoke-PsUaCme.ps1", "*\Invoke-ReflectivePEInjection.ps1", "*\Invoke-ReverseDNSLookup.ps1", "*\Invoke-Rubeus.ps1", "*\Invoke-RunAs.ps1", "*\Invoke-SafetyKatz.ps1", "*\Invoke-SauronEye.ps1", "*\Invoke-SCShell.ps1", "*\Invoke-Seatbelt.ps1", "*\Invoke-ServiceAbuse.ps1", "*\Invoke-SessionGopher.ps1", "*\Invoke-ShellCode.ps1", "*\Invoke-SMBScanner.ps1", "*\Invoke-Snaffler.ps1", "*\Invoke-Spoolsample.ps1", "*\Invoke-SSHCommand.ps1", "*\Invoke-SSIDExfil.ps1", "*\Invoke-StandIn.ps1", "*\Invoke-StickyNotesExtract.ps1", "*\Invoke-Tater.ps1", "*\Invoke-Thunderfox.ps1", "*\Invoke-ThunderStruck.ps1", "*\Invoke-TokenManipulation.ps1", "*\Invoke-Tokenvator.ps1", "*\Invoke-TotalExec.ps1", "*\Invoke-UrbanBishop.ps1", "*\Invoke-UserHunter.ps1", "*\Invoke-VoiceTroll.ps1", "*\Invoke-Whisker.ps1", "*\Invoke-WinEnum.ps1", "*\Invoke-winPEAS.ps1", "*\Invoke-WireTap.ps1", "*\Invoke-WmiCommand.ps1", "*\Invoke-WScriptBypassUAC.ps1", "*\Invoke-Zerologon.ps1", "*\Keylogger.ps1", "*\MailRaider.ps1", "*\New-HoneyHash.ps1", "*\OfficeMemScraper.ps1", "*\Offline_Winpwn.ps1", "*\Out-CHM.ps1", "*\Out-DnsTxt.ps1", "*\Out-Excel.ps1", "*\Out-HTA.ps1", "*\Out-Java.ps1", "*\Out-JS.ps1", "*\Out-Minidump.ps1", "*\Out-RundllCommand.ps1", "*\Out-SCF.ps1", "*\Out-SCT.ps1", "*\Out-Shortcut.ps1", "*\Out-WebQuery.ps1", "*\Out-Word.ps1", "*\Parse_Keys.ps1", "*\Port-Scan.ps1", "*\PowerBreach.ps1", "*\powercat.ps1", "*\Powermad.ps1", "*\PowerRunAsSystem.psm1", "*\PowerSharpPack.ps1", "*\PowerUp.ps1", "*\PowerUpSQL.ps1", "*\PowerView.ps1", "*\PSAsyncShell.ps1", "*\RemoteHashRetrieval.ps1", "*\Remove-Persistence.ps1", "*\Remove-PoshRat.ps1", "*\Remove-Update.ps1", "*\Run-EXEonRemote.ps1", "*\Schtasks-Backdoor.ps1", "*\Set-DCShadowPermissions.ps1", "*\Set-MacAttribute.ps1", "*\Set-RemotePSRemoting.ps1", "*\Set-RemoteWMI.ps1", "*\Set-Wallpaper.ps1", "*\Show-TargetScreen.ps1", "*\Speak.ps1", "*\Start-CaptureServer.ps1", "*\Start-WebcamRecorder.ps1", "*\StringToBase64.ps1", "*\TexttoExe.ps1", "*\Veeam-Get-Creds.ps1", "*\VolumeShadowCopyTools.ps1", "*\WinPwn.ps1", "*\WSUSpendu.ps1")) or (action_file_path contains "Invoke-Sharp" and action_file_path contains ".ps1")))
```

## [HIGH] NTDS Exfiltration Filename Patterns

Detects creation of files with specific name patterns seen used in various tools that export the NTDS.DIT for exfiltration.

author: Florian Roth (Nextron Systems) | status: test | rule: `file/file_event/file_event_win_ntds_exfil_tools.yml` | id: `3a8da4e0-36c1-40d2-8b29-b3e890d5172a` | tags: attack.credential-access, attack.t1003.003

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_file | filter event_type = ENUM.FILE and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_file_path in ("*\All.cab", "*.ntds.cleartext")))
```

## [HIGH] NTDS.DIT Creation By Uncommon Parent Process

Detects creation of a file named "ntds.dit" (Active Directory Database) by an uncommon parent process or directory

author: Florian Roth (Nextron Systems) | status: test | rule: `file/file_event/file_event_win_ntds_dit_uncommon_parent_process.yml` | id: `4e7050dd-e548-483f-b7d6-527ab4fa784d` | tags: attack.credential-access, attack.t1003.003

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_file | filter event_type = ENUM.FILE and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_file_path contains "\ntds.dit" and ((causality_actor_process_image_path in ("*\cscript.exe", "*\httpd.exe", "*\nginx.exe", "*\php-cgi.exe", "*\powershell.exe", "*\pwsh.exe", "*\w3wp.exe", "*\wscript.exe")) or (causality_actor_process_image_path in ("*\apache*", "*\tomcat*", "*\AppData\*", "*\Temp\*", "*\Public\*", "*\PerfLogs\*")))))
```

## [HIGH] NTDS.DIT Creation By Uncommon Process

Detects creation of a file named "ntds.dit" (Active Directory Database) by an uncommon process or a process located in a suspicious directory

author: Florian Roth (Nextron Systems), Nasreddine Bencherchali (Nextron Systems) | status: test | rule: `file/file_event/file_event_win_ntds_dit_uncommon_process.yml` | id: `11b1ed55-154d-4e82-8ad7-83739298f720` | tags: attack.credential-access, attack.t1003.002, attack.t1003.003

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_file | filter event_type = ENUM.FILE and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_file_path contains "\ntds.dit" and ((actor_process_image_path in ("*\cmd.exe", "*\cscript.exe", "*\mshta.exe", "*\powershell.exe", "*\pwsh.exe", "*\regsvr32.exe", "*\rundll32.exe", "*\wscript.exe", "*\wsl.exe", "*\wt.exe")) or (actor_process_image_path in ("*\AppData\*", "*\Temp\*", "*\Public\*", "*\PerfLogs\*")))))
```

## [HIGH] Octopus Scanner Malware

Detects Octopus Scanner Malware.

author: NVISO | status: test | rule: `file/file_event/file_event_win_mal_octopus_scanner.yml` | id: `805c55d9-31e6-4846-9878-c34c75054fe9` | tags: attack.initial-access, attack.t1195, attack.t1195.001

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_file | filter event_type = ENUM.FILE and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_file_path in ("*\AppData\Local\Microsoft\Cache134.dat", "*\AppData\Local\Microsoft\ExplorerSync.db")))
```

## [HIGH] Office Macro File Creation From Suspicious Process

Detects the creation of a office macro file from a a suspicious process

author: frack113, Nasreddine Bencherchali (Nextron Systems) | status: test | rule: `file/file_event/file_event_win_office_macro_files_from_susp_process.yml` | id: `b1c50487-1967-4315-a026-6491686d860e` | tags: attack.initial-access, attack.t1566.001

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_file | filter event_type = ENUM.FILE and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (((actor_process_image_path in ("*\cscript.exe", "*\mshta.exe", "*\regsvr32.exe", "*\rundll32.exe", "*\wscript.exe")) or (causality_actor_process_image_path in ("*\cscript.exe", "*\mshta.exe", "*\regsvr32.exe", "*\rundll32.exe", "*\wscript.exe"))) and (action_file_path in ("*.docm", "*.dotm", "*.xlsm", "*.xltm", "*.potm", "*.pptm"))))
```

## [HIGH] PCRE.NET Package Temp Files

Detects processes creating temp files related to PCRE.NET package

author: Roberto Rodriguez (Cyb3rWard0g), OTR (Open Threat Research) | status: test | rule: `file/file_event/file_event_win_pcre_net_temp_file.yml` | id: `6e90ae7a-7cd3-473f-a035-4ebb72d961da` | tags: attack.execution, attack.t1059

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_file | filter event_type = ENUM.FILE and (agent_os_type = ENUM.AGENT_OS_WINDOWS and action_file_path contains "\AppData\Local\Temp\ba9ea7344a4a5f591d6e5dc32a13494b\")
```

## [HIGH] PDF File Created By RegEdit.EXE

Detects the creation of a file with the ".pdf" extension by the "RegEdit.exe" process.
This indicates that a user is trying to print/save a registry key as a PDF in order to potentially extract sensitive information and bypass defenses.

author: Nasreddine Bencherchali (Nextron Systems) | status: test | rule: `file/file_event/file_event_win_regedit_print_as_pdf.yml` | id: `145095eb-e273-443b-83d0-f9b519b7867b` | tags: attack.stealth

False positives: Unlikely

```sql
config case_sensitive = false | preset=xdr_file | filter event_type = ENUM.FILE and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (actor_process_image_path contains "\regedit.exe" and action_file_path contains ".pdf"))
```

## [HIGH] PSEXEC Remote Execution File Artefact

Detects creation of the PSEXEC key file. Which is created anytime a PsExec command is executed. It gets written to the file system and will be recorded in the USN Journal on the target system

author: Nasreddine Bencherchali (Nextron Systems) | status: test | rule: `file/file_event/file_event_win_sysinternals_psexec_service_key.yml` | id: `304afd73-55a5-4bb9-8c21-0b1fc84ea9e4` | tags: attack.lateral-movement, attack.privilege-escalation, attack.execution, attack.persistence, attack.t1136.002, attack.t1543.003, attack.t1570, attack.s0029

False positives: Unlikely

```sql
config case_sensitive = false | preset=xdr_file | filter event_type = ENUM.FILE and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_file_path contains "C:\Windows\PSEXEC-" and action_file_path contains ".key"))
```

## [HIGH] Potential File Extension Spoofing Using Right-to-Left Override

Detects suspicious filenames that contain a right-to-left override character and a potentially spoofed file extensions.

author: Jonathan Peters (Nextron Systems), Florian Roth (Nextron Systems), Swachchhanda Shrawan Poudel (Nextron Systems) | status: test | rule: `file/file_event/file_event_win_susp_right_to_left_override_extension_spoofing.yml` | id: `979baf41-ca44-4540-9d0c-4fcef3b5a3a4` | tags: attack.execution, attack.stealth, attack.t1036.002

False positives: Filenames that contains scriptures such as arabic or hebrew might make use of this character

```sql
config case_sensitive = false | preset=xdr_file | filter event_type = ENUM.FILE and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((action_file_path in ("*\u202e*", "*[U+202E]*", "*‮*")) and (action_file_path in ("*3pm.*", "*4pm.*", "*cod.*", "*fdp.*", "*ftr.*", "*gepj.*", "*gnp.*", "*gpj.*", "*ism.*", "*lmth.*", "*nls.*", "*piz.*", "*slx.*", "*tdo.*", "*vsc.*", "*vwm.*", "*xcod.*", "*xslx.*", "*xtpp.*"))))
```

## [HIGH] Potential Persistence Via Microsoft Office Add-In

Detects potential persistence activity via startup add-ins that load when Microsoft Office starts (.wll/.xll are simply .dll fit for Word or Excel).

author: NVISO | status: test | rule: `file/file_event/file_event_win_office_addin_persistence.yml` | id: `8e1cb247-6cf6-42fa-b440-3f27d57e9936` | tags: attack.persistence, attack.t1137.006

False positives: Legitimate add-ins

```sql
config case_sensitive = false | preset=xdr_file | filter event_type = ENUM.FILE and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((action_file_path contains "\Microsoft\Word\Startup\" and action_file_path contains ".wll") or (action_file_path contains "\Microsoft\Excel\Startup\" and action_file_path contains ".xll") or (action_file_path contains "Microsoft\Excel\XLSTART\" and action_file_path contains ".xlam") or (action_file_path contains "\Microsoft\Addins\" and (action_file_path in ("*.xlam", "*.xla", "*.ppam")))))
```

## [HIGH] Potential Persistence Via Microsoft Office Startup Folder

Detects creation of Microsoft Office files inside of one of the default startup folders in order to achieve persistence.

author: Max Altgelt (Nextron Systems), Nasreddine Bencherchali (Nextron Systems) | status: test | rule: `file/file_event/file_event_win_office_startup_persistence.yml` | id: `0e20c89d-2264-44ae-8238-aeeaba609ece` | tags: attack.persistence, attack.t1137

False positives: Loading a user environment from a backup or a domain controller; Synchronization of templates

```sql
config case_sensitive = false | preset=xdr_file | filter event_type = ENUM.FILE and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((((action_file_path contains "\Microsoft\Word\STARTUP" or (action_file_path contains "\Office" and action_file_path contains "\Program Files" and action_file_path contains "\STARTUP")) and (action_file_path in ("*.doc", "*.docm", "*.docx", "*.dot", "*.dotm", "*.rtf"))) or ((action_file_path contains "\Microsoft\Excel\XLSTART" or (action_file_path contains "\Office" and action_file_path contains "\Program Files" and action_file_path contains "\XLSTART")) and (action_file_path in ("*.xls", "*.xlsm", "*.xlsx", "*.xlt", "*.xltm")))) and (not (actor_process_image_path in ("*\WINWORD.exe", "*\EXCEL.exe")))))
```

## [HIGH] Potential Persistence Via Outlook Form

Detects the creation of a new Outlook form which can contain malicious code

author: Tobias Michalski (Nextron Systems) | status: test | rule: `file/file_event/file_event_win_office_outlook_newform.yml` | id: `c3edc6a5-d9d4-48d8-930e-aab518390917` | tags: attack.persistence, attack.t1137.003

False positives: Legitimate use of outlook forms

```sql
config case_sensitive = false | preset=xdr_file | filter event_type = ENUM.FILE and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (actor_process_image_path contains "\outlook.exe" and (action_file_path in ("*\AppData\Local\Microsoft\FORMS\IPM*", "*\Local Settings\Application Data\Microsoft\Forms*"))))
```

## [HIGH] Potential Privilege Escalation Attempt Via .Exe.Local Technique

Detects potential privilege escalation attempt via the creation of the "*.Exe.Local" folder inside the "System32" directory in order to sideload "comctl32.dll"

author: Nasreddine Bencherchali (Nextron Systems), Subhash P (@pbssubhash) | status: test | rule: `file/file_event/file_event_win_system32_local_folder_privilege_escalation.yml` | id: `07a99744-56ac-40d2-97b7-2095967b0e03` | tags: attack.persistence, attack.privilege-escalation, attack.stealth

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_file | filter event_type = ENUM.FILE and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((action_file_path in ("C:\Windows\System32\logonUI.exe.local*", "C:\Windows\System32\werFault.exe.local*", "C:\Windows\System32\consent.exe.local*", "C:\Windows\System32\narrator.exe.local*", "C:\Windows\System32\wermgr.exe.local*")) and action_file_path contains "\comctl32.dll"))
```

## [HIGH] Potential RipZip Attack on Startup Folder

Detects a phishing attack which expands a ZIP file containing a malicious shortcut.
If the victim expands the ZIP file via the explorer process, then the explorer process expands the malicious ZIP file and drops a malicious shortcut redirected to a backdoor into the Startup folder.
Additionally, the file name of the malicious shortcut in Startup folder contains {0AFACED1-E828-11D1-9187-B532F1E9575D} meaning the folder shortcut operation.

author: Greg (rule) | status: test | rule: `file/file_event/file_event_win_ripzip_attack.yml` | id: `a6976974-ea6f-4e97-818e-ea08625c52cb` | tags: attack.privilege-escalation, attack.persistence, attack.t1547

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_file | filter event_type = ENUM.FILE and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((action_file_path contains "\Microsoft\Windows\Start Menu\Programs\Startup" and action_file_path contains ".lnk.{0AFACED1-E828-11D1-9187-B532F1E9575D}") and actor_process_image_path contains "\explorer.exe"))
```

## [HIGH] Potential SAM Database Dump

Detects the creation of files that look like exports of the local SAM (Security Account Manager)

author: Florian Roth (Nextron Systems) | status: test | rule: `file/file_event/file_event_win_sam_dump.yml` | id: `4e87b8e2-2ee9-4b2a-a715-4727d297ece0` | tags: attack.credential-access, attack.t1003.002

False positives: Rare cases of administrative activity

```sql
config case_sensitive = false | preset=xdr_file | filter event_type = ENUM.FILE and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((action_file_path in ("*\Temp\sam", "*\sam.sav", "*\Intel\sam", "*\sam.hive", "*\Perflogs\sam", "*\ProgramData\sam", "*\Users\Public\sam", "*\AppData\Local\sam", "*\AppData\Roaming\sam", "*_ShadowSteal.zip", "*\Documents\SAM.export", "*:\sam")) or (action_file_path in ("*\hive_sam_*", "*\sam.save*", "*\sam.export*", "*\~reg_sam.save*", "*\sam_backup*", "*\sam.bck*", "*\sam.backup*"))))
```

## [HIGH] Potential Startup Shortcut Persistence Via PowerShell.EXE

Detects PowerShell writing startup shortcuts.
This procedure was highlighted in Red Canary Intel Insights Oct. 2021, "We frequently observe adversaries using PowerShell to write malicious .lnk files into the startup directory to establish persistence.
Accordingly, this detection opportunity is likely to identify persistence mechanisms in multiple threats.
In the context of Yellow Cockatoo, this persistence mechanism eventually launches the command-line script that leads to the installation of a malicious DLL"

author: Christopher Peacock '@securepeacock', SCYTHE | status: test | rule: `file/file_event/file_event_win_powershell_startup_shortcuts.yml` | id: `92fa78e7-4d39-45f1-91a3-8b23f3f1088d` | tags: attack.privilege-escalation, attack.persistence, attack.t1547.001

False positives: Depending on your environment accepted applications may leverage this at times. It is recommended to search for anomalies inidicative of malware.

```sql
config case_sensitive = false | preset=xdr_file | filter event_type = ENUM.FILE and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((actor_process_image_path in ("*\powershell.exe", "*\pwsh.exe")) and action_file_path contains "\start menu\programs\startup\" and action_file_path contains ".lnk"))
```

## [HIGH] Potential Winnti Dropper Activity

Detects files dropped by Winnti as described in RedMimicry Winnti playbook

author: Alexander Rausch | status: test | rule: `file/file_event/file_event_win_redmimicry_winnti_filedrop.yml` | id: `130c9e58-28ac-4f83-8574-0a4cc913b97e` | tags: attack.stealth, attack.t1027

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_file | filter event_type = ENUM.FILE and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_file_path in ("*\gthread-3.6.dll", "*\sigcmm-2.4.dll", "*\Windows\Temp\tmp.bat")))
```

## [HIGH] Process Explorer Driver Creation By Non-Sysinternals Binary

Detects creation of the Process Explorer drivers by processes other than Process Explorer (procexp) itself.
Hack tools or malware may use the Process Explorer driver to elevate privileges, drops it to disk for a few moments, runs a service using that driver and removes it afterwards.

author: Florian Roth (Nextron Systems) | status: test | rule: `file/file_event/file_event_win_sysinternals_procexp_driver_susp_creation.yml` | id: `de46c52b-0bf8-4936-a327-aace94f94ac6` | tags: attack.persistence, attack.privilege-escalation, attack.t1068

False positives: Some false positives may occur with legitimate renamed process explorer binaries

```sql
config case_sensitive = false | preset=xdr_file | filter event_type = ENUM.FILE and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((action_file_path contains "\PROCEXP" and action_file_path contains ".sys") and (not (actor_process_image_path in ("*\procexp.exe", "*\procexp64.exe", "*\procexp64a.exe")))))
```

## [HIGH] Renamed VsCode Code Tunnel Execution - File Indicator

Detects the creation of a file with the name "code_tunnel.json" which indicate execution and usage of VsCode tunneling utility by an "Image" or "Process" other than VsCode.

author: Nasreddine Bencherchali (Nextron Systems) | status: test | rule: `file/file_event/file_event_win_vscode_tunnel_renamed_execution.yml` | id: `d102b8f5-61dc-4e68-bd83-9a3187c67377` | tags: attack.command-and-control

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_file | filter event_type = ENUM.FILE and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_file_path contains "\code_tunnel.json" and (not (actor_process_image_path in ("*\code-tunnel.exe", "*\code.exe")))))
```

## [HIGH] Suspicious ASPX File Drop by Exchange

Detects suspicious file type dropped by an Exchange component in IIS into a suspicious folder

author: Florian Roth (Nextron Systems), MSTI (query, idea) | status: test | rule: `file/file_event/file_event_win_exchange_webshell_drop.yml` | id: `bd1212e5-78da-431e-95fa-c58e3237a8e6` | tags: attack.persistence, attack.t1505.003

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_file | filter event_type = ENUM.FILE and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((actor_process_image_path contains "\w3wp.exe" and actor_process_command_line contains "MSExchange" and (action_file_path in ("*FrontEnd\HttpProxy\*", "*\inetpub\wwwroot\aspnet_client\*"))) and (action_file_path in ("*.aspx", "*.asp", "*.ashx"))))
```

## [HIGH] Suspicious Binary Writes Via AnyDesk

Detects AnyDesk writing binary files to disk other than "gcapi.dll".
According to RedCanary research it is highly abnormal for AnyDesk to write executable files to disk besides gcapi.dll,
which is a legitimate DLL that is part of the Google Chrome web browser used to interact with the Google Cloud API. (See reference section for more details)

author: Nasreddine Bencherchali (Nextron Systems) | status: test | rule: `file/file_event/file_event_win_anydesk_writing_susp_binaries.yml` | id: `2d367498-5112-4ae5-a06a-96e7bc33a211` | tags: attack.command-and-control, attack.t1219.002

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_file | filter event_type = ENUM.FILE and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (((actor_process_image_path in ("*\AnyDesk.exe", "*\AnyDeskMSI.exe")) and (action_file_path in ("*.dll", "*.exe"))) and (not action_file_path contains "\gcapi.dll")))
```

## [HIGH] Suspicious Creation with Colorcpl

Once executed, colorcpl.exe will copy the arbitrary file to c:\windows\system32\spool\drivers\color\

author: frack113 | status: test | rule: `file/file_event/file_event_win_susp_colorcpl.yml` | id: `e15b518d-b4ce-4410-a9cd-501f23ce4a18` | tags: attack.stealth, attack.t1564

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_file | filter event_type = ENUM.FILE and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (actor_process_image_path contains "\colorcpl.exe" and (not (action_file_path in ("*.icm", "*.gmmp", "*.cdmp", "*.camp")))))
```

## [HIGH] Suspicious Desktopimgdownldr Target File

Detects a suspicious Microsoft desktopimgdownldr file creation that stores a file to a suspicious location or contains a file with a suspicious extension

author: Florian Roth (Nextron Systems) | status: test | rule: `file/file_event/file_event_win_susp_desktopimgdownldr_file.yml` | id: `fc4f4817-0c53-4683-a4ee-b17a64bc1039` | tags: attack.command-and-control, attack.t1105

False positives: False positives depend on scripts and administrative tools used in the monitored environment

```sql
config case_sensitive = false | preset=xdr_file | filter event_type = ENUM.FILE and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((actor_process_image_path contains "\svchost.exe" and action_file_path contains "\Personalization\LockScreenImage\") and (not action_file_path contains "C:\Windows\") and (not (action_file_path in ("*.jpg*", "*.jpeg*", "*.png*")))))
```

## [HIGH] Suspicious DotNET CLR Usage Log Artifact

Detects the creation of Usage Log files by the CLR (clr.dll). These files are named after the executing process once the assembly is finished executing for the first time in the (user) session context.

author: frack113, omkar72, oscd.community, Wojciech Lesicki | status: test | rule: `file/file_event/file_event_win_net_cli_artefact.yml` | id: `e0b06658-7d1d-4cd3-bf15-03467507ff7c` | tags: attack.stealth, attack.t1218

False positives: Rundll32.exe with zzzzInvokeManagedCustomActionOutOfProc in command line and msiexec.exe as parent process - https://twitter.com/SBousseaden/status/1388064061087260675

```sql
config case_sensitive = false | preset=xdr_file | filter event_type = ENUM.FILE and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((action_file_path in ("*\UsageLogs\cmstp.exe.log", "*\UsageLogs\cscript.exe.log", "*\UsageLogs\mshta.exe.log", "*\UsageLogs\msxsl.exe.log", "*\UsageLogs\regsvr32.exe.log", "*\UsageLogs\rundll32.exe.log", "*\UsageLogs\svchost.exe.log", "*\UsageLogs\wscript.exe.log", "*\UsageLogs\wmic.exe.log")) and (not (causality_actor_process_image_path contains "\MsiExec.exe" and causality_actor_process_command_line contains " -Embedding" and actor_process_image_path contains "\rundll32.exe" and (actor_process_command_line contains "Temp" and actor_process_command_line contains "zzzzInvokeManagedCustomActionOutOfProc")))))
```

## [HIGH] Suspicious Double Extension Files

Detects dropped files with double extensions, which is often used by malware as a method to abuse the fact that Windows hide default extensions by default.

author: Nasreddine Bencherchali (Nextron Systems), frack113 | status: test | rule: `file/file_event/file_event_win_susp_double_extension.yml` | id: `b4926b47-a9d7-434c-b3a0-adc3fa0bd13e` | tags: attack.stealth, attack.t1036.007

False positives: Unlikely

```sql
config case_sensitive = false | preset=xdr_file | filter event_type = ENUM.FILE and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((((action_file_path in ("*.exe", "*.iso", "*.rar", "*.svg", "*.zip")) and (action_file_path in ("*.doc.*", "*.docx.*", "*.gif.*", "*.jpeg.*", "*.jpg.*", "*.mp3.*", "*.mp4.*", "*.pdf.*", "*.png.*", "*.ppt.*", "*.pptx.*", "*.rtf.*", "*.svg.*", "*.txt.*", "*.xls.*", "*.xlsx.*"))) or (action_file_path in ("*.rar.exe", "*.zip.exe"))) and (not action_file_path contains "/usr/share/icons/")))
```

## [HIGH] Suspicious Executable File Creation

Detect creation of suspicious executable file names.
Some strings look for suspicious file extensions, others look for filenames that exploit unquoted service paths.

author: frack113 | status: test | rule: `file/file_event/file_event_win_susp_executable_creation.yml` | id: `74babdd6-a758-4549-9632-26535279e654` | tags: attack.stealth, attack.t1564

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_file | filter event_type = ENUM.FILE and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_file_path in ("*:\$Recycle.Bin.exe", "*:\Documents and Settings.exe", "*:\MSOCache.exe", "*:\PerfLogs.exe", "*:\Recovery.exe", "*.bat.exe", "*.sys.exe")))
```

## [HIGH] Suspicious File Created Via OneNote Application

Detects suspicious files created via the OneNote application. This could indicate a potential malicious ".one"/".onepkg" file was executed as seen being used in malware activity in the wild

author: Nasreddine Bencherchali (Nextron Systems) | status: test | rule: `file/file_event/file_event_win_office_onenote_susp_dropped_files.yml` | id: `fcc6d700-68d9-4241-9a1a-06874d621b06` | tags: attack.stealth

False positives: False positives should be very low with the extensions list cited. Especially if you don't heavily utilize OneNote.; Occasional FPs might occur if OneNote is used internally to share different embedded documents

```sql
config case_sensitive = false | preset=xdr_file | filter event_type = ENUM.FILE and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((actor_process_image_path in ("*\onenote.exe", "*\onenotem.exe", "*\onenoteim.exe")) and action_file_path contains "\AppData\Local\Temp\OneNote\" and (action_file_path in ("*.bat", "*.chm", "*.cmd", "*.dll", "*.exe", "*.hta", "*.htm", "*.html", "*.js", "*.lnk", "*.ps1", "*.vbe", "*.vbs", "*.wsf"))))
```

## [HIGH] Suspicious File Creation Activity From Fake Recycle.Bin Folder

Detects file write event from/to a fake recycle bin folder that is often used as a staging directory for malware

author: X__Junior (Nextron Systems) | status: test | rule: `file/file_event/file_event_win_susp_recycle_bin_fake_exec.yml` | id: `cd8b36ac-8e4a-4c2f-a402-a29b8fbd5bca` | tags: attack.persistence, attack.stealth

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_file | filter event_type = ENUM.FILE and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((actor_process_image_path in ("*RECYCLERS.BIN\*", "*RECYCLER.BIN\*")) or (action_file_path in ("*RECYCLERS.BIN\*", "*RECYCLER.BIN\*"))))
```

## [HIGH] Suspicious File Creation In Uncommon AppData Folder

Detects the creation of suspicious files and folders inside the user's AppData folder but not inside any of the common and well known directories (Local, Romaing, LocalLow). This method could be used as a method to bypass detection who exclude the AppData folder in fear of FPs

author: Nasreddine Bencherchali (Nextron Systems) | status: test | rule: `file/file_event/file_event_win_new_files_in_uncommon_appdata_folder.yml` | id: `d7b50671-d1ad-4871-aa60-5aa5b331fe04` | tags: attack.execution, attack.stealth

False positives: Unlikely

```sql
config case_sensitive = false | preset=xdr_file | filter event_type = ENUM.FILE and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((action_file_path contains "C:\Users\" and action_file_path contains "\AppData\" and (action_file_path in ("*.bat", "*.cmd", "*.cpl", "*.dll", "*.exe", "*.hta", "*.iso", "*.lnk", "*.msi", "*.ps1", "*.psm1", "*.scr", "*.vbe", "*.vbs"))) and (not (action_file_path contains "C:\Users\" and (action_file_path in ("*\AppData\Local\*", "*\AppData\LocalLow\*", "*\AppData\Roaming\*"))))))
```

## [HIGH] Suspicious Get-Variable.exe Creation

Get-Variable is a valid PowerShell cmdlet
WindowsApps is by default in the path where PowerShell is executed.
So when the Get-Variable command is issued on PowerShell execution, the system first looks for the Get-Variable executable in the path and executes the malicious binary instead of looking for the PowerShell cmdlet.

author: frack113 | status: test | rule: `file/file_event/file_event_win_susp_get_variable.yml` | id: `0c3fac91-5627-46e8-a6a8-a0d7b9b8ae1b` | tags: attack.privilege-escalation, attack.persistence, attack.stealth, attack.t1546, attack.t1027

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_file | filter event_type = ENUM.FILE and (agent_os_type = ENUM.AGENT_OS_WINDOWS and action_file_path contains "Local\Microsoft\WindowsApps\Get-Variable.exe")
```

## [HIGH] Suspicious Interactive PowerShell as SYSTEM

Detects the creation of files that indicator an interactive use of PowerShell in the SYSTEM user context

author: Florian Roth (Nextron Systems) | status: test | rule: `file/file_event/file_event_win_susp_system_interactive_powershell.yml` | id: `5b40a734-99b6-4b98-a1d0-1cea51a08ab2` | tags: attack.execution, attack.t1059.001

False positives: Administrative activity; PowerShell scripts running as SYSTEM user

```sql
config case_sensitive = false | preset=xdr_file | filter event_type = ENUM.FILE and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_file_path in ("C:\Windows\System32\config\systemprofile\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt", "C:\Windows\System32\config\systemprofile\AppData\Local\Microsoft\Windows\PowerShell\StartupProfileData-Interactive")))
```

## [HIGH] Suspicious MSExchangeMailboxReplication ASPX Write

Detects suspicious activity in which the MSExchangeMailboxReplication process writes .asp and .apsx files to disk, which could be a sign of ProxyShell exploitation

author: Florian Roth (Nextron Systems) | status: test | rule: `file/file_event/file_event_win_susp_exchange_aspx_write.yml` | id: `7280c9f3-a5af-45d0-916a-bc01cb4151c9` | tags: attack.initial-access, attack.t1190, attack.persistence, attack.t1505.003

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_file | filter event_type = ENUM.FILE and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (actor_process_image_path contains "\MSExchangeMailboxReplication.exe" and (action_file_path in ("*.aspx", "*.asp"))))
```

## [HIGH] Suspicious Outlook Macro Created

Detects the creation of a macro file for Outlook.

author: Nasreddine Bencherchali (Nextron Systems) | status: test | rule: `file/file_event/file_event_win_office_outlook_susp_macro_creation.yml` | id: `117d3d3a-755c-4a61-b23e-9171146d094c` | tags: attack.privilege-escalation, attack.persistence, attack.command-and-control, attack.t1137, attack.t1008, attack.t1546

False positives: Unlikely

```sql
config case_sensitive = false | preset=xdr_file | filter event_type = ENUM.FILE and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_file_path contains "\Microsoft\Outlook\VbaProject.OTM" and (not actor_process_image_path contains "\outlook.exe")))
```

## [HIGH] Suspicious Scheduled Task Write to System32 Tasks

Detects the creation of tasks from processes executed from suspicious locations

author: Florian Roth (Nextron Systems) | status: test | rule: `file/file_event/file_event_win_susp_task_write.yml` | id: `80e1f67a-4596-4351-98f5-a9c3efabac95` | tags: attack.privilege-escalation, attack.persistence, attack.execution, attack.t1053

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_file | filter event_type = ENUM.FILE and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_file_path contains "\Windows\System32\Tasks" and (actor_process_image_path in ("*\AppData\*", "*C:\PerfLogs*", "*\Windows\System32\config\systemprofile*"))))
```

## [HIGH] Suspicious Startup Folder Persistence

Detects the creation of potentially malicious script and executable files in Windows startup folders, which is a common persistence technique used by threat actors.
These files (.ps1, .vbs, .js, .bat, etc.) are automatically executed when a user logs in, making the Startup folder an attractive target for attackers.
This technique is frequently observed in malvertising campaigns and malware distribution where attackers attempt to maintain long-term access to compromised systems.

author: Nasreddine Bencherchali (Nextron Systems), Swachchhanda Shrawan Poudel (Nextron Systems) | status: test | rule: `file/file_event/file_event_win_susp_startup_folder_persistence.yml` | id: `28208707-fe31-437f-9a7f-4b1108b94d2e` | tags: attack.privilege-escalation, attack.execution, attack.t1204.002, attack.persistence, attack.t1547.001

False positives: Rare legitimate usage of some of the extensions mentioned in the rule

```sql
config case_sensitive = false | preset=xdr_file | filter event_type = ENUM.FILE and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_file_path contains "\Windows\Start Menu\Programs\Startup\" and (action_file_path in ("*.bat", "*.cmd", "*.dll", "*.hta", "*.jar", "*.js", "*.jse", "*.msi", "*.ps1", "*.psd1", "*.psm1", "*.scr", "*.url", "*.vba", "*.vbe", "*.vbs", "*.wsf"))))
```

## [HIGH] UAC Bypass Abusing Winsat Path Parsing - File

Detects the pattern of UAC Bypass using a path parsing issue in winsat.exe (UACMe 52)

author: Christian Burkard (Nextron Systems) | status: test | rule: `file/file_event/file_event_win_uac_bypass_winsat.yml` | id: `155dbf56-e0a4-4dd0-8905-8a98705045e8` | tags: attack.privilege-escalation, attack.t1548.002

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_file | filter event_type = ENUM.FILE and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_file_path contains "C:\Users\" and (action_file_path in ("*\AppData\Local\Temp\system32\winsat.exe", "*\AppData\Local\Temp\system32\winmm.dll"))))
```

## [HIGH] UAC Bypass Using .NET Code Profiler on MMC

Detects the pattern of UAC Bypass using .NET Code Profiler and mmc.exe DLL hijacking (UACMe 39)

author: Christian Burkard (Nextron Systems) | status: test | rule: `file/file_event/file_event_win_uac_bypass_dotnet_profiler.yml` | id: `93a19907-d4f9-4deb-9f91-aac4692776a6` | tags: attack.privilege-escalation, attack.t1548.002

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_file | filter event_type = ENUM.FILE and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_file_path contains "C:\Users\" and action_file_path contains "\AppData\Local\Temp\pe386.dll"))
```

## [HIGH] UAC Bypass Using Consent and Comctl32 - File

Detects the pattern of UAC Bypass using consent.exe and comctl32.dll (UACMe 22)

author: Christian Burkard (Nextron Systems) | status: test | rule: `file/file_event/file_event_win_uac_bypass_consent_comctl32.yml` | id: `62ed5b55-f991-406a-85d9-e8e8fdf18789` | tags: attack.privilege-escalation, attack.t1548.002

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_file | filter event_type = ENUM.FILE and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_file_path contains "C:\Windows\System32\consent.exe.@" and action_file_path contains "\comctl32.dll"))
```

## [HIGH] UAC Bypass Using EventVwr

Detects the pattern of a UAC bypass using Windows Event Viewer

author: Antonio Cocomazzi (idea), Florian Roth (Nextron Systems) | status: test | rule: `file/file_event/file_event_win_uac_bypass_eventvwr.yml` | id: `63e4f530-65dc-49cc-8f80-ccfa95c69d43` | tags: attack.privilege-escalation, attack.stealth

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_file | filter event_type = ENUM.FILE and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((action_file_path in ("*\Microsoft\Event Viewer\RecentViews", "*\Microsoft\EventV~1\RecentViews")) and (not (actor_process_image_path in ("C:\Windows\System32\*", "C:\Windows\SysWOW64\*")))))
```

## [HIGH] UAC Bypass Using IDiagnostic Profile - File

Detects the creation of a file by "dllhost.exe" in System32 directory part of "IDiagnosticProfileUAC" UAC bypass technique

author: Nasreddine Bencherchali (Nextron Systems) | status: test | rule: `file/file_event/file_event_win_uac_bypass_idiagnostic_profile.yml` | id: `48ea844d-19b1-4642-944e-fe39c2cc1fec` | tags: attack.execution, attack.privilege-escalation, attack.t1548.002

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_file | filter event_type = ENUM.FILE and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (actor_process_image_path contains "\DllHost.exe" and action_file_path contains "C:\Windows\System32\" and action_file_path contains ".dll"))
```

## [HIGH] UAC Bypass Using IEInstal - File

Detects the pattern of UAC Bypass using IEInstal.exe (UACMe 64)

author: Christian Burkard (Nextron Systems) | status: test | rule: `file/file_event/file_event_win_uac_bypass_ieinstal.yml` | id: `bdd8157d-8e85-4397-bb82-f06cc9c71dbb` | tags: attack.privilege-escalation, attack.t1548.002

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_file | filter event_type = ENUM.FILE and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (actor_process_image_path = "C:\Program Files\Internet Explorer\IEInstal.exe" and action_file_path contains "C:\Users\" and action_file_path contains "\AppData\Local\Temp\" and action_file_path contains "consent.exe"))
```

## [HIGH] UAC Bypass Using MSConfig Token Modification - File

Detects the pattern of UAC Bypass using a msconfig GUI hack (UACMe 55)

author: Christian Burkard (Nextron Systems) | status: test | rule: `file/file_event/file_event_win_uac_bypass_msconfig_gui.yml` | id: `41bb431f-56d8-4691-bb56-ed34e390906f` | tags: attack.privilege-escalation, attack.t1548.002

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_file | filter event_type = ENUM.FILE and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_file_path contains "C:\Users\" and action_file_path contains "\AppData\Local\Temp\pkgmgr.exe"))
```

## [HIGH] UAC Bypass Using NTFS Reparse Point - File

Detects the pattern of UAC Bypass using NTFS reparse point and wusa.exe DLL hijacking (UACMe 36)

author: Christian Burkard (Nextron Systems) | status: test | rule: `file/file_event/file_event_win_uac_bypass_ntfs_reparse_point.yml` | id: `7fff6773-2baa-46de-a24a-b6eec1aba2d1` | tags: attack.privilege-escalation, attack.t1548.002

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_file | filter event_type = ENUM.FILE and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_file_path contains "C:\Users\" and action_file_path contains "\AppData\Local\Temp\api-ms-win-core-kernel32-legacy-l1.DLL"))
```

## [HIGH] UAC Bypass Using Windows Media Player - File

Detects the pattern of UAC Bypass using Windows Media Player osksupport.dll (UACMe 32)

author: Christian Burkard (Nextron Systems) | status: test | rule: `file/file_event/file_event_win_uac_bypass_wmp.yml` | id: `68578b43-65df-4f81-9a9b-92f32711a951` | tags: attack.privilege-escalation, attack.t1548.002

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_file | filter event_type = ENUM.FILE and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((action_file_path contains "C:\Users\" and action_file_path contains "\AppData\Local\Temp\OskSupport.dll") or (actor_process_image_path = "C:\Windows\system32\DllHost.exe" and action_file_path = "C:\Program Files\Windows Media Player\osk.exe")))
```

## [HIGH] UEFI Persistence Via Wpbbin - FileCreation

Detects creation of a file named "wpbbin" in the "%systemroot%\system32\" directory. Which could be indicative of UEFI based persistence method

author: Nasreddine Bencherchali (Nextron Systems) | status: test | rule: `file/file_event/file_event_win_wpbbin_persistence.yml` | id: `e94b9ddc-eec5-4bb8-8a58-b9dc5f4e185f` | tags: attack.persistence, attack.stealth, attack.t1542.001

False positives: Legitimate usage of the file by hardware manufacturer such as lenovo (Thanks @0gtweet for the tip)

```sql
config case_sensitive = false | preset=xdr_file | filter event_type = ENUM.FILE and (agent_os_type = ENUM.AGENT_OS_WINDOWS and action_file_path = "C:\Windows\System32\wpbbin.exe")
```

## [HIGH] Uncommon File Created In Office Startup Folder

Detects the creation of a file with an uncommon extension in an Office application startup folder

author: frack113, Nasreddine Bencherchali (Nextron Systems) | status: test | rule: `file/file_event/file_event_win_office_uncommon_file_startup.yml` | id: `a10a2c40-2c4d-49f8-b557-1a946bc55d9d` | tags: attack.resource-development, attack.t1587.001

False positives: False positive might stem from rare extensions used by other Office utilities.

```sql
config case_sensitive = false | preset=xdr_file | filter event_type = ENUM.FILE and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((((action_file_path contains "\Microsoft\Word\STARTUP" or (action_file_path contains "\Office" and action_file_path contains "\Program Files" and action_file_path contains "\STARTUP")) and (not (action_file_path in ("*.docb", "*.docm", "*.docx", "*.dotm", "*.mdb", "*.mdw", "*.pdf", "*.wll", "*.wwl")))) or ((action_file_path contains "\Microsoft\Excel\XLSTART" or (action_file_path contains "\Office" and action_file_path contains "\Program Files" and action_file_path contains "\XLSTART")) and (not (action_file_path in ("*.xll", "*.xls", "*.xlsm", "*.xlsx", "*.xlt", "*.xltm", "*.xlw"))))) and (not ((actor_process_image_path contains ":\Program Files\Common Files\Microsoft Shared\ClickToRun\" and actor_process_image_path contains "\OfficeClickToRun.exe") or ((actor_process_image_path in ("*:\Program Files\Microsoft Office\*", "*:\Program Files (x86)\Microsoft Office\*")) and (actor_process_image_path in ("*\winword.exe", "*\excel.exe")))))))
```

## [HIGH] Uncommon File Creation By Mysql Daemon Process

Detects the creation of files with scripting or executable extensions by Mysql daemon.
Which could be an indicator of "User Defined Functions" abuse to download malware.

author: Joseph Kamau | status: test | rule: `file/file_event/file_event_win_mysqld_uncommon_file_creation.yml` | id: `c61daa90-3c1e-4f18-af62-8f288b5c9aaf` | tags: attack.stealth

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_file | filter event_type = ENUM.FILE and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((actor_process_image_path in ("*\mysqld.exe", "*\mysqld-nt.exe")) and (action_file_path in ("*.bat", "*.dat", "*.dll", "*.exe", "*.ps1", "*.psm1", "*.vbe", "*.vbs"))))
```

## [HIGH] WMI Persistence - Script Event Consumer File Write

Detects file writes of WMI script event consumer

author: Thomas Patzke | status: test | rule: `file/file_event/file_event_win_wmi_persistence_script_event_consumer_write.yml` | id: `33f41cdd-35ac-4ba8-814b-c6a4244a1ad4` | tags: attack.privilege-escalation, attack.t1546.003, attack.persistence

False positives: Dell Power Manager (C:\Program Files\Dell\PowerManager\DpmPowerPlanSetup.exe)

```sql
config case_sensitive = false | preset=xdr_file | filter event_type = ENUM.FILE and (agent_os_type = ENUM.AGENT_OS_WINDOWS and actor_process_image_path = "C:\WINDOWS\system32\wbem\scrcons.exe")
```

## [HIGH] WScript or CScript Dropper - File

Detects a file ending in jse, vbe, js, vba, vbs, wsf, wsh written by cscript.exe or wscript.exe

author: Tim Shelton | status: test | rule: `file/file_event/file_event_win_cscript_wscript_dropper.yml` | id: `002bdb95-0cf1-46a6-9e08-d38c128a6127` | tags: attack.execution, attack.t1059.005, attack.t1059.007

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_file | filter event_type = ENUM.FILE and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((actor_process_image_path in ("*\wscript.exe", "*\cscript.exe")) and (action_file_path in ("*:\Perflogs\*", "*:\ProgramData\*", "*:\Temp\*", "*:\Tmp\*", "*:\Users\*", "*:\Windows\Temp\*", "*\AppData\Local\Temp*", "*\AppData\Roaming\Temp*", "*\Start Menu\Programs\Startup\*", "*\Temporary Internet*")) and (action_file_path in ("*.js", "*.jse", "*.vba", "*.vbe", "*.vbs", "*.wsf", "*.wsh"))))
```

## [HIGH] WerFault LSASS Process Memory Dump

Detects WerFault creating a dump file with a name that indicates that the dump file could be an LSASS process memory, which contains user credentials

author: Florian Roth (Nextron Systems) | status: test | rule: `file/file_event/file_event_win_lsass_werfault_dump.yml` | id: `c3e76af5-4ce0-4a14-9c9a-25ceb8fda182` | tags: attack.credential-access, attack.t1003.001

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_file | filter event_type = ENUM.FILE and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (actor_process_image_path = "C:\WINDOWS\system32\WerFault.exe" and (action_file_path in ("*\lsass*", "*lsass.exe*"))))
```

## [HIGH] Windows Binaries Write Suspicious Extensions

Detects Windows executables that write files with suspicious extensions

author: Nasreddine Bencherchali (Nextron Systems) | status: test | rule: `file/file_event/file_event_win_shell_write_susp_files_extensions.yml` | id: `b8fd0e93-ff58-4cbd-8f48-1c114e342e62` | tags: attack.stealth, attack.t1036

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_file | filter event_type = ENUM.FILE and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((((actor_process_image_path in ("*\csrss.exe", "*\lsass.exe", "*\RuntimeBroker.exe", "*\sihost.exe", "*\smss.exe", "*\wininit.exe", "*\winlogon.exe")) and (action_file_path in ("*.bat", "*.dll", "*.exe", "*.hta", "*.iso", "*.ps1", "*.txt", "*.vbe", "*.vbs"))) or ((actor_process_image_path in ("*\dllhost.exe", "*\rundll32.exe", "*\svchost.exe")) and (action_file_path in ("*.bat", "*.hta", "*.iso", "*.ps1", "*.vbe", "*.vbs")))) and (not ((actor_process_image_path = "C:\Windows\System32\dllhost.exe" and (action_file_path contains ":\Users\" and action_file_path contains "\AppData\Local\Temp\__PSScriptPolicyTest_") and action_file_path contains ".ps1") or (actor_process_image_path = "C:\Windows\system32\svchost.exe" and (action_file_path contains "C:\Windows\System32\GroupPolicy\DataStore\" and action_file_path contains "\sysvol\" and action_file_path contains "\Policies\" and action_file_path contains "\Machine\Scripts\Startup\") and (action_file_path in ("*.ps1", "*.bat"))) or (actor_process_image_path = "C:\Windows\system32\svchost.exe" and (action_file_path contains "C:\Program Files\WindowsApps\Clipchamp" and action_file_path contains ".ps1")) or ((actor_process_image_path in ("C:\Windows\system32\svchost.exe", "C:\Windows\SysWOW64\svchost.exe")) and (action_file_path in ("C:\Program Files\WindowsApps\Microsoft.PowerShellPreview*", "C:\Program Files (x86)\WindowsApps\Microsoft.PowerShellPreview*")) and action_file_path contains ".ps1")))))
```

## [HIGH] Windows Shell/Scripting Application File Write to Suspicious Folder

Detects Windows shells and scripting applications that write files to suspicious folders

author: Florian Roth (Nextron Systems) | status: test | rule: `file/file_event/file_event_win_shell_write_susp_directory.yml` | id: `1277f594-a7d1-4f28-a2d3-73af5cbeab43` | tags: attack.execution, attack.t1059

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_file | filter event_type = ENUM.FILE and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (((actor_process_image_path in ("*\bash.exe", "*\cmd.exe", "*\cscript.exe", "*\msbuild.exe", "*\powershell.exe", "*\pwsh.exe", "*\sh.exe", "*\wscript.exe")) and (action_file_path in ("C:\PerfLogs\*", "C:\Users\Public\*"))) or ((actor_process_image_path in ("*\certutil.exe", "*\forfiles.exe", "*\mshta.exe", "*\schtasks.exe", "*\scriptrunner.exe", "*\wmic.exe")) and (action_file_path in ("*C:\PerfLogs\*", "*C:\Users\Public\*", "*C:\Windows\Temp\*")))))
```
