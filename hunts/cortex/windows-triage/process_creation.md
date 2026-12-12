# Sigma hunts for Cortex XDR: windows-triage: process_creation

267 hunts, highest level first. Back to [index](README.md).

## [CRITICAL] DumpStack.log Defender Evasion

Detects the use of the filename DumpStack.log to evade Microsoft Defender

author: Florian Roth (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_susp_dumpstack_log_evasion.yml` | id: `4f647cfa-b598-4e12-ad69-c68dd16caef8` | tags: attack.defense-impairment

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_process_image_path contains "\DumpStack.log" or action_process_image_command_line contains " -o DumpStack.log"))
```

## [CRITICAL] HackTool - DInjector PowerShell Cradle Execution

Detects the use of the Dinject PowerShell cradle based on the specific flags

author: Florian Roth (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_hktl_dinjector.yml` | id: `d78b5d61-187d-44b6-bf02-93486a80de5a` | tags: attack.privilege-escalation, attack.stealth, attack.t1055

False positives: Unlikely

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_process_image_command_line contains " /am51" and action_process_image_command_line contains " /password"))
```

## [CRITICAL] HackTool - Empire PowerShell UAC Bypass

Detects some Empire PowerShell UAC bypass methods

author: Ecco | status: stable | rule: `process_creation/proc_creation_win_hktl_empire_powershell_uac_bypass.yml` | id: `3268b746-88d8-4cd3-bffc-30077d02c787` | tags: attack.privilege-escalation, attack.t1548.002

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_process_image_command_line in ("* -NoP -NonI -w Hidden -c $x=$((gp HKCU:Software\Microsoft\Windows Update).Update)*", "* -NoP -NonI -c $x=$((gp HKCU:Software\Microsoft\Windows Update).Update);*")))
```

## [CRITICAL] HackTool - F-Secure C3 Load by Rundll32

F-Secure C3 produces DLLs with a default exported StartNodeRelay function.

author: Alfie Champion (ajpc500) | status: test | rule: `process_creation/proc_creation_win_hktl_c3_rundll32_pattern.yml` | id: `b18c9d4c-fac9-4708-bd06-dd5bfacf200f` | tags: attack.stealth, attack.t1218.011

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_process_image_command_line contains "rundll32.exe" and action_process_image_command_line contains ".dll" and action_process_image_command_line contains "StartNodeRelay"))
```

## [CRITICAL] HackTool - Sliver C2 Implant Activity Pattern

Detects process activity patterns as seen being used by Sliver C2 framework implants

author: Nasreddine Bencherchali (Nextron Systems), Florian Roth (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_hktl_sliver_c2_execution_pattern.yml` | id: `42333b2c-b425-441c-b70e-99404a17170f` | tags: attack.execution, attack.t1059

False positives: Unlikely

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and action_process_image_command_line contains "-NoExit -Command [Console]::OutputEncoding=[Text.UTF8Encoding]::UTF8")
```

## [CRITICAL] Persistence Via Sticky Key Backdoor

By replacing the sticky keys executable with the local admins CMD executable, an attacker is able to access a privileged windows console session without authenticating to the system.
When the sticky keys are "activated" the privilleged shell is launched.

author: Sreeman | status: test | rule: `process_creation/proc_creation_win_cmd_sticky_keys_replace.yml` | id: `1070db9a-3e5d-412e-8e7b-7183b616e1b3` | tags: attack.persistence, attack.t1546.008, attack.privilege-escalation

False positives: Unlikely

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_process_image_command_line contains "copy " and action_process_image_command_line contains "/y " and action_process_image_command_line contains "C:\windows\system32\cmd.exe C:\windows\system32\sethc.exe"))
```

## [CRITICAL] Potential Credential Dumping Via LSASS Process Clone

Detects a suspicious LSASS process process clone that could be a sign of credential dumping activity

author: Florian Roth (Nextron Systems), Samir Bousseaden | status: test | rule: `process_creation/proc_creation_win_lsass_process_clone.yml` | id: `c8da0dfd-4ed0-4b68-962d-13c9c884384e` | tags: attack.credential-access, attack.t1003, attack.t1003.001

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (actor_process_image_path contains "\Windows\System32\lsass.exe" and action_process_image_path contains "\Windows\System32\lsass.exe"))
```

## [CRITICAL] Potential SMB Relay Attack Tool Execution

Detects different hacktools used for relay attacks on Windows for privilege escalation

author: Florian Roth (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_hktl_relay_attacks_tools.yml` | id: `5589ab4f-a767-433c-961d-c91f3f704db1` | tags: attack.collection, attack.execution, attack.credential-access, attack.t1557.001

False positives: Legitimate files with these rare hacktool names

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (((action_process_image_path in ("*PetitPotam*", "*RottenPotato*", "*HotPotato*", "*JuicyPotato*", "*\just_dce_*", "*Juicy Potato*", "*\temp\rot.exe*", "*\Potato.exe*", "*\SpoolSample.exe*", "*\Responder.exe*", "*\smbrelayx*", "*\ntlmrelayx*", "*\LocalPotato*")) or (action_process_image_command_line in ("*Invoke-Tater*", "* smbrelay*", "* ntlmrelay*", "*cme smb *", "* /ntlm:NTLMhash *", "*Invoke-PetitPotam*", "*.exe -t * -p *")) or (action_process_image_command_line contains ".exe -c "{" and action_process_image_command_line contains "}" -z")) and (not (action_process_image_path in ("*HotPotatoes6*", "*HotPotatoes7*", "*HotPotatoes *")))))
```

## [CRITICAL] Sticky Key Like Backdoor Execution

Detects the usage and installation of a backdoor that uses an option to register a malicious debugger for built-in tools that are accessible in the login screen

author: Florian Roth (Nextron Systems), @twjackomo, Jonhnathan Ribeiro, oscd.community | status: test | rule: `process_creation/proc_creation_win_cmd_sticky_key_like_backdoor_execution.yml` | id: `2fdefcb3-dbda-401e-ae23-f0db027628bc` | tags: attack.privilege-escalation, attack.persistence, attack.t1546.008

False positives: Unlikely

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (actor_process_image_path contains "\winlogon.exe" and (action_process_image_path in ("*\cmd.exe", "*\cscript.exe", "*\mshta.exe", "*\powershell.exe", "*\pwsh.exe", "*\regsvr32.exe", "*\rundll32.exe", "*\wscript.exe", "*\wt.exe")) and (action_process_image_command_line in ("*sethc.exe*", "*utilman.exe*", "*osk.exe*", "*Magnify.exe*", "*Narrator.exe*", "*DisplaySwitch.exe*"))))
```

## [CRITICAL] Suspicious Child Process Of Veeam Dabatase

Detects suspicious child processes of the Veeam service process. This could indicate potential RCE or SQL Injection.

author: Nasreddine Bencherchali (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_mssql_veaam_susp_child_processes.yml` | id: `d55b793d-f847-4eea-b59a-5ab09908ac90` | tags: attack.initial-access, attack.persistence, attack.privilege-escalation

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((actor_process_image_path contains "\sqlservr.exe" and actor_process_command_line contains "VEEAMSQL") and (((action_process_image_path in ("*\cmd.exe", "*\powershell.exe", "*\pwsh.exe", "*\wsl.exe", "*\wt.exe")) and (action_process_image_command_line in ("*-ex *", "*bypass*", "*cscript*", "*DownloadString*", "*http://*", "*https://*", "*mshta*", "*regsvr32*", "*rundll32*", "*wscript*", "*copy *"))) or (action_process_image_path in ("*\net.exe", "*\net1.exe", "*\netstat.exe", "*\nltest.exe", "*\ping.exe", "*\tasklist.exe", "*\whoami.exe")))))
```

## [CRITICAL] Suspicious PowerShell Mailbox Export to Share

Detects usage of the powerShell New-MailboxExportRequest Cmdlet to exports a mailbox to a remote or local share, as used in ProxyShell exploitations

author: Florian Roth (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_powershell_mailboxexport_share.yml` | id: `889719ef-dd62-43df-86c3-768fb08dc7c0` | tags: attack.exfiltration

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_process_image_command_line contains "New-MailboxExportRequest" and action_process_image_command_line contains " -Mailbox " and action_process_image_command_line contains " -FilePath \\"))
```

## [CRITICAL] TrustedPath UAC Bypass Pattern

Detects indicators of a UAC bypass method by mocking directories

author: Florian Roth (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_uac_bypass_trustedpath.yml` | id: `4ac47ed3-44c2-4b1f-9d51-bf46e8914126` | tags: attack.privilege-escalation, attack.t1548.002

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_process_image_path in ("*C:\Windows \System32\*", "*C:\Windows \SysWOW64\*")))
```

## [CRITICAL] WMI Backdoor Exchange Transport Agent

Detects a WMI backdoor in Exchange Transport Agents via WMI event filters

author: Florian Roth (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_wmi_backdoor_exchange_transport_agent.yml` | id: `797011dc-44f4-4e6f-9f10-a8ceefbe566b` | tags: attack.privilege-escalation, attack.persistence, attack.t1546.003

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (actor_process_image_path contains "\EdgeTransport.exe" and (not (action_process_image_path = "C:\Windows\System32\conhost.exe" or (action_process_image_path contains "C:\Program Files\Microsoft\Exchange Server\" and action_process_image_path contains "\Bin\OleConverter.exe")))))
```

## [HIGH] Audit Policy Tampering Via NT Resource Kit Auditpol

Threat actors can use an older version of the auditpol binary available inside the NT resource kit to change audit policy configuration to impair detection capability.
This can be carried out by selectively disabling/removing certain audit policies as well as restoring a custom policy owned by the threat actor.

author: Nasreddine Bencherchali (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_auditpol_nt_resource_kit_usage.yml` | id: `c6c56ada-612b-42d1-9a29-adad3c5c2c1e` | tags: attack.defense-impairment, attack.t1685.001

False positives: The old auditpol utility isn't available by default on recent versions of Windows as it was replaced by a newer version. The FP rate should be very low except for tools that use a similar flag structure

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_process_image_command_line in ("*/logon:none*", "*/system:none*", "*/sam:none*", "*/privilege:none*", "*/object:none*", "*/process:none*", "*/policy:none*")))
```

## [HIGH] Bad Opsec Defaults Sacrificial Processes With Improper Arguments

Detects attackers using tooling with bad opsec defaults.
E.g. spawning a sacrificial process to inject a capability into the process without taking into account how the process is normally run.
One trivial example of this is using rundll32.exe without arguments as a sacrificial process (default in CS, now highlighted by c2lint), running WerFault without arguments (Kraken - credit am0nsec), and other examples.

author: Oleg Kolesnikov @securonix invrep_de, oscd.community, Florian Roth (Nextron Systems), Christian Burkard (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_susp_bad_opsec_sacrificial_processes.yml` | id: `a7c3d773-caef-227e-a7e7-c2f13c622329` | tags: attack.stealth, attack.t1218.011

False positives: Unlikely

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (((action_process_image_path contains "\WerFault.exe" and action_process_image_command_line contains "WerFault.exe") or (action_process_image_path contains "\rundll32.exe" and action_process_image_command_line contains "rundll32.exe") or (action_process_image_path contains "\regsvcs.exe" and action_process_image_command_line contains "regsvcs.exe") or (action_process_image_path contains "\regasm.exe" and action_process_image_command_line contains "regasm.exe") or (action_process_image_path contains "\regsvr32.exe" and action_process_image_command_line contains "regsvr32.exe")) and (not ((actor_process_image_path contains "\AppData\Local\Microsoft\EdgeUpdate\Install\{" and action_process_image_path contains "\rundll32.exe" and action_process_image_command_line contains "rundll32.exe") or ((actor_process_image_path in ("*\AppData\Local\BraveSoftware\Brave-Browser\Application\*", "*\AppData\Local\Google\Chrome\Application\*")) and actor_process_image_path contains "\Installer\setup.exe" and actor_process_command_line contains "--uninstall " and action_process_image_path contains "\rundll32.exe" and action_process_image_command_line contains "rundll32.exe")))))
```

## [HIGH] Base64 Encoded PowerShell Command Detected

Detects usage of the "FromBase64String" function in the commandline which is used to decode a base64 encoded string

author: Florian Roth (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_powershell_frombase64string.yml` | id: `e32d4572-9826-4738-b651-95fa63747e8a` | tags: attack.stealth, attack.t1027, attack.execution, attack.t1140, attack.t1059.001

False positives: Administrative script libraries

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and action_process_image_command_line contains "::FromBase64String(")
```

## [HIGH] Base64 MZ Header In CommandLine

Detects encoded base64 MZ header in the commandline

author: Nasreddine Bencherchali (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_susp_inline_base64_mz_header.yml` | id: `22e58743-4ac8-4a9f-bf19-00a0428d8c5f` | tags: attack.execution

False positives: Unlikely

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_process_image_command_line in ("*TVqQAAMAAAAEAAAA*", "*TVpQAAIAAAAEAA8A*", "*TVqAAAEAAAAEABAA*", "*TVoAAAAAAAAAAAAA*", "*TVpTAQEAAAAEAAAA*")))
```

## [HIGH] Bypass UAC via Fodhelper.exe

Identifies use of Fodhelper.exe to bypass User Account Control. Adversaries use this technique to execute privileged processes.

author: E.M. Anhaus (originally from Atomic Blue Detections, Tony Lambert), oscd.community | status: test | rule: `process_creation/proc_creation_win_uac_bypass_fodhelper.yml` | id: `7f741dcf-fc22-4759-87b4-9ae8376676a2` | tags: attack.privilege-escalation, attack.t1548.002

False positives: Legitimate use of fodhelper.exe utility by legitimate user

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and actor_process_image_path contains "\fodhelper.exe")
```

## [HIGH] CMSTP Execution Process Creation

Detects various indicators of Microsoft Connection Manager Profile Installer execution

author: Nik Seetharaman | status: stable | rule: `process_creation/proc_creation_win_cmstp_execution_by_creation.yml` | id: `7d4cdc5a-0076-40ca-aac8-f7e714570e47` | tags: attack.execution, attack.stealth, attack.t1218.003, attack.g0069

False positives: Legitimate CMSTP use (unlikely in modern enterprise environments)

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and actor_process_image_path contains "\cmstp.exe")
```

## [HIGH] Cab File Extraction Via Wusa.EXE From Potentially Suspicious Paths

Detects the execution of the "wusa.exe" (Windows Update Standalone Installer) utility to extract ".cab" files using the "/extract" argument from potentially suspicious paths.

author: Nasreddine Bencherchali (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_wusa_cab_files_extraction_from_susp_paths.yml` | id: `c74c0390-3e20-41fd-a69a-128f0275a5ea` | tags: attack.execution

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((action_process_image_path contains "\wusa.exe" and action_process_image_command_line contains "/extract:") and (action_process_image_command_line in ("*:\PerfLogs\*", "*:\Users\Public\*", "*:\Windows\Temp\*", "*\Appdata\Local\Temp\*"))))
```

## [HIGH] Chopper Webshell Process Pattern

Detects patterns found in process executions cause by China Chopper like tiny (ASPX) webshells

author: Florian Roth (Nextron Systems), MSTI (query) | status: test | rule: `process_creation/proc_creation_win_webshell_chopper.yml` | id: `fa3c117a-bc0d-416e-a31b-0c0e80653efb` | tags: attack.persistence, attack.discovery, attack.t1505.003, attack.t1018, attack.t1033, attack.t1087

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((action_process_image_path contains "\w3wp.exe" or actor_process_image_path contains "\w3wp.exe") and (action_process_image_command_line in ("*&ipconfig&echo*", "*&quser&echo*", "*&whoami&echo*", "*&c:&echo*", "*&cd&echo*", "*&dir&echo*", "*&echo [E]*", "*&echo [S]*"))))
```

## [HIGH] Chromium Browser Headless Execution To Mockbin Like Site

Detects the execution of a Chromium based browser process with the "headless" flag and a URL pointing to the mockbin.org service (which can be used to exfiltrate data).

author: X__Junior (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_browsers_chromium_mockbin_abuse.yml` | id: `1c526788-0abe-4713-862f-b520da5e5316` | tags: attack.execution

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((action_process_image_path in ("*\brave.exe", "*\chrome.exe", "*\msedge.exe", "*\opera.exe", "*\vivaldi.exe")) and action_process_image_command_line contains "--headless" and (action_process_image_command_line in ("*://run.mocky*", "*://mockbin*"))))
```

## [HIGH] Cmd.EXE Missing Space Characters Execution Anomaly

Detects Windows command lines that miss a space before or after the /c flag when running a command using the cmd.exe.
This could be a sign of obfuscation of a fat finger problem (typo by the developer).

author: Florian Roth (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_cmd_no_space_execution.yml` | id: `a16980c2-0c56-4de0-9a79-17971979efdd` | tags: attack.execution, attack.t1059.001

False positives: Legitimate use of cmd.exe with no arguments e.g. via system("") in C to enable ANSI escape codes

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (((action_process_image_command_line in ("*cmd.exe/c*", "*\cmd/c*", "*"cmd/c*", "*cmd.exe/k*", "*\cmd/k*", "*"cmd/k*", "*cmd.exe/r*", "*\cmd/r*", "*"cmd/r*")) or (action_process_image_command_line in ("*/cwhoami*", "*/cpowershell*", "*/cschtasks*", "*/cbitsadmin*", "*/ccertutil*", "*/kwhoami*", "*/kpowershell*", "*/kschtasks*", "*/kbitsadmin*", "*/kcertutil*")) or (action_process_image_command_line in ("*cmd.exe /c*", "*cmd /c*", "*cmd.exe /k*", "*cmd /k*", "*cmd.exe /r*", "*cmd /r*"))) and (not ((action_process_image_command_line in ("*cmd.exe /c *", "*cmd /c *", "*cmd.exe /k *", "*cmd /k *", "*cmd.exe /r *", "*cmd /r *")) or (action_process_image_command_line in ("*AppData\Local\Programs\Microsoft VS Code\resources\app\node_modules*", "*cmd.exe/c .", "cmd.exe /c", "cmd /c"))))))
```

## [HIGH] Conhost.exe CommandLine Path Traversal

detects the usage of path traversal in conhost.exe indicating possible command/argument confusion/hijacking

author: Nasreddine Bencherchali (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_conhost_path_traversal.yml` | id: `ee5e119b-1f75-4b34-add8-3be976961e39` | tags: attack.execution, attack.t1059.003

False positives: Unlikely

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (actor_process_command_line contains "conhost" and action_process_image_command_line contains "/../../"))
```

## [HIGH] Copy From VolumeShadowCopy Via Cmd.EXE

Detects the execution of the builtin "copy" command that targets a shadow copy (sometimes used to copy registry hives that are in use)

author: Max Altgelt (Nextron Systems), Tobias Michalski (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_cmd_shadowcopy_access.yml` | id: `c73124a7-3e89-44a3-bdc1-25fe4df754b1` | tags: attack.impact, attack.t1490

False positives: Backup scenarios using the commandline

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_process_image_command_line contains "copy " and action_process_image_command_line contains "\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy"))
```

## [HIGH] Curl Download And Execute Combination

Adversaries can use curl to download payloads remotely and execute them. Curl is included by default in Windows 10 build 17063 and later.

author: Sreeman, Nasreddine Bencherchali (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_cmd_curl_download_exec_combo.yml` | id: `21dd6d38-2b18-4453-9404-a0fe4a0cc288` | tags: attack.stealth, attack.t1218, attack.command-and-control, attack.t1105

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((action_process_image_command_line contains " -c " or action_process_image_command_line contains " /c " or action_process_image_command_line contains " –c " or action_process_image_command_line contains " —c " or action_process_image_command_line contains " ―c ") and (action_process_image_command_line contains "curl " and action_process_image_command_line contains "http" and action_process_image_command_line contains "-o" and action_process_image_command_line contains "&")))
```

## [HIGH] DLL Sideloading by VMware Xfer Utility

Detects execution of VMware Xfer utility (VMwareXferlogs.exe) from the non-default directory which may be an attempt to sideload arbitrary DLL

author: Nasreddine Bencherchali (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_dll_sideload_vmware_xfer.yml` | id: `ebea773c-a8f1-42ad-a856-00cb221966e8` | tags: attack.privilege-escalation, attack.persistence, attack.execution, attack.stealth, attack.t1574.001

False positives: Unlikely

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_process_image_path contains "\VMwareXferlogs.exe" and (not action_process_image_path contains "C:\Program Files\VMware\")))
```

## [HIGH] DNS Exfiltration and Tunneling Tools Execution

Well-known DNS Exfiltration tools execution

author: Daniil Yugoslavskiy, oscd.community | status: test | rule: `process_creation/proc_creation_win_dns_exfiltration_tools_execution.yml` | id: `98a96a5a-64a0-4c42-92c5-489da3866cb0` | tags: attack.exfiltration, attack.t1048.001, attack.command-and-control, attack.t1071.004, attack.t1132.001

False positives: Unlikely

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_process_image_path in ("*\iodine.exe", "*\dnscat2*")))
```

## [HIGH] DSInternals Suspicious PowerShell Cmdlets

Detects execution and usage of the DSInternals PowerShell module. Which can be used to perform what might be considered as suspicious activity such as dumping DPAPI backup keys or manipulating NTDS.DIT files.
The DSInternals PowerShell Module exposes several internal features of Active Directory and Azure Active Directory. These include FIDO2 and NGC key auditing, offline ntds.dit file manipulation, password auditing, DC recovery from IFM backups and password hash calculation.

author: Nasreddine Bencherchali (Nextron Systems), Nounou Mbeiri | status: test | rule: `process_creation/proc_creation_win_powershell_dsinternals_cmdlets.yml` | id: `43d91656-a9b2-4541-b7e2-6a9bd3a13f4e` | tags: attack.execution, attack.t1059.001

False positives: Legitimate usage of DSInternals for administration or audit purpose.

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_process_image_command_line in ("*Add-ADDBSidHistory*", "*Add-ADNgcKey*", "*Add-ADReplNgcKey*", "*ConvertFrom-ADManagedPasswordBlob*", "*ConvertFrom-GPPrefPassword*", "*ConvertFrom-ManagedPasswordBlob*", "*ConvertFrom-UnattendXmlPassword*", "*ConvertFrom-UnicodePassword*", "*ConvertTo-AADHash*", "*ConvertTo-GPPrefPassword*", "*ConvertTo-KerberosKey*", "*ConvertTo-LMHash*", "*ConvertTo-MsoPasswordHash*", "*ConvertTo-NTHash*", "*ConvertTo-OrgIdHash*", "*ConvertTo-UnicodePassword*", "*Disable-ADDBAccount*", "*Enable-ADDBAccount*", "*Get-ADDBAccount*", "*Get-ADDBBackupKey*", "*Get-ADDBDomainController*", "*Get-ADDBGroupManagedServiceAccount*", "*Get-ADDBKdsRootKey*", "*Get-ADDBSchemaAttribute*", "*Get-ADDBServiceAccount*", "*Get-ADDefaultPasswordPolicy*", "*Get-ADKeyCredential*", "*Get-ADPasswordPolicy*", "*Get-ADReplAccount*", "*Get-ADReplBackupKey*", "*Get-ADReplicationAccount*", "*Get-ADSIAccount*", "*Get-AzureADUserEx*", "*Get-BootKey*", "*Get-KeyCredential*", "*Get-LsaBackupKey*", "*Get-LsaPolicy*", "*Get-SamPasswordPolicy*", "*Get-SysKey*", "*Get-SystemKey*", "*New-ADDBRestoreFromMediaScript*", "*New-ADKeyCredential*", "*New-ADNgcKey*", "*New-NTHashSet*", "*Remove-ADDBObject*", "*Save-DPAPIBlob*", "*Set-ADAccountPasswordHash*", "*Set-ADDBAccountPassword*", "*Set-ADDBBootKey*", "*Set-ADDBDomainController*", "*Set-ADDBPrimaryGroup*", "*Set-ADDBSysKey*", "*Set-AzureADUserEx*", "*Set-LsaPolicy*", "*Set-SamAccountPasswordHash*", "*Set-WinUserPasswordHash*", "*Test-ADDBPasswordQuality*", "*Test-ADPasswordQuality*", "*Test-ADReplPasswordQuality*", "*Test-PasswordQuality*", "*Unlock-ADDBAccount*", "*Write-ADNgcKey*", "*Write-ADReplNgcKey*")))
```

## [HIGH] Delete All Scheduled Tasks

Detects the usage of schtasks with the delete flag and the asterisk symbol to delete all tasks from the schedule of the local computer, including tasks scheduled by other users.

author: Nasreddine Bencherchali (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_schtasks_delete_all.yml` | id: `220457c1-1c9f-4c2e-afe6-9598926222c1` | tags: attack.impact, attack.t1489

False positives: Unlikely

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_process_image_path contains "\schtasks.exe" and (action_process_image_command_line contains " /delete " and action_process_image_command_line contains "/tn *" and action_process_image_command_line contains " /f")))
```

## [HIGH] Deletion of Volume Shadow Copies via WMI with PowerShell

Detects deletion of Windows Volume Shadow Copies with PowerShell code and Get-WMIObject. This technique is used by numerous ransomware families such as Sodinokibi/REvil

author: Tim Rauch, Elastic (idea) | status: test | rule: `process_creation/proc_creation_win_powershell_shadowcopy_deletion.yml` | id: `21ff4ca9-f13a-41ad-b828-0077b2af2e40` | tags: attack.impact, attack.t1490

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((action_process_image_command_line in ("*Get-WmiObject*", "*gwmi*", "*Get-CimInstance*", "*gcim*")) and action_process_image_command_line contains "Win32_ShadowCopy" and (action_process_image_command_line in ("*.Delete()*", "*Remove-WmiObject*", "*rwmi*", "*Remove-CimInstance*", "*rcim*"))))
```

## [HIGH] Devtoolslauncher.exe Executes Specified Binary

The Devtoolslauncher.exe executes other binary

author: Beyu Denis, oscd.community (rule), @_felamos (idea) | status: test | rule: `process_creation/proc_creation_win_lolbin_devtoolslauncher.yml` | id: `cc268ac1-42d9-40fd-9ed3-8c4e1a5b87e6` | tags: attack.stealth, attack.t1218

False positives: Legitimate use of devtoolslauncher.exe by legitimate user

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_process_image_path contains "\devtoolslauncher.exe" and action_process_image_command_line contains "LaunchForDeploy"))
```

## [HIGH] Disabled IE Security Features

Detects command lines that indicate unwanted modifications to registry keys that disable important Internet Explorer security features

author: Florian Roth (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_powershell_disable_ie_features.yml` | id: `fb50eb7a-5ab1-43ae-bcc9-091818cb8424` | tags: attack.defense-impairment, attack.t1685

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((action_process_image_command_line contains " -name IEHarden " and action_process_image_command_line contains " -value 0 ") or (action_process_image_command_line contains " -name DEPOff " and action_process_image_command_line contains " -value 1 ") or (action_process_image_command_line contains " -name DisableFirstRunCustomize " and action_process_image_command_line contains " -value 2 ")))
```

## [HIGH] Disabled Volume Snapshots

Detects commands that temporarily turn off Volume Snapshots

author: Florian Roth (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_reg_volsnap_disable.yml` | id: `dee4af55-1f22-4e1d-a9d2-4bdc7ecb472a` | tags: attack.defense-impairment, attack.t1685

False positives: Legitimate administration

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_process_image_command_line contains "\Services\VSS\Diag" and action_process_image_command_line contains "/d Disabled"))
```

## [HIGH] ETW Logging Tamper In .NET Processes Via CommandLine

Detects changes to environment variables related to ETW logging via the CommandLine.
This could indicate potential adversaries stopping ETW providers recording loaded .NET assemblies.

author: Roberto Rodriguez (Cyb3rWard0g), OTR (Open Threat Research) | status: test | rule: `process_creation/proc_creation_win_susp_etw_modification_cmdline.yml` | id: `41421f44-58f9-455d-838a-c398859841d4` | tags: attack.defense-impairment, attack.t1685

False positives: Unlikely

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_process_image_command_line in ("*COMPlus_ETWEnabled*", "*COMPlus_ETWFlags*")))
```

## [HIGH] ETW Trace Evasion Activity

Detects command line activity that tries to clear or disable any ETW trace log which could be a sign of logging evasion.

author: @neu5ron, Florian Roth (Nextron Systems), Jonhnathan Ribeiro, oscd.community | status: test | rule: `process_creation/proc_creation_win_susp_etw_trace_evasion.yml` | id: `a238b5d0-ce2d-4414-a676-7a531b3d13d6` | tags: attack.stealth, attack.defense-impairment, attack.t1070, attack.t1685

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((action_process_image_command_line contains "cl" and action_process_image_command_line contains "/Trace") or (action_process_image_command_line contains "clear-log" and action_process_image_command_line contains "/Trace") or (action_process_image_command_line contains "sl" and action_process_image_command_line contains "/e:false") or (action_process_image_command_line contains "set-log" and action_process_image_command_line contains "/e:false") or (action_process_image_command_line contains "logman" and action_process_image_command_line contains "update" and action_process_image_command_line contains "trace" and action_process_image_command_line contains "--p" and action_process_image_command_line contains "-ets") or action_process_image_command_line contains "Remove-EtwTraceProvider" or (action_process_image_command_line contains "Set-EtwTraceProvider" and action_process_image_command_line contains "0x11")))
```

## [HIGH] Email Exifiltration Via Powershell

Detects email exfiltration via powershell cmdlets

author: Nasreddine Bencherchali (Nextron Systems),  Azure-Sentinel (idea) | status: test | rule: `process_creation/proc_creation_win_powershell_email_exfil.yml` | id: `312d0384-401c-4b8b-abdf-685ffba9a332` | tags: attack.exfiltration

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((action_process_image_path in ("*\powershell.exe", "*\pwsh.exe")) and (action_process_image_command_line contains "Add-PSSnapin" and action_process_image_command_line contains "Get-Recipient" and action_process_image_command_line contains "-ExpandProperty" and action_process_image_command_line contains "EmailAddresses" and action_process_image_command_line contains "SmtpAddress" and action_process_image_command_line contains "-hidetableheaders")))
```

## [HIGH] Enable LM Hash Storage - ProcCreation

Detects changes to the "NoLMHash" registry value in order to allow Windows to store LM Hashes.
By setting this registry value to "0" (DWORD), Windows will be allowed to store a LAN manager hash of your password in Active Directory and local SAM databases.

author: Nasreddine Bencherchali (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_reg_nolmhash.yml` | id: `98dedfdd-8333-49d4-9f23-d7018cccae53` | tags: attack.persistence, attack.defense-impairment, attack.t1112

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_process_image_command_line contains "\System\CurrentControlSet\Control\Lsa" and action_process_image_command_line contains "NoLMHash" and action_process_image_command_line contains " 0"))
```

## [HIGH] Execute Pcwrun.EXE To Leverage Follina

Detects indirect command execution via Program Compatibility Assistant "pcwrun.exe" leveraging the follina (CVE-2022-30190) vulnerability

author: Nasreddine Bencherchali (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_lolbin_pcwrun_follina.yml` | id: `6004abd0-afa4-4557-ba90-49d172e0a299` | tags: attack.stealth, attack.t1218, attack.execution

False positives: Unlikely

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_process_image_path contains "\pcwrun.exe" and action_process_image_command_line contains "../"))
```

## [HIGH] Execution of Powershell Script in Public Folder

This rule detects execution of PowerShell scripts located in the "C:\Users\Public" folder

author: Max Altgelt (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_powershell_public_folder.yml` | id: `fb9d3ff7-7348-46ab-af8c-b55f5fbf39b4` | tags: attack.execution, attack.t1059.001

False positives: Unlikely

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((action_process_image_path in ("*\powershell.exe", "*\pwsh.exe")) and (action_process_image_command_line in ("*-f C:\Users\Public*", "*-f "C:\Users\Public*", "*-f %Public%*", "*-fi C:\Users\Public*", "*-fi "C:\Users\Public*", "*-fi %Public%*", "*-fil C:\Users\Public*", "*-fil "C:\Users\Public*", "*-fil %Public%*", "*-file C:\Users\Public*", "*-file "C:\Users\Public*", "*-file %Public%*"))))
```

## [HIGH] Execution via WorkFolders.exe

Detects using WorkFolders.exe to execute an arbitrary control.exe

author: Maxime Thiebaut (@0xThiebaut) | status: test | rule: `process_creation/proc_creation_win_susp_workfolders.yml` | id: `0bbc6369-43e3-453d-9944-cae58821c173` | tags: attack.stealth, attack.t1218

False positives: Legitimate usage of the uncommon Windows Work Folders feature.

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((action_process_image_path contains "\control.exe" and actor_process_image_path contains "\WorkFolders.exe") and (not action_process_image_path = "C:\Windows\System32\control.exe")))
```

## [HIGH] Execution via stordiag.exe

Detects the use of stordiag.exe to execute schtasks.exe systeminfo.exe and fltmc.exe

author: Austin Songer (@austinsonger) | status: test | rule: `process_creation/proc_creation_win_stordiag_susp_child_process.yml` | id: `961e0abb-1b1e-4c84-a453-aafe56ad0d34` | tags: attack.stealth, attack.t1218

False positives: Legitimate usage of stordiag.exe.

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((actor_process_image_path contains "\stordiag.exe" and (action_process_image_path in ("*\schtasks.exe", "*\systeminfo.exe", "*\fltmc.exe"))) and (not (actor_process_image_path in ("c:\windows\system32\*", "c:\windows\syswow64\*")))))
```

## [HIGH] Explorer NOUACCHECK Flag

Detects suspicious starts of explorer.exe that use the /NOUACCHECK flag that allows to run all sub processes of that newly started explorer.exe without any UAC checks

author: Florian Roth (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_explorer_nouaccheck.yml` | id: `534f2ef7-e8a2-4433-816d-c91bccde289b` | tags: attack.privilege-escalation, attack.t1548.002

False positives: Domain Controller User Logon; Unknown how many legitimate software products use that method

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((action_process_image_path contains "\explorer.exe" and action_process_image_command_line contains "/NOUACCHECK") and (not (actor_process_command_line = "C:\Windows\system32\svchost.exe -k netsvcs -p -s Schedule" or actor_process_image_path = "C:\Windows\System32\svchost.exe"))))
```

## [HIGH] File Download with Headless Browser

Detects execution of chromium based browser in headless mode using the "dump-dom" command line to download files

author: Sreeman, Florian Roth (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_browsers_chromium_headless_file_download.yml` | id: `0e8cfe08-02c9-4815-a2f8-0d157b7ed33e` | tags: attack.command-and-control, attack.stealth, attack.t1105, attack.t1564.003

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (((action_process_image_path in ("*\brave.exe", "*\chrome.exe", "*\msedge.exe", "*\opera.exe", "*\vivaldi.exe")) and (action_process_image_command_line contains "--headless" and action_process_image_command_line contains "dump-dom" and action_process_image_command_line contains "http")) and (not (((action_process_image_path in ("C:\Program Files (x86)\Microsoft\Edge\Application\*", "C:\Program Files (x86)\Microsoft\EdgeCore\*", "C:\Program Files (x86)\Microsoft\EdgeWebView\*", "C:\Program Files\Microsoft\Edge\Application\*", "C:\Program Files\Microsoft\EdgeCore\*", "C:\Program Files\Microsoft\EdgeWebView\*", "C:\Program Files\WindowsApps\Microsoft.MicrosoftEdge*")) and (action_process_image_path in ("*\msedge.exe", "*\msedgewebview2.exe", "*\MicrosoftEdge.exe")) and action_process_image_command_line contains "--headless --disable-gpu --disable-extensions --disable-plugins --mute-audio --no-first-run --incognito --aggressive-cache-discard --dump-dom") or ((action_process_image_path in ("*\AppData\Local\Microsoft\WindowsApps\*", "*\Windows\SystemApps\Microsoft.MicrosoftEdge*")) and (action_process_image_path in ("*\msedge.exe", "*\MicrosoftEdge.exe")) and action_process_image_command_line contains "--headless --disable-gpu --disable-extensions --disable-plugins --mute-audio --no-first-run --incognito --aggressive-cache-discard --dump-dom")))))
```

## [HIGH] File Explorer Folder Opened Using Explorer Folder Shortcut Via Shell

Detects the initial execution of "cmd.exe" which spawns "explorer.exe" with the appropriate command line arguments for opening the "My Computer" folder.

author: @Kostastsale | status: test | rule: `process_creation/proc_creation_win_explorer_folder_shortcut_via_shell_binary.yml` | id: `c3d76afc-93df-461e-8e67-9b2bad3f2ac4` | tags: attack.discovery, attack.t1135

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((actor_process_image_path in ("*\cmd.exe", "*\powershell.exe", "*\pwsh.exe")) and action_process_image_path contains "\explorer.exe" and action_process_image_command_line contains "shell:mycomputerfolder"))
```

## [HIGH] Forfiles.EXE Child Process Masquerading

Detects the execution of "forfiles" from a non-default location, in order to potentially spawn a custom "cmd.exe" from the current working directory.

author: Nasreddine Bencherchali (Nextron Systems), Anish Bogati | status: test | rule: `process_creation/proc_creation_win_forfiles_child_process_masquerading.yml` | id: `f53714ec-5077-420e-ad20-907ff9bb2958` | tags: attack.stealth, attack.t1036

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (((actor_process_command_line in ("*.exe", "*.exe"")) and action_process_image_path contains "\cmd.exe" and action_process_image_command_line contains "/c echo "") and (not ((actor_process_image_path in ("*:\Windows\System32\*", "*:\Windows\SysWOW64\*")) and actor_process_image_path contains "\forfiles.exe" and (action_process_image_path in ("*:\Windows\System32\*", "*:\Windows\SysWOW64\*")) and action_process_image_path contains "\cmd.exe"))))
```

## [HIGH] HTML Help HH.EXE Suspicious Child Process

Detects a suspicious child process of a Microsoft HTML Help (HH.exe)

author: Maxim Pavlunin, Nasreddine Bencherchali (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_hh_html_help_susp_child_process.yml` | id: `52cad028-0ff0-4854-8f67-d25dfcbc78b4` | tags: attack.execution, attack.initial-access, attack.stealth, attack.t1047, attack.t1059.001, attack.t1059.003, attack.t1059.005, attack.t1059.007, attack.t1218, attack.t1218.001, attack.t1218.010, attack.t1218.011, attack.t1566, attack.t1566.001

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (actor_process_image_path contains "\hh.exe" and (action_process_image_path in ("*\CertReq.exe", "*\CertUtil.exe", "*\cmd.exe", "*\cscript.exe", "*\installutil.exe", "*\MSbuild.exe", "*\MSHTA.EXE", "*\msiexec.exe", "*\powershell.exe", "*\pwsh.exe", "*\regsvr32.exe", "*\rundll32.exe", "*\schtasks.exe", "*\wmic.exe", "*\wscript.exe"))))
```

## [HIGH] HackTool - ADCSPwn Execution

Detects command line parameters used by ADCSPwn, a tool to escalate privileges in an active directory network by coercing authenticate from machine accounts and relaying to the certificate service

author: Florian Roth (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_hktl_adcspwn.yml` | id: `cd8c163e-a19b-402e-bdd5-419ff5859f12` | tags: attack.collection, attack.credential-access, attack.t1557.001

False positives: Unlikely

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_process_image_command_line contains " --adcs " and action_process_image_command_line contains " --port "))
```

## [HIGH] HackTool - Covenant PowerShell Launcher

Detects suspicious command lines used in Covenant luanchers

author: Florian Roth (Nextron Systems), Jonhnathan Ribeiro, oscd.community | status: test | rule: `process_creation/proc_creation_win_hktl_covenant.yml` | id: `c260b6db-48ba-4b4a-a76f-2f67644e99d2` | tags: attack.execution, attack.stealth, attack.t1059.001, attack.t1564.003

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (((action_process_image_command_line contains "-Sta" and action_process_image_command_line contains "-Nop" and action_process_image_command_line contains "-Window" and action_process_image_command_line contains "Hidden") and (action_process_image_command_line in ("*-Command*", "*-EncodedCommand*"))) or (action_process_image_command_line in ("*sv o (New-Object IO.MemorySteam);sv d *", "*mshta file.hta*", "*GruntHTTP*", "*-EncodedCommand cwB2ACAAbwAgA*"))))
```

## [HIGH] HackTool - CrackMapExec Execution

This rule detect common flag combinations used by CrackMapExec in order to detect its use even if the binary has been replaced.

author: Florian Roth (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_hktl_crackmapexec_execution.yml` | id: `42a993dd-bb3e-48c8-b372-4d6684c4106c` | tags: attack.execution, attack.persistence, attack.privilege-escalation, attack.credential-access, attack.discovery, attack.t1047, attack.t1053, attack.t1059.003, attack.t1059.001, attack.t1110, attack.t1201

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((action_process_image_path contains "\crackmapexec.exe" or action_process_image_command_line contains " -M pe_inject " or (action_process_image_command_line contains " --local-auth" and action_process_image_command_line contains " -u " and action_process_image_command_line contains " -x ") or (action_process_image_command_line contains " --local-auth" and action_process_image_command_line contains " -u " and action_process_image_command_line contains " -p " and action_process_image_command_line contains " -H 'NTHASH'") or (action_process_image_command_line contains " mssql " and action_process_image_command_line contains " -u " and action_process_image_command_line contains " -p " and action_process_image_command_line contains " -M " and action_process_image_command_line contains " -d ") or (action_process_image_command_line contains " smb " and action_process_image_command_line contains " -u " and action_process_image_command_line contains " -H " and action_process_image_command_line contains " -M " and action_process_image_command_line contains " -o ") or (action_process_image_command_line contains " smb " and action_process_image_command_line contains " -u " and action_process_image_command_line contains " -p " and action_process_image_command_line contains " --local-auth")) or ((action_process_image_command_line contains " --local-auth" and action_process_image_command_line contains " -u " and action_process_image_command_line contains " -p ") and (action_process_image_command_line contains " 10." and action_process_image_command_line contains " 192.168." and action_process_image_command_line contains "/24 "))))
```

## [HIGH] HackTool - CrackMapExec Execution Patterns

Detects various execution patterns of the CrackMapExec pentesting framework

author: Thomas Patzke | status: stable | rule: `process_creation/proc_creation_win_hktl_crackmapexec_execution_patterns.yml` | id: `058f4380-962d-40a5-afce-50207d36d7e2` | tags: attack.privilege-escalation, attack.persistence, attack.execution, attack.t1047, attack.t1053, attack.t1059.003, attack.t1059.001, attack.s0106

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_process_image_command_line in ("*cmd.exe /Q /c * 1> \\*\*\* 2>&1*", "*cmd.exe /C * > \\*\*\* 2>&1*", "*cmd.exe /C * > *\Temp\* 2>&1*", "*powershell.exe -exec bypass -noni -nop -w 1 -C "*", "*powershell.exe -noni -nop -w 1 -enc *")))
```

## [HIGH] HackTool - CrackMapExec Process Patterns

Detects suspicious process patterns found in logs when CrackMapExec is used

author: Florian Roth (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_hktl_crackmapexec_patterns.yml` | id: `f26307d8-14cd-47e3-a26b-4b4769f24af6` | tags: attack.credential-access, attack.t1003.001

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (((action_process_image_command_line contains "tasklist /fi " and action_process_image_command_line contains "Imagename eq lsass.exe") and (action_process_image_command_line in ("*cmd.exe /c *", "*cmd.exe /r *", "*cmd.exe /k *", "*cmd /c *", "*cmd /r *", "*cmd /k *")) and (action_process_username in ("*AUTHORI*", "*AUTORI*"))) or (action_process_image_command_line contains "do rundll32.exe C:\windows\System32\comsvcs.dll, MiniDump" and action_process_image_command_line contains "\Windows\Temp\" and action_process_image_command_line contains " full" and action_process_image_command_line contains "%%B") or (action_process_image_command_line contains "tasklist /v /fo csv" and action_process_image_command_line contains "findstr /i "lsass"")))
```

## [HIGH] HackTool - Default PowerSploit/Empire Scheduled Task Creation

Detects the creation of a schtask via PowerSploit or Empire Default Configuration.

author: Markus Neis, @Karneades | status: test | rule: `process_creation/proc_creation_win_hktl_powersploit_empire_default_schtasks.yml` | id: `56c217c3-2de2-479b-990f-5c109ba8458f` | tags: attack.execution, attack.persistence, attack.privilege-escalation, attack.s0111, attack.g0022, attack.g0060, attack.t1053.005, attack.t1059.001

False positives: Unlikely

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((actor_process_image_path in ("*\powershell.exe", "*\pwsh.exe")) and action_process_image_path contains "\schtasks.exe" and (action_process_image_command_line contains "/Create" and action_process_image_command_line contains "powershell.exe -NonI" and action_process_image_command_line contains "/TN Updater /TR") and (action_process_image_command_line in ("*/SC ONLOGON*", "*/SC DAILY /ST*", "*/SC ONIDLE*", "*/SC HOURLY*"))))
```

## [HIGH] HackTool - Empire PowerShell Launch Parameters

Detects suspicious powershell command line parameters used in Empire

author: Florian Roth (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_hktl_empire_powershell_launch.yml` | id: `79f4ede3-402e-41c8-bc3e-ebbf5f162581` | tags: attack.execution, attack.t1059.001

False positives: Other tools that incidentally use the same command line parameters

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_process_image_command_line in ("* -NoP -sta -NonI -W Hidden -Enc *", "* -noP -sta -w 1 -enc *", "* -NoP -NonI -W Hidden -enc *", "* -noP -sta -w 1 -enc*", "* -enc  SQB*", "* -nop -exec bypass -EncodedCommand *")))
```

## [HIGH] HackTool - Hashcat Password Cracker Execution

Execute Hashcat.exe with provided SAM file from registry of Windows and Password list to crack against

author: frack113 | status: test | rule: `process_creation/proc_creation_win_hktl_hashcat.yml` | id: `39b31e81-5f5f-4898-9c0e-2160cfc0f9bf` | tags: attack.credential-access, attack.t1110.002

False positives: Tools that use similar command line flags and values

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_process_image_path contains "\hashcat.exe" or (action_process_image_command_line contains "-a " and action_process_image_command_line contains "-m 1000 " and action_process_image_command_line contains "-r ")))
```

## [HIGH] HackTool - Htran/NATBypass Execution

Detects executable names or flags used by Htran or Htran-like tools (e.g. NATBypass)

author: Florian Roth (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_hktl_htran_or_natbypass.yml` | id: `f5e3b62f-e577-4e59-931e-0a15b2b94e1e` | tags: attack.command-and-control, attack.t1090, attack.s0040

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((action_process_image_path in ("*\htran.exe", "*\lcx.exe")) or (action_process_image_command_line in ("*.exe -tran *", "*.exe -slave *"))))
```

## [HIGH] HackTool - Hydra Password Bruteforce Execution

Detects command line parameters used by Hydra password guessing hack tool

author: Vasiliy Burov | status: test | rule: `process_creation/proc_creation_win_hktl_hydra.yml` | id: `aaafa146-074c-11eb-adc1-0242ac120002` | tags: attack.credential-access, attack.t1110, attack.t1110.001

False positives: Software that uses the caret encased keywords PASS and USER in its command line

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((action_process_image_command_line contains "-u " and action_process_image_command_line contains "-p ") and (action_process_image_command_line in ("*^USER^*", "*^PASS^*"))))
```

## [HIGH] HackTool - Impacket Tools Execution

Detects the execution of different compiled Windows binaries of the impacket toolset (based on names or part of their names - could lead to false positives)

author: Florian Roth (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_hktl_impacket_tools.yml` | id: `4627c6ae-6899-46e2-aa0c-6ebcb1becd19` | tags: attack.collection, attack.execution, attack.credential-access, attack.t1557.001

False positives: Legitimate use of the impacket tools

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((action_process_image_path in ("*\goldenPac*", "*\karmaSMB*", "*\kintercept*", "*\ntlmrelayx*", "*\rpcdump*", "*\samrdump*", "*\secretsdump*", "*\smbexec*", "*\smbrelayx*", "*\wmiexec*", "*\wmipersist*")) or (action_process_image_path in ("*\atexec_windows.exe", "*\dcomexec_windows.exe", "*\dpapi_windows.exe", "*\findDelegation_windows.exe", "*\GetADUsers_windows.exe", "*\GetNPUsers_windows.exe", "*\getPac_windows.exe", "*\getST_windows.exe", "*\getTGT_windows.exe", "*\GetUserSPNs_windows.exe", "*\ifmap_windows.exe", "*\mimikatz_windows.exe", "*\netview_windows.exe", "*\nmapAnswerMachine_windows.exe", "*\opdump_windows.exe", "*\psexec_windows.exe", "*\rdp_check_windows.exe", "*\sambaPipe_windows.exe", "*\smbclient_windows.exe", "*\smbserver_windows.exe", "*\sniff_windows.exe", "*\sniffer_windows.exe", "*\split_windows.exe", "*\ticketer_windows.exe"))))
```

## [HIGH] HackTool - Mimikatz Execution

Detection well-known mimikatz command line arguments

author: Teymur Kheirkhabarov, oscd.community, David ANDRE (additional keywords), Tim Shelton | status: test | rule: `process_creation/proc_creation_win_hktl_mimikatz_command_line.yml` | id: `a642964e-bead-4bed-8910-1bb4d63e3b4d` | tags: attack.credential-access, attack.t1003.001, attack.t1003.002, attack.t1003.004, attack.t1003.005, attack.t1003.006

False positives: Unlikely

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((action_process_image_command_line in ("*DumpCreds*", "*mimikatz*")) or (action_process_image_command_line in ("*::aadcookie*", "*::detours*", "*::memssp*", "*::mflt*", "*::ncroutemon*", "*::ngcsign*", "*::printnightmare*", "*::skeleton*", "*::preshutdown*", "*::mstsc*", "*::multirdp*")) or (action_process_image_command_line in ("*rpc::*", "*token::*", "*crypto::*", "*dpapi::*", "*sekurlsa::*", "*kerberos::*", "*lsadump::*", "*privilege::*", "*process::*", "*vault::*"))))
```

## [HIGH] HackTool - Potential Impacket Lateral Movement Activity

Detects wmiexec/dcomexec/atexec/smbexec from Impacket framework

author: Ecco, oscd.community, Jonhnathan Ribeiro, Tim Rauch | status: stable | rule: `process_creation/proc_creation_win_hktl_impacket_lateral_movement.yml` | id: `10c14723-61c7-4c75-92ca-9af245723ad2` | tags: attack.execution, attack.t1047, attack.lateral-movement, attack.t1021.003

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (((actor_process_image_path in ("*\wmiprvse.exe", "*\mmc.exe", "*\explorer.exe", "*\services.exe")) and (action_process_image_command_line contains "cmd.exe" and action_process_image_command_line contains "/Q" and action_process_image_command_line contains "/c" and action_process_image_command_line contains "\\127.0.0.1\" and action_process_image_command_line contains "&1")) or ((actor_process_command_line in ("*svchost.exe -k netsvcs*", "*taskeng.exe*")) and (action_process_image_command_line contains "cmd.exe" and action_process_image_command_line contains "/C" and action_process_image_command_line contains "Windows\Temp\" and action_process_image_command_line contains "&1"))))
```

## [HIGH] HackTool - Pypykatz Credentials Dumping Activity

Detects the usage of "pypykatz" to obtain stored credentials. Adversaries may attempt to extract credential material from the Security Account Manager (SAM) database through Windows registry where the SAM database is stored

author: frack113 | status: test | rule: `process_creation/proc_creation_win_hktl_pypykatz.yml` | id: `a29808fd-ef50-49ff-9c7a-59a9b040b404` | tags: attack.credential-access, attack.t1003.002

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((action_process_image_path in ("*\pypykatz.exe", "*\python.exe")) and (action_process_image_command_line contains "live" and action_process_image_command_line contains "registry")))
```

## [HIGH] HackTool - Quarks PwDump Execution

Detects usage of the Quarks PwDump tool via commandline arguments

author: Nasreddine Bencherchali (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_hktl_quarks_pwdump.yml` | id: `0685b176-c816-4837-8e7b-1216f346636b` | tags: attack.credential-access, attack.t1003.002

False positives: Unlikely

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_process_image_path contains "\QuarksPwDump.exe" or (action_process_image_command_line in (" -dhl", " --dump-hash-local", " -dhdc", " --dump-hash-domain-cached", " --dump-bitlocker", " -dhd ", " --dump-hash-domain ", "--ntds-file"))))
```

## [HIGH] HackTool - RedMimicry Winnti Playbook Execution

Detects actions caused by the RedMimicry Winnti playbook a automated breach emulations utility

author: Alexander Rausch | status: test | rule: `process_creation/proc_creation_win_hktl_redmimicry_winnti_playbook.yml` | id: `95022b85-ff2a-49fa-939a-d7b8f56eeb9b` | tags: attack.execution, attack.stealth, attack.t1106, attack.t1059.003, attack.t1218.011

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((action_process_image_path in ("*\rundll32.exe", "*\cmd.exe")) and (action_process_image_command_line in ("*gthread-3.6.dll*", "*\Windows\Temp\tmp.bat*", "*sigcmm-2.4.dll*"))))
```

## [HIGH] HackTool - SOAPHound Execution

Detects the execution of SOAPHound, a .NET tool for collecting Active Directory data, using specific command-line arguments that may indicate an attempt to extract sensitive AD information.

author: @kostastsale | status: test | rule: `process_creation/proc_creation_win_hktl_soaphound_execution.yml` | id: `e92a4287-e072-4a40-9739-370c106bb750` | tags: attack.discovery, attack.t1087

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((action_process_image_command_line in ("* --buildcache *", "* --bhdump *", "* --certdump *", "* --dnsdump *")) and (action_process_image_command_line in ("* -c *", "* --cachefilename *", "* -o *", "* --outputdirectory*"))))
```

## [HIGH] HackTool - SharPersist Execution

Detects the execution of the hacktool SharPersist - used to deploy various different kinds of persistence mechanisms

author: Florian Roth (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_hktl_sharpersist.yml` | id: `26488ad0-f9fd-4536-876f-52fea846a2e4` | tags: attack.privilege-escalation, attack.execution, attack.persistence, attack.t1053

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((action_process_image_path contains "\SharPersist.exe" or action_process_signature_product = "SharPersist") or (action_process_image_command_line in ("* -t schtask -c *", "* -t startupfolder -c *")) or (action_process_image_command_line contains " -t reg -c " and action_process_image_command_line contains " -m add") or (action_process_image_command_line contains " -t service -c " and action_process_image_command_line contains " -m add") or (action_process_image_command_line contains " -t schtask -c " and action_process_image_command_line contains " -m add")))
```

## [HIGH] HackTool - SharpChisel Execution

Detects usage of the Sharp Chisel via the commandline arguments

author: Nasreddine Bencherchali (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_hktl_sharp_chisel.yml` | id: `cf93e05e-d798-4d9e-b522-b0248dc61eaf` | tags: attack.command-and-control, attack.t1090.001

False positives: Unlikely

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_process_image_path contains "\SharpChisel.exe" or action_process_signature_product = "SharpChisel"))
```

## [HIGH] HackTool - SharpWSUS/WSUSpendu Execution

Detects the execution of SharpWSUS or WSUSpendu, utilities that allow for lateral movement through WSUS.
Windows Server Update Services (WSUS) is a critical component of Windows systems and is frequently configured in a way that allows an attacker to circumvent internal networking limitations.

author: @Kostastsale, Nasreddine Bencherchali (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_hktl_sharpwsus_wsuspendu_execution.yml` | id: `b0ce780f-10bd-496d-9067-066d23dc3aa5` | tags: attack.execution, attack.lateral-movement, attack.t1210

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((action_process_image_command_line contains " -Inject " and (action_process_image_command_line in ("* -PayloadArgs *", "* -PayloadFile *"))) or ((action_process_image_command_line in ("* approve *", "* create *", "* check *", "* delete *")) and (action_process_image_command_line in ("* /payload:*", "* /payload=*", "* /updateid:*", "* /updateid=*")))))
```

## [HIGH] HackTool - WinPwn Execution

Detects commandline keywords indicative of potential usge of the tool WinPwn. A tool for Windows and Active Directory reconnaissance and exploitation.

author: Swachchhanda Shrawan Poudel | status: test | rule: `process_creation/proc_creation_win_hktl_winpwn.yml` | id: `d557dc06-62e8-4468-a8e8-7984124908ce` | tags: attack.credential-access, attack.discovery, attack.execution, attack.privilege-escalation, attack.t1046, attack.t1082, attack.t1106, attack.t1518, attack.t1548.002, attack.t1552.001, attack.t1555, attack.t1555.003

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_process_image_command_line in ("*Offline_Winpwn*", "*WinPwn *", "*WinPwn.exe*", "*WinPwn.ps1*")))
```

## [HIGH] HackTool - Wmiexec Default Powershell Command

Detects the execution of PowerShell with a specific flag sequence that is used by the Wmiexec script

author: Nasreddine Bencherchali (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_hktl_wmiexec_default_powershell.yml` | id: `022eaba8-f0bf-4dd9-9217-4604b0bb3bb0` | tags: attack.lateral-movement, attack.stealth

False positives: Unlikely

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and action_process_image_command_line contains "-NoP -NoL -sta -NonI -W Hidden -Exec Bypass -Enc")
```

## [HIGH] HackTool - XORDump Execution

Detects suspicious use of XORDump process memory dumping utility

author: Florian Roth (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_hktl_xordump.yml` | id: `66e563f9-1cbd-4a22-a957-d8b7c0f44372` | tags: attack.stealth, attack.t1036, attack.t1003.001, attack.credential-access

False positives: Another tool that uses the command line switches of XORdump

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_process_image_path contains "\xordump.exe" or (action_process_image_command_line in ("* -process lsass.exe *", "* -m comsvcs *", "* -m dbghelp *", "* -m dbgcore *"))))
```

## [HIGH] Hacktool Execution - PE Metadata

Detects the execution of different Windows based hacktools via PE metadata (company, product, etc.) even if the files have been renamed

author: Florian Roth (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_hktl_execution_via_pe_metadata.yml` | id: `37c1333a-a0db-48be-b64b-7393b2386e3b` | tags: attack.credential-access, attack.resource-development, attack.t1588.002, attack.t1003

False positives: Unlikely

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and action_process_signature_vendor = "Cube0x0")
```

## [HIGH] IE ZoneMap Setting Downgraded To MyComputer Zone For HTTP Protocols Via CLI

Detects changes to Internet Explorer's (IE / Windows Internet properties) ZoneMap configuration of the "HTTP" and "HTTPS" protocols to point to the "My Computer" zone. This allows downloaded files from the Internet to be granted the same level of trust as files stored locally.

author: Nasreddine Bencherchali (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_registry_ie_security_zone_protocol_defaults_downgrade.yml` | id: `10344bb3-7f65-46c2-b915-2d00d47be5b0` | tags: attack.execution, attack.stealth

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_process_image_command_line contains "\Microsoft\Windows\CurrentVersion\Internet Settings\ZoneMap\ProtocolDefaults" and action_process_image_command_line contains "http" and action_process_image_command_line contains " 0"))
```

## [HIGH] ImagingDevices Unusual Parent/Child Processes

Detects unusual parent or children of the ImagingDevices.exe (Windows Contacts) process as seen being used with Bumblebee activity

author: Nasreddine Bencherchali (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_imagingdevices_unusual_parents.yml` | id: `f11f2808-adb4-46c0-802a-8660db50fa99` | tags: attack.execution, attack.stealth

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (((actor_process_image_path in ("*\WmiPrvSE.exe", "*\svchost.exe", "*\dllhost.exe")) and action_process_image_path contains "\ImagingDevices.exe") or actor_process_image_path contains "\ImagingDevices.exe"))
```

## [HIGH] Interactive AT Job

Detects an interactive AT job, which may be used as a form of privilege escalation.

author: E.M. Anhaus (originally from Atomic Blue Detections, Endgame), oscd.community | status: test | rule: `process_creation/proc_creation_win_at_interactive_execution.yml` | id: `60fc936d-2eb0-4543-8a13-911c750a1dfc` | tags: attack.persistence, attack.execution, attack.privilege-escalation, attack.t1053.002

False positives: Unlikely (at.exe deprecated as of Windows 8)

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_process_image_path contains "\at.exe" and action_process_image_command_line contains "interactive"))
```

## [HIGH] Invoke-Obfuscation CLIP+ Launcher

Detects Obfuscated use of Clip.exe to execute PowerShell

author: Jonathan Cheong, oscd.community | status: test | rule: `process_creation/proc_creation_win_hktl_invoke_obfuscation_clip.yml` | id: `b222df08-0e07-11eb-adc1-0242ac120002` | tags: attack.stealth, attack.t1027, attack.execution, attack.t1059.001

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((action_process_image_command_line contains "cmd" and action_process_image_command_line contains "&&" and action_process_image_command_line contains "clipboard]::" and action_process_image_command_line contains "-f") and (action_process_image_command_line in ("*/c*", "*/r*"))))
```

## [HIGH] Invoke-Obfuscation Obfuscated IEX Invocation

Detects all variations of obfuscated powershell IEX invocation code generated by Invoke-Obfuscation framework from the following code block

author: Daniel Bohannon (@Mandiant/@FireEye), oscd.community | status: test | rule: `process_creation/proc_creation_win_hktl_invoke_obfuscation_obfuscated_iex_commandline.yml` | id: `4bf943c6-5146-4273-98dd-e958fd1e3abf` | tags: attack.stealth, attack.t1027, attack.execution, attack.t1059.001

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_process_image_command_line ~= "\$PSHome\[\s*\d{1,3}\s*\]\s*\+\s*\$PSHome\[" or action_process_image_command_line ~= "\$ShellId\[\s*\d{1,3}\s*\]\s*\+\s*\$ShellId\[" or action_process_image_command_line ~= "\$env:Public\[\s*\d{1,3}\s*\]\s*\+\s*\$env:Public\[" or action_process_image_command_line ~= "\$env:ComSpec\[(?:\s*\d{1,3}\s*,){2}" or action_process_image_command_line ~= "\*mdr\*\W\s*\)\.Name" or action_process_image_command_line ~= "\$VerbosePreference\.ToString\(" or action_process_image_command_line ~= "\[String\]\s*\$VerbosePreference"))
```

## [HIGH] Invoke-Obfuscation STDIN+ Launcher

Detects Obfuscated use of stdin to execute PowerShell

author: Jonathan Cheong, oscd.community | status: test | rule: `process_creation/proc_creation_win_hktl_invoke_obfuscation_stdin.yml` | id: `6c96fc76-0eb1-11eb-adc1-0242ac120002` | tags: attack.stealth, attack.t1027, attack.execution, attack.t1059.001

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and action_process_image_command_line ~= "cmd.{0,5}(?:/c|/r).+powershell.+(?:\$\{?input\}?|noexit).+\"")
```

## [HIGH] Invoke-Obfuscation VAR+ Launcher

Detects Obfuscated use of Environment Variables to execute PowerShell

author: Jonathan Cheong, oscd.community | status: test | rule: `process_creation/proc_creation_win_hktl_invoke_obfuscation_var.yml` | id: `27aec9c9-dbb0-4939-8422-1742242471d0` | tags: attack.stealth, attack.t1027, attack.execution, attack.t1059.001

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and action_process_image_command_line ~= "cmd.{0,5}(?:/c|/r)(?:\s|)\"set\s[a-zA-Z]{3,6}.*(?:\{\d\}){1,}\\\"\s+?\-f(?:.*\)){1,}.*\"")
```

## [HIGH] Invoke-Obfuscation VAR++ LAUNCHER OBFUSCATION

Detects Obfuscated Powershell via VAR++ LAUNCHER

author: Timur Zinniatullin, oscd.community | status: test | rule: `process_creation/proc_creation_win_hktl_invoke_obfuscation_via_var.yml` | id: `e9f55347-2928-4c06-88e5-1a7f8169942e` | tags: attack.stealth, attack.t1027, attack.execution, attack.t1059.001

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((action_process_image_command_line contains "&&set" and action_process_image_command_line contains "cmd" and action_process_image_command_line contains "/c" and action_process_image_command_line contains "-f") and (action_process_image_command_line in ("*{0}*", "*{1}*", "*{2}*", "*{3}*", "*{4}*", "*{5}*"))))
```

## [HIGH] Invoke-Obfuscation Via Stdin

Detects Obfuscated Powershell via Stdin in Scripts

author: Nikita Nazarov, oscd.community | status: test | rule: `process_creation/proc_creation_win_hktl_invoke_obfuscation_via_stdin.yml` | id: `9c14c9fa-1a63-4a64-8e57-d19280559490` | tags: attack.stealth, attack.t1027, attack.execution, attack.t1059.001

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and action_process_image_command_line ~= "(?i)(?:set).*&&\s?set.*(?:environment|invoke|\$\{?input).*&&.*"")
```

## [HIGH] Invoke-Obfuscation Via Use Clip

Detects Obfuscated Powershell via use Clip.exe in Scripts

author: Nikita Nazarov, oscd.community | status: test | rule: `process_creation/proc_creation_win_hktl_invoke_obfuscation_via_use_clip.yml` | id: `e1561947-b4e3-4a74-9bdd-83baed21bdb5` | tags: attack.stealth, attack.t1027, attack.execution, attack.t1059.001

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and action_process_image_command_line ~= "(?i)echo.*clip.*&&.*(?:Clipboard|i`?n`?v`?o`?k`?e`?)")
```

## [HIGH] Invoke-Obfuscation Via Use MSHTA

Detects Obfuscated Powershell via use MSHTA in Scripts

author: Nikita Nazarov, oscd.community | status: test | rule: `process_creation/proc_creation_win_hktl_invoke_obfuscation_via_use_mhsta.yml` | id: `ac20ae82-8758-4f38-958e-b44a3140ca88` | tags: attack.stealth, attack.t1027, attack.execution, attack.t1059.001

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_process_image_command_line contains "set" and action_process_image_command_line contains "&&" and action_process_image_command_line contains "mshta" and action_process_image_command_line contains "vbscript:createobject" and action_process_image_command_line contains ".run" and action_process_image_command_line contains "(window.close)"))
```

## [HIGH] Kavremover Dropped Binary LOLBIN Usage

Detects the execution of a signed binary dropped by Kaspersky Lab Products Remover (kavremover) which can be abused as a LOLBIN to execute arbitrary commands and binaries.

author: Nasreddine Bencherchali (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_kavremover_uncommon_execution.yml` | id: `d047726b-c71c-4048-a99b-2e2f50dc107d` | tags: attack.execution, attack.stealth, attack.t1127

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_process_image_command_line contains " run run-cmd " and (not (actor_process_image_path in ("*\cleanapi.exe", "*\kavremover.exe")))))
```

## [HIGH] LSASS Dump Keyword In CommandLine

Detects the presence of the keywords "lsass" and ".dmp" in the commandline, which could indicate a potential attempt to dump or create a dump of the lsass process.

author: E.M. Anhaus, Tony Lambert, oscd.community, Nasreddine Bencherchali (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_susp_lsass_dmp_cli_keywords.yml` | id: `ffa6861c-4461-4f59-8a41-578c39f3f23e` | tags: attack.credential-access, attack.t1003.001

False positives: Unlikely

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((action_process_image_command_line in ("*lsass.dmp*", "*lsass.zip*", "*lsass.rar*", "*Andrew.dmp*", "*Coredump.dmp*", "*NotLSASS.zip*", "*lsass_2*", "*lsassdump*", "*lsassdmp*")) or (action_process_image_command_line contains "lsass" and action_process_image_command_line contains ".dmp") or (action_process_image_command_line contains "SQLDmpr" and action_process_image_command_line contains ".mdmp") or (action_process_image_command_line contains "nanodump" and action_process_image_command_line contains ".dmp")))
```

## [HIGH] MMC Spawning Windows Shell

Detects a Windows command line executable started from MMC

author: Karneades, Swisscom CSIRT | status: test | rule: `process_creation/proc_creation_win_mmc_susp_child_process.yml` | id: `05a2ab7e-ce11-4b63-86db-ab32e763e11d` | tags: attack.lateral-movement, attack.t1021.003

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (actor_process_image_path contains "\mmc.exe" and ((action_process_image_path in ("*\cmd.exe", "*\powershell.exe", "*\pwsh.exe", "*\wscript.exe", "*\cscript.exe", "*\sh.exe", "*\bash.exe", "*\reg.exe", "*\regsvr32.exe")) or action_process_image_path contains "\BITSADMIN")))
```

## [HIGH] MMC20 Lateral Movement

Detects MMC20.Application Lateral Movement; specifically looks for the spawning of the parent MMC.exe with a command line of "-Embedding" as a child of svchost.exe

author: @2xxeformyshirt (Security Risk Advisors) - rule; Teymur Kheirkhabarov (idea) | status: test | rule: `process_creation/proc_creation_win_mmc_mmc20_lateral_movement.yml` | id: `f1f3bf22-deb2-418d-8cce-e1a45e46a5bd` | tags: attack.execution, attack.lateral-movement, attack.t1021.003

False positives: Unlikely

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (actor_process_image_path contains "\svchost.exe" and action_process_image_path contains "\mmc.exe" and action_process_image_command_line contains "-Embedding"))
```

## [HIGH] MSDT Execution Via Answer File

Detects execution of "msdt.exe" using an answer file which is simulating the legitimate way of calling msdt via "pcwrun.exe" (For example from the compatibility tab).

author: Nasreddine Bencherchali (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_msdt_answer_file_exec.yml` | id: `9c8c7000-3065-44a8-a555-79bcba5d9955` | tags: attack.stealth, attack.t1218, attack.execution

False positives: Possible undocumented parents of "msdt" other than "pcwrun".

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((action_process_image_path contains "\msdt.exe" and action_process_image_command_line contains "\WINDOWS\diagnostics\index\PCWDiagnostic.xml" and (action_process_image_command_line contains " -af " or action_process_image_command_line contains " /af " or action_process_image_command_line contains " –af " or action_process_image_command_line contains " —af " or action_process_image_command_line contains " ―af ")) and (not actor_process_image_path contains "\pcwrun.exe")))
```

## [HIGH] Malicious PowerShell Commandlets - ProcessCreation

Detects Commandlet names from well-known PowerShell exploitation frameworks

author: Nasreddine Bencherchali (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_powershell_malicious_cmdlets.yml` | id: `02030f2f-6199-49ec-b258-ea71b07e03dc` | tags: attack.execution, attack.discovery, attack.t1482, attack.t1087, attack.t1087.001, attack.t1087.002, attack.t1069.001, attack.t1069.002, attack.t1069, attack.t1059.001

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_process_image_command_line in ("*Add-Exfiltration*", "*Add-Persistence*", "*Add-RegBackdoor*", "*Add-RemoteRegBackdoor*", "*Add-ScrnSaveBackdoor*", "*Check-VM*", "*ConvertTo-Rc4ByteStream*", "*Decrypt-Hash*", "*Disable-ADIDNSNode*", "*Disable-MachineAccount*", "*Do-Exfiltration*", "*Enable-ADIDNSNode*", "*Enable-MachineAccount*", "*Enabled-DuplicateToken*", "*Exploit-Jboss*", "*Export-ADR*", "*Export-ADRCSV*", "*Export-ADRExcel*", "*Export-ADRHTML*", "*Export-ADRJSON*", "*Export-ADRXML*", "*Find-Fruit*", "*Find-GPOLocation*", "*Find-TrustedDocuments*", "*Get-ADIDNS*", "*Get-ApplicationHost*", "*Get-ChromeDump*", "*Get-ClipboardContents*", "*Get-FoxDump*", "*Get-GPPPassword*", "*Get-IndexedItem*", "*Get-KerberosAESKey*", "*Get-Keystrokes*", "*Get-LSASecret*", "*Get-MachineAccountAttribute*", "*Get-MachineAccountCreator*", "*Get-PassHashes*", "*Get-RegAlwaysInstallElevated*", "*Get-RegAutoLogon*", "*Get-RemoteBootKey*", "*Get-RemoteCachedCredential*", "*Get-RemoteLocalAccountHash*", "*Get-RemoteLSAKey*", "*Get-RemoteMachineAccountHash*", "*Get-RemoteNLKMKey*", "*Get-RickAstley*", "*Get-Screenshot*", "*Get-SecurityPackages*", "*Get-ServiceFilePermission*", "*Get-ServicePermission*", "*Get-ServiceUnquoted*", "*Get-SiteListPassword*", "*Get-System*", "*Get-TimedScreenshot*", "*Get-UnattendedInstallFile*", "*Get-Unconstrained*", "*Get-USBKeystrokes*", "*Get-VaultCredential*", "*Get-VulnAutoRun*", "*Get-VulnSchTask*", "*Grant-ADIDNSPermission*", "*Gupt-Backdoor*", "*HTTP-Login*", "*Install-ServiceBinary*", "*Install-SSP*", "*Invoke-ACLScanner*", "*Invoke-ADRecon*", "*Invoke-ADSBackdoor*", "*Invoke-AgentSmith*", "*Invoke-AllChecks*", "*Invoke-ARPScan*", "*Invoke-AzureHound*", "*Invoke-BackdoorLNK*", "*Invoke-BadPotato*", "*Invoke-BetterSafetyKatz*", "*Invoke-BypassUAC*", "*Invoke-Carbuncle*", "*Invoke-Certify*", "*Invoke-ConPtyShell*", "*Invoke-CredentialInjection*", "*Invoke-DAFT*", "*Invoke-DCSync*", "*Invoke-DinvokeKatz*", "*Invoke-DllInjection*", "*Invoke-DNSUpdate*", "*Invoke-DNSExfiltrator*", "*Invoke-DomainPasswordSpray*", "*Invoke-DowngradeAccount*", "*Invoke-EgressCheck*", "*Invoke-Eyewitness*", "*Invoke-FakeLogonScreen*", "*Invoke-Farmer*", "*Invoke-Get-RBCD-Threaded*", "*Invoke-Gopher*", "*Invoke-Grouper*", "*Invoke-HandleKatz*", "*Invoke-ImpersonatedProcess*", "*Invoke-ImpersonateSystem*", "*Invoke-InteractiveSystemPowerShell*", "*Invoke-Internalmonologue*", "*Invoke-Inveigh*", "*Invoke-InveighRelay*", "*Invoke-KrbRelay*", "*Invoke-LdapSignCheck*", "*Invoke-Lockless*", "*Invoke-MalSCCM*", "*Invoke-Mimikatz*", "*Invoke-Mimikittenz*", "*Invoke-MITM6*", "*Invoke-NanoDump*", "*Invoke-NetRipper*", "*Invoke-Nightmare*", "*Invoke-NinjaCopy*", "*Invoke-OfficeScrape*", "*Invoke-OxidResolver*", "*Invoke-P0wnedshell*", "*Invoke-Paranoia*", "*Invoke-PortScan*", "*Invoke-PoshRatHttp*", "*Invoke-PostExfil*", "*Invoke-PowerDump*", "*Invoke-PowerDPAPI*", "*Invoke-PowerShellTCP*", "*Invoke-PowerShellWMI*", "*Invoke-PPLDump*", "*Invoke-PsExec*", "*Invoke-PSInject*", "*Invoke-PsUaCme*", "*Invoke-ReflectivePEInjection*", "*Invoke-ReverseDNSLookup*", "*Invoke-Rubeus*", "*Invoke-RunAs*", "*Invoke-SafetyKatz*", "*Invoke-SauronEye*", "*Invoke-SCShell*", "*Invoke-Seatbelt*", "*Invoke-ServiceAbuse*", "*Invoke-ShadowSpray*", "*Invoke-Sharp*", "*Invoke-Shellcode*", "*Invoke-SMBScanner*", "*Invoke-Snaffler*", "*Invoke-Spoolsample*", "*Invoke-SpraySinglePassword*", "*Invoke-SSHCommand*", "*Invoke-StandIn*", "*Invoke-StickyNotesExtract*", "*Invoke-SystemCommand*", "*Invoke-Tasksbackdoor*", "*Invoke-Tater*", "*Invoke-Thunderfox*", "*Invoke-ThunderStruck*", "*Invoke-TokenManipulation*", "*Invoke-Tokenvator*", "*Invoke-TotalExec*", "*Invoke-UrbanBishop*", "*Invoke-UserHunter*", "*Invoke-VoiceTroll*", "*Invoke-Whisker*", "*Invoke-WinEnum*", "*Invoke-winPEAS*", "*Invoke-WireTap*", "*Invoke-WmiCommand*", "*Invoke-WMIExec*", "*Invoke-WScriptBypassUAC*", "*Invoke-Zerologon*", "*MailRaider*", "*New-ADIDNSNode*", "*New-DNSRecordArray*", "*New-HoneyHash*", "*New-InMemoryModule*", "*New-MachineAccount*", "*New-SOASerialNumberArray*", "*Out-Minidump*", "*Port-Scan*", "*PowerBreach*", "*powercat *", "*PowerUp*", "*PowerView*", "*Remove-ADIDNSNode*", "*Remove-MachineAccount*", "*Remove-Update*", "*Rename-ADIDNSNode*", "*Revoke-ADIDNSPermission*", "*Set-ADIDNSNode*", "*Set-MacAttribute*", "*Set-MachineAccountAttribute*", "*Set-Wallpaper*", "*Show-TargetScreen*", "*Start-CaptureServer*", "*Start-Dnscat2*", "*Start-WebcamRecorder*", "*Veeam-Get-Creds*", "*VolumeShadowCopyTools*")))
```

## [HIGH] Mavinject Inject DLL Into Running Process

Detects process injection using the signed Windows tool "Mavinject" via the "INJECTRUNNING" flag

author: frack113, Florian Roth | status: test | rule: `process_creation/proc_creation_win_lolbin_mavinject_process_injection.yml` | id: `4f73421b-5a0b-4bbf-a892-5a7fb99bea66` | tags: attack.privilege-escalation, attack.stealth, attack.t1055.001, attack.t1218.013

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_process_image_command_line contains " /INJECTRUNNING " and (not actor_process_image_path = "C:\Windows\System32\AppVClient.exe")))
```

## [HIGH] Mshtml.DLL RunHTMLApplication Suspicious Usage

Detects execution of commands that leverage the "mshtml.dll" RunHTMLApplication export to run arbitrary code via different protocol handlers (vbscript, javascript, file, http...)

author: Nasreddine Bencherchali (Nextron Systems),  Florian Roth (Nextron Systems), Josh Nickels, frack113, Zaw Min Htun (ZETA) | status: test | rule: `process_creation/proc_creation_win_rundll32_mshtml_runhtmlapplication.yml` | id: `4782eb5a-a513-4523-a0ac-f3082b26ac5c` | tags: attack.execution, attack.stealth

False positives: Unlikely

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((action_process_image_command_line contains "\..\" and action_process_image_command_line contains "mshtml") and (action_process_image_command_line in ("*#135*", "*RunHTMLApplication*"))))
```

## [HIGH] Network Reconnaissance Activity

Detects a set of suspicious network related commands often used in recon stages

author: Florian Roth (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_nslookup_domain_discovery.yml` | id: `e6313acd-208c-44fc-a0ff-db85d572e90e` | tags: attack.discovery, attack.t1087, attack.t1082

False positives: False positives depend on scripts and administrative tools used in the monitored environment

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_process_image_command_line contains "nslookup" and action_process_image_command_line contains "_ldap._tcp.dc._msdcs."))
```

## [HIGH] New DNS ServerLevelPluginDll Installed Via Dnscmd.EXE

Detects the installation of a DNS plugin DLL via ServerLevelPluginDll parameter in registry, which can be used to execute code in context of the DNS server (restart required)

author: Florian Roth (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_dnscmd_install_new_server_level_plugin_dll.yml` | id: `f63b56ee-3f79-4b8a-97fb-5c48007e8573` | tags: attack.privilege-escalation, attack.persistence, attack.execution, attack.stealth, attack.defense-impairment, attack.t1574.001, attack.t1112

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_process_image_path contains "\dnscmd.exe" and (action_process_image_command_line contains "/config" and action_process_image_command_line contains "/serverlevelplugindll")))
```

## [HIGH] NtdllPipe Like Activity Execution

Detects command that type the content of ntdll.dll to a different file or a pipe in order to evade AV / EDR detection. As seen being used in the POC NtdllPipe

author: Florian Roth (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_cmd_ntdllpipe_redirect.yml` | id: `bbc865e4-7fcd-45a6-8ff1-95ced28ec5b2` | tags: attack.defense-impairment

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_process_image_command_line in ("*type %windir%\system32\ntdll.dll*", "*type %systemroot%\system32\ntdll.dll*", "*type c:\windows\system32\ntdll.dll*", "*\ntdll.dll > \\.\pipe\*")))
```

## [HIGH] Obfuscated PowerShell OneLiner Execution

Detects the execution of a specific OneLiner to download and execute powershell modules in memory.

author: @Kostastsale, TheDFIRReport | status: test | rule: `process_creation/proc_creation_win_powershell_download_cradle_obfuscated.yml` | id: `44e24481-6202-4c62-9127-5a0ae8e3fe3d` | tags: attack.execution, attack.defense-impairment, attack.t1059.001, attack.t1685

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_process_image_path contains "\powershell.exe" and (action_process_image_command_line contains "http://127.0.0.1" and action_process_image_command_line contains "%{(IRM $_)}" and action_process_image_command_line contains "Invoke")))
```

## [HIGH] OneNote.EXE Execution of Malicious Embedded Scripts

Detects the execution of malicious OneNote documents that contain embedded scripts.
When a user clicks on a OneNote attachment and then on the malicious link inside the ".one" file, it exports and executes the malicious embedded script from specific directories.

author: @kostastsale | status: test | rule: `process_creation/proc_creation_win_office_onenote_embedded_script_execution.yml` | id: `84b1706c-932a-44c4-ae28-892b28a25b94` | tags: attack.stealth, attack.t1218.001

False positives: Unlikely

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (actor_process_image_path contains "\onenote.exe" and (action_process_image_path in ("*\cmd.exe", "*\cscript.exe", "*\mshta.exe", "*\powershell.exe", "*\pwsh.exe", "*\wscript.exe")) and (action_process_image_command_line in ("*\exported\*", "*\onenoteofflinecache_files\*"))))
```

## [HIGH] OpenWith.exe Executes Specified Binary

The OpenWith.exe executes other binary

author: Beyu Denis, oscd.community (rule), @harr0ey (idea) | status: test | rule: `process_creation/proc_creation_win_lolbin_openwith.yml` | id: `cec8e918-30f7-4e2d-9bfa-a59cc97ae60f` | tags: attack.stealth, attack.t1218

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_process_image_path contains "\OpenWith.exe" and action_process_image_command_line contains "/c"))
```

## [HIGH] Outlook EnableUnsafeClientMailRules Setting Enabled

Detects an attacker trying to enable the outlook security setting "EnableUnsafeClientMailRules" which allows outlook to run applications or execute macros

author: Markus Neis, Nasreddine Bencherchali (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_office_outlook_enable_unsafe_client_mail_rules.yml` | id: `55f0a3a1-846e-40eb-8273-677371b8d912` | tags: attack.execution, attack.stealth, attack.t1059, attack.t1202

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and action_process_image_command_line contains "\Outlook\Security\EnableUnsafeClientMailRules")
```

## [HIGH] PUA - AdFind Suspicious Execution

Detects AdFind execution with common flags seen used during attacks

author: Janantha Marasinghe (https://github.com/blueteam0ps), FPT.EagleEye Team, omkar72, oscd.community | status: test | rule: `process_creation/proc_creation_win_pua_adfind_susp_usage.yml` | id: `9a132afa-654e-11eb-ae93-0242ac130002` | tags: attack.discovery, attack.t1018, attack.t1087.002, attack.t1482, attack.t1069.002

False positives: Legitimate admin activity

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_process_image_command_line in ("*domainlist*", "*trustdmp*", "*dcmodes*", "*adinfo*", "*-sc dclist*", "*computer_pwdnotreqd*", "*objectcategory=*", "*-subnets -f*", "*name="Domain Admins"*", "*-sc u:*", "*domainncs*", "*dompol*", "* oudmp *", "*subnetdmp*", "*gpodmp*", "*fspdmp*", "*users_noexpire*", "*computers_active*", "*computers_pwdnotreqd*")))
```

## [HIGH] PUA - AdvancedRun Suspicious Execution

Detects the execution of AdvancedRun utility in the context of the TrustedInstaller, SYSTEM, Local Service or Network Service accounts

author: Florian Roth (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_pua_advancedrun_priv_user.yml` | id: `fa00b701-44c6-4679-994d-5a18afa8a707` | tags: attack.privilege-escalation, attack.stealth, attack.t1134.002

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((action_process_image_command_line in ("*/EXEFilename*", "*/CommandLine*")) and ((action_process_image_command_line in ("* /RunAs 8 *", "* /RunAs 4 *", "* /RunAs 10 *", "* /RunAs 11 *")) or (action_process_image_command_line in ("*/RunAs 8", "*/RunAs 4", "*/RunAs 10", "*/RunAs 11")))))
```

## [HIGH] PUA - Chisel Tunneling Tool Execution

Detects usage of the Chisel tunneling tool via the commandline arguments

author: Florian Roth (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_pua_chisel.yml` | id: `8b0e12da-d3c3-49db-bb4f-256703f380e5` | tags: attack.command-and-control, attack.t1090.001

False positives: Some false positives may occur with other tools with similar commandlines

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_process_image_path contains "\chisel.exe" or ((action_process_image_command_line in ("*exe client *", "*exe server *")) and (action_process_image_command_line in ("*-socks5*", "*-reverse*", "* r:*", "*:127.0.0.1:*", "*-tls-skip-verify *", "*:socks*")))))
```

## [HIGH] PUA - CleanWipe Execution

Detects the use of CleanWipe a tool usually used to delete Symantec antivirus.

author: Nasreddine Bencherchali (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_pua_cleanwipe.yml` | id: `f44800ac-38ec-471f-936e-3fa7d9c53100` | tags: attack.defense-impairment, attack.t1685

False positives: Legitimate administrative use (Should be investigated either way)

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_process_image_path contains "\SepRemovalToolNative_x64.exe" or (action_process_image_path contains "\CATClean.exe" and action_process_image_command_line contains "--uninstall") or (action_process_image_path contains "\NetInstaller.exe" and action_process_image_command_line contains "-r") or (action_process_image_path contains "\WFPUnins.exe" and (action_process_image_command_line contains "/uninstall" and action_process_image_command_line contains "/enterprise"))))
```

## [HIGH] PUA - DIT Snapshot Viewer

Detects the use of Ditsnap tool, an inspection tool for Active Directory database, ntds.dit.

author: Furkan Caliskan (@caliskanfurkan_) | status: test | rule: `process_creation/proc_creation_win_pua_ditsnap.yml` | id: `d3b70aad-097e-409c-9df2-450f80dc476b` | tags: attack.credential-access, attack.t1003.003

False positives: Legitimate admin usage

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_process_image_path contains "\ditsnap.exe" or action_process_image_command_line contains "ditsnap.exe"))
```

## [HIGH] PUA - Netcat Suspicious Execution

Detects execution of Netcat. Adversaries may use a non-application layer protocol for communication between host and C2 server or among infected hosts within a network

author: frack113, Florian Roth (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_pua_netcat.yml` | id: `e31033fc-33f0-4020-9a16-faf9b31cbf08` | tags: attack.command-and-control, attack.t1095

False positives: Legitimate ncat use

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((action_process_image_path in ("*\nc.exe", "*\ncat.exe", "*\netcat.exe")) or (action_process_image_command_line in ("* -lvp *", "* -lvnp*", "* -l -v -p *", "* -lv -p *", "* -l --proxy-type http *", "* -vnl --exec *", "* -vnl -e *", "* --lua-exec *", "* --sh-exec *"))))
```

## [HIGH] PUA - Ngrok Execution

Detects the use of Ngrok, a utility used for port forwarding and tunneling, often used by threat actors to make local protected services publicly available.
Involved domains are bin.equinox.io for download and *.ngrok.io for connections.

author: Florian Roth (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_pua_ngrok.yml` | id: `ee37eb7c-a4e7-4cd5-8fa4-efa27f1c3f31` | tags: attack.command-and-control, attack.t1572

False positives: Another tool that uses the command line switches of Ngrok; Ngrok http 3978 (https://learn.microsoft.com/en-us/azure/bot-service/bot-service-debug-channel-ngrok?view=azure-bot-service-4.0)

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((action_process_image_command_line in ("* tcp 139*", "* tcp 445*", "* tcp 3389*", "* tcp 5985*", "* tcp 5986*")) or (action_process_image_command_line contains " start " and action_process_image_command_line contains "--all" and action_process_image_command_line contains "--config" and action_process_image_command_line contains ".yml") or (action_process_image_path contains "ngrok.exe" and (action_process_image_command_line in ("* tcp *", "* http *", "* authtoken *"))) or (action_process_image_command_line in ("*.exe authtoken *", "*.exe start --all*"))))
```

## [HIGH] PUA - NirCmd Execution As LOCAL SYSTEM

Detects the use of NirCmd tool for command execution as SYSTEM user

author: Florian Roth (Nextron Systems), Nasreddine Bencherchali (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_pua_nircmd_as_system.yml` | id: `d9047477-0359-48c9-b8c7-792cedcdc9c4` | tags: attack.execution, attack.t1569.002, attack.s0029

False positives: Legitimate use by administrators

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and action_process_image_command_line contains " runassystem ")
```

## [HIGH] PUA - RunXCmd Execution

Detects the use of the RunXCmd tool to execute commands with System or TrustedInstaller accounts

author: Florian Roth (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_pua_runxcmd.yml` | id: `93199800-b52a-4dec-b762-75212c196542` | tags: attack.execution, attack.t1569.002, attack.s0029

False positives: Legitimate use by administrators

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((action_process_image_command_line in ("* /account=system *", "* /account=ti *")) and action_process_image_command_line contains "/exec="))
```

## [HIGH] PUA - Suspicious ActiveDirectory Enumeration Via AdFind.EXE

Detects active directory enumeration activity using known AdFind CLI flags

author: frack113 | status: test | rule: `process_creation/proc_creation_win_pua_adfind_enumeration.yml` | id: `455b9d50-15a1-4b99-853f-8d37655a4c1b` | tags: attack.discovery, attack.t1087.002

False positives: Authorized administrative activity

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((action_process_image_command_line in ("*lockoutduration*", "*lockoutthreshold*", "*lockoutobservationwindow*", "*maxpwdage*", "*minpwdage*", "*minpwdlength*", "*pwdhistorylength*", "*pwdproperties*")) or action_process_image_command_line contains "-sc admincountdmp" or action_process_image_command_line contains "-sc exchaddresses"))
```

## [HIGH] Phishing Pattern ISO in Archive

Detects cases in which an ISO files is opend within an archiver like 7Zip or Winrar, which is a sign of phishing as threat actors put small ISO files in archives as email attachments to bypass certain filters and protective measures (mark of web)

author: Florian Roth (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_susp_archiver_iso_phishing.yml` | id: `fcdf69e5-a3d3-452a-9724-26f2308bf2b1` | tags: attack.initial-access, attack.t1566

False positives: Legitimate cases in which archives contain ISO or IMG files and the user opens the archive and the image via clicking and not extraction

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((actor_process_image_path in ("*\Winrar.exe", "*\7zFM.exe", "*\peazip.exe")) and (action_process_image_path in ("*\isoburn.exe", "*\PowerISO.exe", "*\ImgBurn.exe"))))
```

## [HIGH] Ping Hex IP

Detects a ping command that uses a hex encoded IP address

author: Florian Roth (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_ping_hex_ip.yml` | id: `1a0d4aba-7668-4365-9ce4-6d79ab088dfd` | tags: attack.stealth, attack.t1140, attack.t1027

False positives: Unlikely, because no sane admin pings IP addresses in a hexadecimal form

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_process_image_path contains "\ping.exe" and action_process_image_command_line ~= "0x[a-fA-F0-9]{8}"))
```

## [HIGH] Potential AMSI Bypass Via .NET Reflection

Detects Request to "amsiInitFailed" that can be used to disable AMSI Scanning

author: Markus Neis, @Kostastsale | status: test | rule: `process_creation/proc_creation_win_powershell_amsi_init_failed_bypass.yml` | id: `30edb182-aa75-42c0-b0a9-e998bb29067c` | tags: attack.defense-impairment, attack.t1685

False positives: Unlikely

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((action_process_image_command_line contains "System.Management.Automation.AmsiUtils" and action_process_image_command_line contains "amsiInitFailed") or (action_process_image_command_line contains "[Ref].Assembly.GetType" and action_process_image_command_line contains "SetValue($null,$true)" and action_process_image_command_line contains "NonPublic,Static")))
```

## [HIGH] Potential Arbitrary Code Execution Via Node.EXE

Detects the execution node.exe which is shipped with multiple software such as VMware, Adobe...etc. In order to execute arbitrary code. For example to establish reverse shell as seen in Log4j attacks...etc

author: Nasreddine Bencherchali (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_node_abuse.yml` | id: `6640f31c-01ad-49b5-beb5-83498a5cd8bd` | tags: attack.execution, attack.stealth, attack.t1127

False positives: Unlikely

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((action_process_image_path contains "\node.exe" and (action_process_image_command_line in ("* -e *", "* --eval *"))) and (action_process_image_command_line contains ".exec(" and action_process_image_command_line contains "net.socket" and action_process_image_command_line contains ".connect" and action_process_image_command_line contains "child_process")))
```

## [HIGH] Potential CobaltStrike Process Patterns

Detects potential process patterns related to Cobalt Strike beacon activity

author: Florian Roth (Nextron Systems), Nasreddine Bencherchali (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_hktl_cobaltstrike_process_patterns.yml` | id: `f35c5d71-b489-4e22-a115-f003df287317` | tags: attack.execution, attack.t1059

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((action_process_image_command_line contains "cmd.exe /C whoami" and actor_process_image_path contains "C:\Temp\") or ((actor_process_image_path in ("*\runonce.exe", "*\dllhost.exe")) and (action_process_image_command_line contains "cmd.exe /c echo" and action_process_image_command_line contains "> \\.\pipe")) or ((actor_process_command_line contains "cmd.exe /C echo" and actor_process_command_line contains " > \\.\pipe") and action_process_image_command_line contains "conhost.exe 0xffffffff -ForceV1") or (actor_process_command_line contains "/C whoami" and action_process_image_command_line contains "conhost.exe 0xffffffff -ForceV1")))
```

## [HIGH] Potential Credential Dumping Attempt Using New NetworkProvider - CLI

Detects when an attacker tries to add a new network provider in order to dump clear text credentials, similar to how the NPPSpy tool does it

author: Nasreddine Bencherchali (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_registry_new_network_provider.yml` | id: `baef1ec6-2ca9-47a3-97cc-4cf2bda10b77` | tags: attack.credential-access, attack.t1003

False positives: Other legitimate network providers used and not filtred in this rule

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_process_image_command_line contains "\System\CurrentControlSet\Services\" and action_process_image_command_line contains "\NetworkProvider"))
```

## [HIGH] Potential Crypto Mining Activity

Detects command line parameters or strings often used by crypto miners

author: Florian Roth (Nextron Systems) | status: stable | rule: `process_creation/proc_creation_win_susp_crypto_mining_monero.yml` | id: `66c3b204-9f88-4d0a-a7f7-8a57d521ca55` | tags: attack.impact, attack.t1496

False positives: Legitimate use of crypto miners; Some build frameworks

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((action_process_image_command_line in ("* --cpu-priority=*", "*--donate-level=0*", "* -o pool.*", "* --nicehash*", "* --algo=rx/0 *", "*stratum+tcp://*", "*stratum+udp://*", "*LS1kb25hdGUtbGV2ZWw9*", "*0tZG9uYXRlLWxldmVsP*", "*tLWRvbmF0ZS1sZXZlbD*", "*c3RyYXR1bSt0Y3A6Ly*", "*N0cmF0dW0rdGNwOi8v*", "*zdHJhdHVtK3RjcDovL*", "*c3RyYXR1bSt1ZHA6Ly*", "*N0cmF0dW0rdWRwOi8v*", "*zdHJhdHVtK3VkcDovL*")) and (not (action_process_image_command_line in ("* pool.c *", "* pool.o *", "*gcc -*")))))
```

## [HIGH] Potential Data Exfiltration Activity Via CommandLine Tools

Detects the use of various CLI utilities exfiltrating data via web requests

author: Nasreddine Bencherchali (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_susp_data_exfiltration_via_cli.yml` | id: `7d1aaf3d-4304-425c-b7c3-162055e0b3ab` | tags: attack.execution, attack.t1059.001

False positives: Unlikely

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((((action_process_image_path in ("*\powershell_ise.exe", "*\powershell.exe", "*\pwsh.exe", "*\cmd.exe")) and (action_process_image_command_line in ("*curl *", "*Invoke-RestMethod*", "*Invoke-WebRequest*", "*irm *", "*iwr *", "*wget *")) and (action_process_image_command_line contains " -ur" and action_process_image_command_line contains " -me" and action_process_image_command_line contains " -b" and action_process_image_command_line contains " POST ")) or ((action_process_image_path contains "\curl.exe" and action_process_image_command_line contains "--ur") and (action_process_image_command_line in ("* -d *", "* --data *"))) or (action_process_image_path contains "\wget.exe" and (action_process_image_command_line in ("*--post-data*", "*--post-file*")))) and ((action_process_image_command_line ~= "net\s+view" or action_process_image_command_line ~= "sc\s+query") or (action_process_image_command_line in ("*Get-Content*", "*GetBytes*", "*hostname*", "*ifconfig*", "*ipconfig*", "*netstat*", "*nltest*", "*qprocess*", "*systeminfo*", "*tasklist*", "*ToBase64String*", "*whoami*")) or (action_process_image_command_line contains "type " and action_process_image_command_line contains " > " and action_process_image_command_line contains " C:\"))))
```

## [HIGH] Potential Data Stealing Via Chromium Headless Debugging

Detects chromium based browsers starting in headless and debugging mode and pointing to a user profile. This could be a sign of data stealing or remote control

author: Nasreddine Bencherchali (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_browsers_chromium_headless_debugging.yml` | id: `3e8207c5-fcd2-4ea6-9418-15d45b4890e4` | tags: attack.credential-access, attack.collection, attack.stealth, attack.t1185, attack.t1564.003

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_process_image_command_line contains "--remote-debugging-" and action_process_image_command_line contains "--user-data-dir" and action_process_image_command_line contains "--headless"))
```

## [HIGH] Potential Defense Evasion Activity Via Emoji Usage In CommandLine - 1

Detects the usage of emojis in the command line, this could be a sign of potential defense evasion activity.

author: @Kostastsale, TheDFIRReport | status: test | rule: `process_creation/proc_creation_win_susp_emoji_usage_in_cli_1.yml` | id: `4a30ac0c-b9d6-4e01-b71a-5f851bbf4259` | tags: attack.stealth

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_process_image_command_line in ("*😀*", "*😃*", "*😄*", "*😁*", "*😆*", "*😅*", "*😂*", "*🤣*", "*🥲*", "*🥹*", "*☺️*", "*😊*", "*😇*", "*🙂*", "*🙃*", "*😉*", "*😌*", "*😍*", "*🥰*", "*😘*", "*😗*", "*😙*", "*😚*", "*😋*", "*😛*", "*😝*", "*😜*", "*🤪*", "*🤨*", "*🧐*", "*🤓*", "*😎*", "*🥸*", "*🤩*", "*🥳*", "*😏*", "*😒*", "*😞*", "*😔*", "*😟*", "*😕*", "*🙁*", "*☹️*", "*😣*", "*😖*", "*😫*", "*😩*", "*🥺*", "*😢*", "*😭*", "*😮‍💨*", "*😤*", "*😠*", "*😡*", "*🤬*", "*🤯*", "*😳*", "*🥵*", "*🥶*", "*😱*", "*😨*", "*😰*", "*😥*", "*😓*", "*🫣*", "*🤗*", "*🫡*", "*🤔*", "*🫢*", "*🤭*", "*🤫*", "*🤥*", "*😶*", "*😶‍🌫️*", "*😐*", "*😑*", "*😬*", "*🫠*", "*🙄*", "*😯*", "*😦*", "*😧*", "*😮*", "*😲*", "*🥱*", "*😴*", "*🤤*", "*😪*", "*😵*", "*😵‍💫*", "*🫥*", "*🤐*", "*🥴*", "*🤢*", "*🤮*", "*🤧*", "*😷*", "*🤒*", "*🤕*", "*🤑*", "*🤠*", "*😈*", "*👿*", "*👹*", "*👺*", "*🤡*", "*💩*", "*👻*", "*💀*", "*☠️*", "*👽*", "*👾*", "*🤖*", "*🎃*", "*😺*", "*😸*", "*😹*", "*😻*", "*😼*", "*😽*", "*🙀*", "*😿*", "*😾*", "*👋*", "*🤚*", "*🖐*", "*✋*", "*🖖*", "*👌*", "*🤌*", "*🤏*", "*✌️*", "*🤞*", "*🫰*", "*🤟*", "*🤘*", "*🤙*", "*🫵*", "*🫱*", "*🫲*", "*🫳*", "*🫴*", "*👈*", "*👉*", "*👆*", "*🖕*", "*👇*", "*☝️*", "*👍*", "*👎*", "*✊*", "*👊*", "*🤛*", "*🤜*", "*👏*", "*🫶*", "*🙌*", "*👐*", "*🤲*", "*🤝*", "*🙏*", "*✍️*", "*💪*", "*🦾*", "*🦵*", "*🦿*", "*🦶*", "*👣*", "*👂*", "*🦻*", "*👃*", "*🫀*", "*🫁*", "*🧠*", "*🦷*", "*🦴*", "*👀*", "*👁*", "*👅*", "*👄*", "*🫦*", "*💋*", "*🩸*", "*👶*", "*👧*", "*🧒*", "*👦*", "*👩*", "*🧑*", "*👨*", "*👩‍🦱*", "*🧑‍🦱*", "*👨‍🦱*", "*👩‍🦰*", "*🧑‍🦰*", "*👨‍🦰*", "*👱‍♀️*", "*👱*", "*👱‍♂️*", "*👩‍🦳*", "*🧑‍🦳*", "*👨‍🦳*", "*👩‍🦲*", "*🧑‍🦲*", "*👨‍🦲*", "*🧔‍♀️*", "*🧔*", "*🧔‍♂️*", "*👵*", "*🧓*", "*👴*", "*👲*", "*👳‍♀️*", "*👳*", "*👳‍♂️*", "*🧕*", "*👮‍♀️*", "*👮*", "*👮‍♂️*", "*👷‍♀️*", "*👷*", "*👷‍♂️*", "*💂‍♀️*", "*💂*", "*💂‍♂️*", "*🕵️‍♀️*", "*🕵️*", "*🕵️‍♂️*", "*👩‍⚕️*", "*🧑‍⚕️*", "*👨‍⚕️*", "*👩‍🌾*", "*🧑‍🌾*", "*👨‍🌾*", "*👩‍🍳*", "*🧑‍🍳*", "*👨‍🍳*", "*👩‍🎓*", "*🧑‍🎓*", "*👨‍🎓*", "*👩‍🎤*", "*🧑‍🎤*", "*👨‍🎤*", "*👩‍🏫*", "*🧑‍🏫*", "*👨‍🏫*", "*👩‍🏭*", "*🧑‍🏭*", "*👨‍🏭*", "*👩‍💻*", "*🧑‍💻*", "*👨‍💻*", "*👩‍💼*", "*🧑‍💼*", "*👨‍💼*", "*👩‍🔧*", "*🧑‍🔧*", "*👨‍🔧*", "*👩‍🔬*", "*🧑‍🔬*", "*👨‍🔬*", "*👩‍🎨*", "*🧑‍🎨*", "*👨‍🎨*", "*👩‍🚒*", "*🧑‍🚒*", "*👨‍🚒*", "*👩‍✈️*", "*🧑‍✈️*", "*👨‍✈️*", "*👩‍🚀*", "*🧑‍🚀*", "*👨‍🚀*", "*👩‍⚖️*", "*🧑‍⚖️*", "*👨‍⚖️*", "*👰‍♀️*", "*👰*", "*👰‍♂️*", "*🤵‍♀️*", "*🤵*", "*🤵‍♂️*", "*👸*", "*🫅*", "*🤴*", "*🥷*", "*🦸‍♀️*", "*🦸*", "*🦸‍♂️*", "*🦹‍♀️*", "*🦹*", "*🦹‍♂️*", "*🤶*", "*🧑‍🎄*", "*🎅*", "*🧙‍♀️*", "*🧙*", "*🧙‍♂️*", "*🧝‍♀️*", "*🧝*", "*🧝‍♂️*", "*🧛‍♀️*", "*🧛*", "*🧛‍♂️*", "*🧟‍♀️*", "*🧟*", "*🧟‍♂️*", "*🧞‍♀️*", "*🧞*", "*🧞‍♂️*", "*🧜‍♀️*", "*🧜*", "*🧜‍♂️*", "*🧚‍♀️*", "*🧚*", "*🧚‍♂️*", "*🧌*", "*👼*", "*🤰*", "*🫄*", "*🫃*", "*🤱*", "*👩‍🍼*", "*🧑‍🍼*", "*👨‍🍼*", "*🙇‍♀️*", "*🙇*", "*🙇‍♂️*", "*💁‍♀️*", "*💁*", "*💁‍♂️*", "*🙅‍♀️*", "*🙅*", "*🙅‍♂️*", "*🙆‍♀️*", "*🙆*", "*🙆‍♂️*", "*🙋‍♀️*", "*🙋*", "*🙋‍♂️*", "*🧏‍♀️*", "*🧏*", "*🧏‍♂️*", "*🤦‍♀️*", "*🤦*", "*🤦‍♂️*", "*🤷‍♀️*", "*🤷*", "*🤷‍♂️*", "*🙎‍♀️*", "*🙎*", "*🙎‍♂️*", "*🙍‍♀️*", "*🙍*", "*🙍‍♂️*", "*💇‍♀️*", "*💇*", "*💇‍♂️*", "*💆‍♀️*", "*💆*", "*💆‍♂️*", "*🧖‍♀️*", "*🧖*", "*🧖‍♂️*", "*💅*", "*💃*", "*🕺*", "*👯‍♀️*", "*👯*", "*👯‍♂️*", "*🕴*", "*👩‍🦽*", "*🧑‍🦽*", "*👨‍🦽*", "*👩‍🦼*", "*🧑‍🦼*", "*👨‍🦼*", "*🚶‍♀️*", "*🚶*", "*🚶‍♂️*", "*👩‍🦯*", "*🧑‍🦯*", "*👨‍🦯*", "*🧎‍♀️*", "*🧎*", "*🧎‍♂️*", "*🏃‍♀️*", "*🏃*", "*🏃‍♂️*", "*🧍‍♀️*", "*🧍*", "*🧍‍♂️*", "*👭*", "*🧑‍🤝‍🧑*", "*👬*", "*👫*", "*👩‍❤️‍👩*", "*💑*", "*👨‍❤️‍👨*", "*👩‍❤️‍👨*", "*👩‍❤️‍💋‍👩*", "*💏*", "*👨‍❤️‍💋‍👨*", "*👩‍❤️‍💋‍👨*", "*👪*", "*👨‍👩‍👦*", "*👨‍👩‍👧*", "*👨‍👩‍👧‍👦*", "*👨‍👩‍👦‍👦*", "*👨‍👩‍👧‍👧*", "*👨‍👨‍👦*", "*👨‍👨‍👧*", "*👨‍👨‍👧‍👦*", "*👨‍👨‍👦‍👦*", "*👨‍👨‍👧‍👧*", "*👩‍👩‍👦*", "*👩‍👩‍👧*", "*👩‍👩‍👧‍👦*", "*👩‍👩‍👦‍👦*", "*👩‍👩‍👧‍👧*", "*👨‍👦*", "*👨‍👦‍👦*", "*👨‍👧*", "*👨‍👧‍👦*", "*👨‍👧‍👧*", "*👩‍👦*", "*👩‍👦‍👦*", "*👩‍👧*", "*👩‍👧‍👦*", "*👩‍👧‍👧*", "*🗣*", "*👤*", "*👥*", "*🫂*", "*🧳*", "*🌂*", "*☂️*", "*🧵*", "*🪡*", "*🪢*", "*🧶*", "*👓*", "*🕶*", "*🥽*", "*🥼*", "*🦺*", "*👔*", "*👕*", "*👖*", "*🧣*", "*🧤*", "*🧥*", "*🧦*", "*👗*", "*👘*", "*🥻*", "*🩴*", "*🩱*", "*🩲*", "*🩳*", "*👙*", "*👚*", "*👛*", "*👜*", "*👝*", "*🎒*", "*👞*", "*👟*", "*🥾*", "*🥿*", "*👠*", "*👡*", "*🩰*", "*👢*", "*👑*", "*👒*", "*🎩*", "*🎓*", "*🧢*", "*⛑*", "*🪖*", "*💄*", "*💍*", "*💼*", "*👋🏻*", "*🤚🏻*", "*🖐🏻*", "*✋🏻*", "*🖖🏻*", "*👌🏻*", "*🤌🏻*", "*🤏🏻*", "*✌🏻*", "*🤞🏻*", "*🫰🏻*", "*🤟🏻*", "*🤘🏻*", "*🤙🏻*", "*🫵🏻*", "*🫱🏻*", "*🫲🏻*", "*🫳🏻*", "*🫴🏻*", "*👈🏻*", "*👉🏻*", "*👆🏻*", "*🖕🏻*", "*👇🏻*", "*☝🏻*", "*👍🏻*", "*👎🏻*", "*✊🏻*", "*👊🏻*", "*🤛🏻*", "*🤜🏻*", "*👏🏻*", "*🫶🏻*", "*🙌🏻*", "*👐🏻*", "*🤲🏻*", "*🙏🏻*", "*✍🏻*", "*💪🏻*", "*🦵🏻*", "*🦶🏻*", "*👂🏻*", "*🦻🏻*", "*👃🏻*", "*👶🏻*", "*👧🏻*", "*🧒🏻*", "*👦🏻*", "*👩🏻*", "*🧑🏻*", "*👨🏻*", "*👩🏻‍🦱*", "*🧑🏻‍🦱*", "*👨🏻‍🦱*", "*👩🏻‍🦰*", "*🧑🏻‍🦰*", "*👨🏻‍🦰*", "*👱🏻‍♀️*", "*👱🏻*", "*👱🏻‍♂️*", "*👩🏻‍🦳*", "*🧑🏻‍🦳*", "*👨🏻‍🦳*", "*👩🏻‍🦲*", "*🧑🏻‍🦲*", "*👨🏻‍🦲*", "*🧔🏻‍♀️*", "*🧔🏻*", "*🧔🏻‍♂️*", "*👵🏻*", "*🧓🏻*", "*👴🏻*", "*👲🏻*", "*👳🏻‍♀️*", "*👳🏻*", "*👳🏻‍♂️*", "*🧕🏻*", "*👮🏻‍♀️*", "*👮🏻*", "*👮🏻‍♂️*", "*👷🏻‍♀️*", "*👷🏻*", "*👷🏻‍♂️*", "*💂🏻‍♀️*", "*💂🏻*", "*💂🏻‍♂️*", "*🕵🏻‍♀️*", "*🕵🏻*", "*🕵🏻‍♂️*", "*👩🏻‍⚕️*", "*🧑🏻‍⚕️*", "*👨🏻‍⚕️*", "*👩🏻‍🌾*", "*🧑🏻‍🌾*", "*👨🏻‍🌾*", "*👩🏻‍🍳*", "*🧑🏻‍🍳*", "*👨🏻‍🍳*", "*👩🏻‍🎓*", "*🧑🏻‍🎓*", "*👨🏻‍🎓*", "*👩🏻‍🎤*", "*🧑🏻‍🎤*", "*👨🏻‍🎤*", "*👩🏻‍🏫*", "*🧑🏻‍🏫*", "*👨🏻‍🏫*", "*👩🏻‍🏭*", "*🧑🏻‍🏭*", "*👨🏻‍🏭*", "*👩🏻‍💻*", "*🧑🏻‍💻*", "*👨🏻‍💻*", "*👩🏻‍💼*", "*🧑🏻‍💼*", "*👨🏻‍💼*", "*👩🏻‍🔧*", "*🧑🏻‍🔧*", "*👨🏻‍🔧*", "*👩🏻‍🔬*", "*🧑🏻‍🔬*", "*👨🏻‍🔬*", "*👩🏻‍🎨*", "*🧑🏻‍🎨*", "*👨🏻‍🎨*", "*👩🏻‍🚒*", "*🧑🏻‍🚒*", "*👨🏻‍🚒*", "*👩🏻‍✈️*", "*🧑🏻‍✈️*", "*👨🏻‍✈️*", "*👩🏻‍🚀*", "*🧑🏻‍🚀*", "*👨🏻‍🚀*", "*👩🏻‍⚖️*", "*🧑🏻‍⚖️*", "*👨🏻‍⚖️*", "*👰🏻‍♀️*", "*👰🏻*", "*👰🏻‍♂️*", "*🤵🏻‍♀️*", "*🤵🏻*", "*🤵🏻‍♂️*", "*👸🏻*", "*🫅🏻*", "*🤴🏻*", "*🥷🏻*", "*🦸🏻‍♀️*", "*🦸🏻*", "*🦸🏻‍♂️*", "*🦹🏻‍♀️*", "*🦹🏻*", "*🦹🏻‍♂️*", "*🤶🏻*", "*🧑🏻‍🎄*", "*🎅🏻*", "*🧙🏻‍♀️*", "*🧙🏻*", "*🧙🏻‍♂️*", "*🧝🏻‍♀️*", "*🧝🏻*", "*🧝🏻‍♂️*", "*🧛🏻‍♀️*", "*🧛🏻*", "*🧛🏻‍♂️*", "*🧜🏻‍♀️*", "*🧜🏻*", "*🧜🏻‍♂️*", "*🧚🏻‍♀️*", "*🧚🏻*", "*🧚🏻‍♂️*", "*👼🏻*", "*🤰🏻*", "*🫄🏻*", "*🫃🏻*", "*🤱🏻*", "*👩🏻‍🍼*", "*🧑🏻‍🍼*", "*👨🏻‍🍼*", "*🙇🏻‍♀️*", "*🙇🏻*", "*🙇🏻‍♂️*", "*💁🏻‍♀️*", "*💁🏻*", "*💁🏻‍♂️*", "*🙅🏻‍♀️*", "*🙅🏻*", "*🙅🏻‍♂️*", "*🙆🏻‍♀️*", "*🙆🏻*", "*🙆🏻‍♂️*", "*🙋🏻‍♀️*", "*🙋🏻*", "*🙋🏻‍♂️*", "*🧏🏻‍♀️*", "*🧏🏻*", "*🧏🏻‍♂️*", "*🤦🏻‍♀️*", "*🤦🏻*", "*🤦🏻‍♂️*", "*🤷🏻‍♀️*", "*🤷🏻*", "*🤷🏻‍♂️*", "*🙎🏻‍♀️*", "*🙎🏻*", "*🙎🏻‍♂️*", "*🙍🏻‍♀️*", "*🙍🏻*", "*🙍🏻‍♂️*", "*💇🏻‍♀️*", "*💇🏻*", "*💇🏻‍♂️*", "*💆🏻‍♀️*", "*💆🏻*", "*💆🏻‍♂️*", "*🧖🏻‍♀️*", "*🧖🏻*", "*🧖🏻‍♂️*", "*💃🏻*", "*🕺🏻*", "*🕴🏻*", "*👩🏻‍🦽*", "*🧑🏻‍🦽*", "*👨🏻‍🦽*", "*👩🏻‍🦼*", "*🧑🏻‍🦼*", "*👨🏻‍🦼*", "*🚶🏻‍♀️*", "*🚶🏻*", "*🚶🏻‍♂️*", "*👩🏻‍🦯*", "*🧑🏻‍🦯*", "*👨🏻‍🦯*", "*🧎🏻‍♀️*", "*🧎🏻*", "*🧎🏻‍♂️*", "*🏃🏻‍♀️*", "*🏃🏻*", "*🏃🏻‍♂️*", "*🧍🏻‍♀️*", "*🧍🏻*", "*🧍🏻‍♂️*", "*👭🏻*", "*🧑🏻‍🤝‍🧑🏻*", "*👬🏻*", "*👫🏻*", "*🧗🏻‍♀️*", "*🧗🏻*", "*🧗🏻‍♂️*", "*🏇🏻*", "*🏂🏻*", "*🏌🏻‍♀️*", "*🏌🏻*", "*🏌🏻‍♂️*", "*🏄🏻‍♀️*", "*🏄🏻*", "*🏄🏻‍♂️*", "*🚣🏻‍♀️*", "*🚣🏻*", "*🚣🏻‍♂️*", "*🏊🏻‍♀️*", "*🏊🏻*", "*🏊🏻‍♂️*", "*⛹🏻‍♀️*", "*⛹🏻*", "*⛹🏻‍♂️*", "*🏋🏻‍♀️*", "*🏋🏻*", "*🏋🏻‍♂️*", "*🚴🏻‍♀️*", "*🚴🏻*", "*🚴🏻‍♂️*", "*🚵🏻‍♀️*", "*🚵🏻*", "*🚵🏻‍♂️*", "*🤸🏻‍♀️*", "*🤸🏻*", "*🤸🏻‍♂️*", "*🤽🏻‍♀️*", "*🤽🏻*", "*🤽🏻‍♂️*", "*🤾🏻‍♀️*", "*🤾🏻*", "*🤾🏻‍♂️*", "*🤹🏻‍♀️*", "*🤹🏻*", "*🤹🏻‍♂️*", "*🧘🏻‍♀️*", "*🧘🏻*", "*🧘🏻‍♂️*", "*🛀🏻*", "*🛌🏻*", "*👋🏼*", "*🤚🏼*", "*🖐🏼*", "*✋🏼*", "*🖖🏼*", "*👌🏼*", "*🤌🏼*", "*🤏🏼*", "*✌🏼*", "*🤞🏼*", "*🫰🏼*", "*🤟🏼*", "*🤘🏼*", "*🤙🏼*", "*🫵🏼*", "*🫱🏼*", "*🫲🏼*", "*🫳🏼*", "*🫴🏼*", "*👈🏼*", "*👉🏼*", "*👆🏼*", "*🖕🏼*", "*👇🏼*", "*☝🏼*", "*👍🏼*", "*👎🏼*", "*✊🏼*", "*👊🏼*", "*🤛🏼*", "*🤜🏼*", "*👏🏼*", "*🫶🏼*", "*🙌🏼*", "*👐🏼*", "*🤲🏼*", "*🙏🏼*", "*✍🏼*", "*💪🏼*", "*🦵🏼*", "*🦶🏼*", "*👂🏼*", "*🦻🏼*", "*👃🏼*", "*👶🏼*", "*👧🏼*", "*🧒🏼*", "*👦🏼*", "*👩🏼*", "*🧑🏼*", "*👨🏼*", "*👩🏼‍🦱*", "*🧑🏼‍🦱*", "*👨🏼‍🦱*", "*👩🏼‍🦰*", "*🧑🏼‍🦰*", "*👨🏼‍🦰*", "*👱🏼‍♀️*", "*👱🏼*", "*👱🏼‍♂️*", "*👩🏼‍🦳*", "*🧑🏼‍🦳*", "*👨🏼‍🦳*", "*👩🏼‍🦲*", "*🧑🏼‍🦲*", "*👨🏼‍🦲*", "*🧔🏼‍♀️*", "*🧔🏼*", "*🧔🏼‍♂️*", "*👵🏼*", "*🧓🏼*", "*👴🏼*", "*👲🏼*", "*👳🏼‍♀️*", "*👳🏼*", "*👳🏼‍♂️*", "*🧕🏼*", "*👮🏼‍♀️*", "*👮🏼*", "*👮🏼‍♂️*", "*👷🏼‍♀️*", "*👷🏼*", "*👷🏼‍♂️*", "*💂🏼‍♀️*", "*💂🏼*", "*💂🏼‍♂️*", "*🕵🏼‍♀️*", "*🕵🏼*", "*🕵🏼‍♂️*", "*👩🏼‍⚕️*", "*🧑🏼‍⚕️*", "*👨🏼‍⚕️*", "*👩🏼‍🌾*", "*🧑🏼‍🌾*", "*👨🏼‍🌾*", "*👩🏼‍🍳*", "*🧑🏼‍🍳*", "*👨🏼‍🍳*", "*👩🏼‍🎓*", "*🧑🏼‍🎓*", "*👨🏼‍🎓*", "*👩🏼‍🎤*", "*🧑🏼‍🎤*", "*👨🏼‍🎤*", "*👩🏼‍🏫*", "*🧑🏼‍🏫*", "*👨🏼‍🏫*", "*👩🏼‍🏭*", "*🧑🏼‍🏭*", "*👨🏼‍🏭*", "*👩🏼‍💻*", "*🧑🏼‍💻*", "*👨🏼‍💻*", "*👩🏼‍💼*", "*🧑🏼‍💼*", "*👨🏼‍💼*", "*👩🏼‍🔧*", "*🧑🏼‍🔧*", "*👨🏼‍🔧*", "*👩🏼‍🔬*", "*🧑🏼‍🔬*", "*👨🏼‍🔬*", "*👩🏼‍🎨*", "*🧑🏼‍🎨*", "*👨🏼‍🎨*", "*👩🏼‍🚒*", "*🧑🏼‍🚒*", "*👨🏼‍🚒*", "*👩🏼‍✈️*", "*🧑🏼‍✈️*", "*👨🏼‍✈️*", "*👩🏼‍🚀*", "*🧑🏼‍🚀*", "*👨🏼‍🚀*", "*👩🏼‍⚖️*", "*🧑🏼‍⚖️*", "*👨🏼‍⚖️*", "*👰🏼‍♀️*", "*👰🏼*", "*👰🏼‍♂️*", "*🤵🏼‍♀️*", "*🤵🏼*", "*🤵🏼‍♂️*", "*👸🏼*", "*🫅🏼*", "*🤴🏼*", "*🥷🏼*", "*🦸🏼‍♀️*", "*🦸🏼*", "*🦸🏼‍♂️*", "*🦹🏼‍♀️*", "*🦹🏼*", "*🦹🏼‍♂️*", "*🤶🏼*", "*🧑🏼‍🎄*", "*🎅🏼*", "*🧙🏼‍♀️*", "*🧙🏼*", "*🧙🏼‍♂️*", "*🧝🏼‍♀️*", "*🧝🏼*", "*🧝🏼‍♂️*", "*🧛🏼‍♀️*", "*🧛🏼*", "*🧛🏼‍♂️*", "*🧜🏼‍♀️*", "*🧜🏼*", "*🧜🏼‍♂️*", "*🧚🏼‍♀️*", "*🧚🏼*", "*🧚🏼‍♂️*", "*👼🏼*", "*🤰🏼*", "*🫄🏼*", "*🫃🏼*", "*🤱🏼*", "*👩🏼‍🍼*", "*🧑🏼‍🍼*", "*👨🏼‍🍼*", "*🙇🏼‍♀️*", "*🙇🏼*", "*🙇🏼‍♂️*", "*💁🏼‍♀️*", "*💁🏼*", "*💁🏼‍♂️*", "*🙅🏼‍♀️*", "*🙅🏼*", "*🙅🏼‍♂️*", "*🙆🏼‍♀️*", "*🙆🏼*", "*🙆🏼‍♂️*", "*🙋🏼‍♀️*", "*🙋🏼*", "*🙋🏼‍♂️*", "*🧏🏼‍♀️*", "*🧏🏼*", "*🧏🏼‍♂️*", "*🤦🏼‍♀️*", "*🤦🏼*", "*🤦🏼‍♂️*", "*🤷🏼‍♀️*")))
```

## [HIGH] Potential Defense Evasion Activity Via Emoji Usage In CommandLine - 2

Detects the usage of emojis in the command line, this could be a sign of potential defense evasion activity.

author: @Kostastsale, TheDFIRReport | status: test | rule: `process_creation/proc_creation_win_susp_emoji_usage_in_cli_2.yml` | id: `c98f2a0d-e1b8-4f76-90d3-359caf88d6b9` | tags: attack.stealth

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_process_image_command_line in ("*🤷🏼*", "*🤷🏼‍♂️*", "*🙎🏼‍♀️*", "*🙎🏼*", "*🙎🏼‍♂️*", "*🙍🏼‍♀️*", "*🙍🏼*", "*🙍🏼‍♂️*", "*💇🏼‍♀️*", "*💇🏼*", "*💇🏼‍♂️*", "*💆🏼‍♀️*", "*💆🏼*", "*💆🏼‍♂️*", "*🧖🏼‍♀️*", "*🧖🏼*", "*🧖🏼‍♂️*", "*💃🏼*", "*🕺🏼*", "*🕴🏼*", "*👩🏼‍🦽*", "*🧑🏼‍🦽*", "*👨🏼‍🦽*", "*👩🏼‍🦼*", "*🧑🏼‍🦼*", "*👨🏼‍🦼*", "*🚶🏼‍♀️*", "*🚶🏼*", "*🚶🏼‍♂️*", "*👩🏼‍🦯*", "*🧑🏼‍🦯*", "*👨🏼‍🦯*", "*🧎🏼‍♀️*", "*🧎🏼*", "*🧎🏼‍♂️*", "*🏃🏼‍♀️*", "*🏃🏼*", "*🏃🏼‍♂️*", "*🧍🏼‍♀️*", "*🧍🏼*", "*🧍🏼‍♂️*", "*👭🏼*", "*🧑🏼‍🤝‍🧑🏼*", "*👬🏼*", "*👫🏼*", "*🧗🏼‍♀️*", "*🧗🏼*", "*🧗🏼‍♂️*", "*🏇🏼*", "*🏂🏼*", "*🏌🏼‍♀️*", "*🏌🏼*", "*🏌🏼‍♂️*", "*🏄🏼‍♀️*", "*🏄🏼*", "*🏄🏼‍♂️*", "*🚣🏼‍♀️*", "*🚣🏼*", "*🚣🏼‍♂️*", "*🏊🏼‍♀️*", "*🏊🏼*", "*🏊🏼‍♂️*", "*⛹🏼‍♀️*", "*⛹🏼*", "*⛹🏼‍♂️*", "*🏋🏼‍♀️*", "*🏋🏼*", "*🏋🏼‍♂️*", "*🚴🏼‍♀️*", "*🚴🏼*", "*🚴🏼‍♂️*", "*🚵🏼‍♀️*", "*🚵🏼*", "*🚵🏼‍♂️*", "*🤸🏼‍♀️*", "*🤸🏼*", "*🤸🏼‍♂️*", "*🤽🏼‍♀️*", "*🤽🏼*", "*🤽🏼‍♂️*", "*🤾🏼‍♀️*", "*🤾🏼*", "*🤾🏼‍♂️*", "*🤹🏼‍♀️*", "*🤹🏼*", "*🤹🏼‍♂️*", "*🧘🏼‍♀️*", "*🧘🏼*", "*🧘🏼‍♂️*", "*🛀🏼*", "*🛌🏼*", "*👋🏽*", "*🤚🏽*", "*🖐🏽*", "*✋🏽*", "*🖖🏽*", "*👌🏽*", "*🤌🏽*", "*🤏🏽*", "*✌🏽*", "*🤞🏽*", "*🫰🏽*", "*🤟🏽*", "*🤘🏽*", "*🤙🏽*", "*🫵🏽*", "*🫱🏽*", "*🫲🏽*", "*🫳🏽*", "*🫴🏽*", "*👈🏽*", "*👉🏽*", "*👆🏽*", "*🖕🏽*", "*👇🏽*", "*☝🏽*", "*👍🏽*", "*👎🏽*", "*✊🏽*", "*👊🏽*", "*🤛🏽*", "*🤜🏽*", "*👏🏽*", "*🫶🏽*", "*🙌🏽*", "*👐🏽*", "*🤲🏽*", "*🙏🏽*", "*✍🏽*", "*💪🏽*", "*🦵🏽*", "*🦶🏽*", "*👂🏽*", "*🦻🏽*", "*👃🏽*", "*👶🏽*", "*👧🏽*", "*🧒🏽*", "*👦🏽*", "*👩🏽*", "*🧑🏽*", "*👨🏽*", "*👩🏽‍🦱*", "*🧑🏽‍🦱*", "*👨🏽‍🦱*", "*👩🏽‍🦰*", "*🧑🏽‍🦰*", "*👨🏽‍🦰*", "*👱🏽‍♀️*", "*👱🏽*", "*👱🏽‍♂️*", "*👩🏽‍🦳*", "*🧑🏽‍🦳*", "*👨🏽‍🦳*", "*👩🏽‍🦲*", "*🧑🏽‍🦲*", "*👨🏽‍🦲*", "*🧔🏽‍♀️*", "*🧔🏽*", "*🧔🏽‍♂️*", "*👵🏽*", "*🧓🏽*", "*👴🏽*", "*👲🏽*", "*👳🏽‍♀️*", "*👳🏽*", "*👳🏽‍♂️*", "*🧕🏽*", "*👮🏽‍♀️*", "*👮🏽*", "*👮🏽‍♂️*", "*👷🏽‍♀️*", "*👷🏽*", "*👷🏽‍♂️*", "*💂🏽‍♀️*", "*💂🏽*", "*💂🏽‍♂️*", "*🕵🏽‍♀️*", "*🕵🏽*", "*🕵🏽‍♂️*", "*👩🏽‍⚕️*", "*🧑🏽‍⚕️*", "*👨🏽‍⚕️*", "*👩🏽‍🌾*", "*🧑🏽‍🌾*", "*👨🏽‍🌾*", "*👩🏽‍🍳*", "*🧑🏽‍🍳*", "*👨🏽‍🍳*", "*👩🏽‍🎓*", "*🧑🏽‍🎓*", "*👨🏽‍🎓*", "*👩🏽‍🎤*", "*🧑🏽‍🎤*", "*👨🏽‍🎤*", "*👩🏽‍🏫*", "*🧑🏽‍🏫*", "*👨🏽‍🏫*", "*👩🏽‍🏭*", "*🧑🏽‍🏭*", "*👨🏽‍🏭*", "*👩🏽‍💻*", "*🧑🏽‍💻*", "*👨🏽‍💻*", "*👩🏽‍💼*", "*🧑🏽‍💼*", "*👨🏽‍💼*", "*👩🏽‍🔧*", "*🧑🏽‍🔧*", "*👨🏽‍🔧*", "*👩🏽‍🔬*", "*🧑🏽‍🔬*", "*👨🏽‍🔬*", "*👩🏽‍🎨*", "*🧑🏽‍🎨*", "*👨🏽‍🎨*", "*👩🏽‍🚒*", "*🧑🏽‍🚒*", "*👨🏽‍🚒*", "*👩🏽‍✈️*", "*🧑🏽‍✈️*", "*👨🏽‍✈️*", "*👩🏽‍🚀*", "*🧑🏽‍🚀*", "*👨🏽‍🚀*", "*👩🏽‍⚖️*", "*🧑🏽‍⚖️*", "*👨🏽‍⚖️*", "*👰🏽‍♀️*", "*👰🏽*", "*👰🏽‍♂️*", "*🤵🏽‍♀️*", "*🤵🏽*", "*🤵🏽‍♂️*", "*👸🏽*", "*🫅🏽*", "*🤴🏽*", "*🥷🏽*", "*🦸🏽‍♀️*", "*🦸🏽*", "*🦸🏽‍♂️*", "*🦹🏽‍♀️*", "*🦹🏽*", "*🦹🏽‍♂️*", "*🤶🏽*", "*🧑🏽‍🎄*", "*🎅🏽*", "*🧙🏽‍♀️*", "*🧙🏽*", "*🧙🏽‍♂️*", "*🧝🏽‍♀️*", "*🧝🏽*", "*🧝🏽‍♂️*", "*🧛🏽‍♀️*", "*🧛🏽*", "*🧛🏽‍♂️*", "*🧜🏽‍♀️*", "*🧜🏽*", "*🧜🏽‍♂️*", "*🧚🏽‍♀️*", "*🧚🏽*", "*🧚🏽‍♂️*", "*👼🏽*", "*🤰🏽*", "*🫄🏽*", "*🫃🏽*", "*🤱🏽*", "*👩🏽‍🍼*", "*🧑🏽‍🍼*", "*👨🏽‍🍼*", "*🙇🏽‍♀️*", "*🙇🏽*", "*🙇🏽‍♂️*", "*💁🏽‍♀️*", "*💁🏽*", "*💁🏽‍♂️*", "*🙅🏽‍♀️*", "*🙅🏽*", "*🙅🏽‍♂️*", "*🙆🏽‍♀️*", "*🙆🏽*", "*🙆🏽‍♂️*", "*🙋🏽‍♀️*", "*🙋🏽*", "*🙋🏽‍♂️*", "*🧏🏽‍♀️*", "*🧏🏽*", "*🧏🏽‍♂️*", "*🤦🏽‍♀️*", "*🤦🏽*", "*🤦🏽‍♂️*", "*🤷🏽‍♀️*", "*🤷🏽*", "*🤷🏽‍♂️*", "*🙎🏽‍♀️*", "*🙎🏽*", "*🙎🏽‍♂️*", "*🙍🏽‍♀️*", "*🙍🏽*", "*🙍🏽‍♂️*", "*💇🏽‍♀️*", "*💇🏽*", "*💇🏽‍♂️*", "*💆🏽‍♀️*", "*💆🏽*", "*💆🏽‍♂️*", "*🧖🏽‍♀️*", "*🧖🏽*", "*🧖🏽‍♂️*", "*💃🏽*", "*🕺🏽*", "*🕴🏽*", "*👩🏽‍🦽*", "*🧑🏽‍🦽*", "*👨🏽‍🦽*", "*👩🏽‍🦼*", "*🧑🏽‍🦼*", "*👨🏽‍🦼*", "*🚶🏽‍♀️*", "*🚶🏽*", "*🚶🏽‍♂️*", "*👩🏽‍🦯*", "*🧑🏽‍🦯*", "*👨🏽‍🦯*", "*🧎🏽‍♀️*", "*🧎🏽*", "*🧎🏽‍♂️*", "*🏃🏽‍♀️*", "*🏃🏽*", "*🏃🏽‍♂️*", "*🧍🏽‍♀️*", "*🧍🏽*", "*🧍🏽‍♂️*", "*👭🏽*", "*🧑🏽‍🤝‍🧑🏽*", "*👬🏽*", "*👫🏽*", "*🧗🏽‍♀️*", "*🧗🏽*", "*🧗🏽‍♂️*", "*🏇🏽*", "*🏂🏽*", "*🏌🏽‍♀️*", "*🏌🏽*", "*🏌🏽‍♂️*", "*🏄🏽‍♀️*", "*🏄🏽*", "*🏄🏽‍♂️*", "*🚣🏽‍♀️*", "*🚣🏽*", "*🚣🏽‍♂️*", "*🏊🏽‍♀️*", "*🏊🏽*", "*🏊🏽‍♂️*", "*⛹🏽‍♀️*", "*⛹🏽*", "*⛹🏽‍♂️*", "*🏋🏽‍♀️*", "*🏋🏽*", "*🏋🏽‍♂️*", "*🚴🏽‍♀️*", "*🚴🏽*", "*🚴🏽‍♂️*", "*🚵🏽‍♀️*", "*🚵🏽*", "*🚵🏽‍♂️*", "*🤸🏽‍♀️*", "*🤸🏽*", "*🤸🏽‍♂️*", "*🤽🏽‍♀️*", "*🤽🏽*", "*🤽🏽‍♂️*", "*🤾🏽‍♀️*", "*🤾🏽*", "*🤾🏽‍♂️*", "*🤹🏽‍♀️*", "*🤹🏽*", "*🤹🏽‍♂️*", "*🧘🏽‍♀️*", "*🧘🏽*", "*🧘🏽‍♂️*", "*🛀🏽*", "*🛌🏽*", "*👋🏾*", "*🤚🏾*", "*🖐🏾*", "*✋🏾*", "*🖖🏾*", "*👌🏾*", "*🤌🏾*", "*🤏🏾*", "*✌🏾*", "*🤞🏾*", "*🫰🏾*", "*🤟🏾*", "*🤘🏾*", "*🤙🏾*", "*🫵🏾*", "*🫱🏾*", "*🫲🏾*", "*🫳🏾*", "*🫴🏾*", "*👈🏾*", "*👉🏾*", "*👆🏾*", "*🖕🏾*", "*👇🏾*", "*☝🏾*", "*👍🏾*", "*👎🏾*", "*✊🏾*", "*👊🏾*", "*🤛🏾*", "*🤜🏾*", "*👏🏾*", "*🫶🏾*", "*🙌🏾*", "*👐🏾*", "*🤲🏾*", "*🙏🏾*", "*✍🏾*", "*💪🏾*", "*🦵🏾*", "*🦶🏾*", "*👂🏾*", "*🦻🏾*", "*👃🏾*", "*👶🏾*", "*👧🏾*", "*🧒🏾*", "*👦🏾*", "*👩🏾*", "*🧑🏾*", "*👨🏾*", "*👩🏾‍🦱*", "*🧑🏾‍🦱*", "*👨🏾‍🦱*", "*👩🏾‍🦰*", "*🧑🏾‍🦰*", "*👨🏾‍🦰*", "*👱🏾‍♀️*", "*👱🏾*", "*👱🏾‍♂️*", "*👩🏾‍🦳*", "*🧑🏾‍🦳*", "*👨🏾‍🦳*", "*👩🏾‍🦲*", "*🧑🏾‍🦲*", "*👨🏾‍🦲*", "*🧔🏾‍♀️*", "*🧔🏾*", "*🧔🏾‍♂️*", "*👵🏾*", "*🧓🏾*", "*👴🏾*", "*👲🏾*", "*👳🏾‍♀️*", "*👳🏾*", "*👳🏾‍♂️*", "*🧕🏾*", "*👮🏾‍♀️*", "*👮🏾*", "*👮🏾‍♂️*", "*👷🏾‍♀️*", "*👷🏾*", "*👷🏾‍♂️*", "*💂🏾‍♀️*", "*💂🏾*", "*💂🏾‍♂️*", "*🕵🏾‍♀️*", "*🕵🏾*", "*🕵🏾‍♂️*", "*👩🏾‍⚕️*", "*🧑🏾‍⚕️*", "*👨🏾‍⚕️*", "*👩🏾‍🌾*", "*🧑🏾‍🌾*", "*👨🏾‍🌾*", "*👩🏾‍🍳*", "*🧑🏾‍🍳*", "*👨🏾‍🍳*", "*👩🏾‍🎓*", "*🧑🏾‍🎓*", "*👨🏾‍🎓*", "*👩🏾‍🎤*", "*🧑🏾‍🎤*", "*👨🏾‍🎤*", "*👩🏾‍🏫*", "*🧑🏾‍🏫*", "*👨🏾‍🏫*", "*👩🏾‍🏭*", "*🧑🏾‍🏭*", "*👨🏾‍🏭*", "*👩🏾‍💻*", "*🧑🏾‍💻*", "*👨🏾‍💻*", "*👩🏾‍💼*", "*🧑🏾‍💼*", "*👨🏾‍💼*", "*👩🏾‍🔧*", "*🧑🏾‍🔧*", "*👨🏾‍🔧*", "*👩🏾‍🔬*", "*🧑🏾‍🔬*", "*👨🏾‍🔬*", "*👩🏾‍🎨*", "*🧑🏾‍🎨*", "*👨🏾‍🎨*", "*👩🏾‍🚒*", "*🧑🏾‍🚒*", "*👨🏾‍🚒*", "*👩🏾‍✈️*", "*🧑🏾‍✈️*", "*👨🏾‍✈️*", "*👩🏾‍🚀*", "*🧑🏾‍🚀*", "*👨🏾‍🚀*", "*👩🏾‍⚖️*", "*🧑🏾‍⚖️*", "*👨🏾‍⚖️*", "*👰🏾‍♀️*", "*👰🏾*", "*👰🏾‍♂️*", "*🤵🏾‍♀️*", "*🤵🏾*", "*🤵🏾‍♂️*", "*👸🏾*", "*🫅🏾*", "*🤴🏾*", "*🥷🏾*", "*🦸🏾‍♀️*", "*🦸🏾*", "*🦸🏾‍♂️*", "*🦹🏾‍♀️*", "*🦹🏾*", "*🦹🏾‍♂️*", "*🤶🏾*", "*🧑🏾‍🎄*", "*🎅🏾*", "*🧙🏾‍♀️*", "*🧙🏾*", "*🧙🏾‍♂️*", "*🧝🏾‍♀️*", "*🧝🏾*", "*🧝🏾‍♂️*", "*🧛🏾‍♀️*", "*🧛🏾*", "*🧛🏾‍♂️*", "*🧜🏾‍♀️*", "*🧜🏾*", "*🧜🏾‍♂️*", "*🧚🏾‍♀️*", "*🧚🏾*", "*🧚🏾‍♂️*", "*👼🏾*", "*🤰🏾*", "*🫄🏾*", "*🫃🏾*", "*🤱🏾*", "*👩🏾‍🍼*", "*🧑🏾‍🍼*", "*👨🏾‍🍼*", "*🙇🏾‍♀️*", "*🙇🏾*", "*🙇🏾‍♂️*", "*💁🏾‍♀️*", "*💁🏾*", "*💁🏾‍♂️*", "*🙅🏾‍♀️*", "*🙅🏾*", "*🙅🏾‍♂️*", "*🙆🏾‍♀️*", "*🙆🏾*", "*🙆🏾‍♂️*", "*🙋🏾‍♀️*", "*🙋🏾*", "*🙋🏾‍♂️*", "*🧏🏾‍♀️*", "*🧏🏾*", "*🧏🏾‍♂️*", "*🤦🏾‍♀️*", "*🤦🏾*", "*🤦🏾‍♂️*", "*🤷🏾‍♀️*", "*🤷🏾*", "*🤷🏾‍♂️*", "*🙎🏾‍♀️*", "*🙎🏾*", "*🙎🏾‍♂️*", "*🙍🏾‍♀️*", "*🙍🏾*", "*🙍🏾‍♂️*", "*💇🏾‍♀️*", "*💇🏾*", "*💇🏾‍♂️*", "*💆🏾‍♀️*", "*💆🏾*", "*💆🏾‍♂️*", "*🧖🏾‍♀️*", "*🧖🏾*", "*🧖🏾‍♂️*", "*💃🏾*", "*🕺🏾*", "*👩🏾‍🦽*", "*🧑🏾‍🦽*", "*👨🏾‍🦽*", "*👩🏾‍🦼*", "*🧑🏾‍🦼*", "*👨🏾‍🦼*", "*🚶🏾‍♀️*", "*🚶🏾*", "*🚶🏾‍♂️*", "*👩🏾‍🦯*", "*🧑🏾‍🦯*", "*👨🏾‍🦯*", "*🧎🏾‍♀️*", "*🧎🏾*", "*🧎🏾‍♂️*", "*🏃🏾‍♀️*", "*🏃🏾*", "*🏃🏾‍♂️*", "*🧍🏾‍♀️*", "*🧍🏾*", "*🧍🏾‍♂️*", "*👭🏾*", "*🧑🏾‍🤝‍🧑🏾*", "*👬🏾*", "*👫🏾*", "*🧗🏾‍♀️*", "*🧗🏾*", "*🧗🏾‍♂️*", "*🏇🏾*", "*🏂🏾*", "*🏌🏾‍♀️*", "*🏌🏾*", "*🏌🏾‍♂️*", "*🏄🏾‍♀️*", "*🏄🏾*", "*🏄🏾‍♂️*", "*🚣🏾‍♀️*", "*🚣🏾*", "*🚣🏾‍♂️*", "*🏊🏾‍♀️*", "*🏊🏾*", "*🏊🏾‍♂️*", "*⛹🏾‍♀️*", "*⛹🏾*", "*⛹🏾‍♂️*", "*🏋🏾‍♀️*", "*🏋🏾*", "*🏋🏾‍♂️*", "*🚴🏾‍♀️*", "*🚴🏾*", "*🚴🏾‍♂️*", "*🚵🏾‍♀️*", "*🚵🏾*", "*🚵🏾‍♂️*", "*🤸🏾‍♀️*", "*🤸🏾*", "*🤸🏾‍♂️*", "*🤽🏾‍♀️*", "*🤽🏾*", "*🤽🏾‍♂️*", "*🤾🏾‍♀️*", "*🤾🏾*", "*🤾🏾‍♂️*", "*🤹🏾‍♀️*", "*🤹🏾*", "*🤹🏾‍♂️*", "*🧘🏾‍♀️*", "*🧘🏾*", "*🧘🏾‍♂️*", "*🛀🏾*", "*🛌🏾*", "*👋🏿*", "*🤚🏿*", "*🖐🏿*", "*✋🏿*", "*🖖🏿*", "*👌🏿*", "*🤌🏿*", "*🤏🏿*", "*✌🏿*", "*🤞🏿*", "*🫰🏿*", "*🤟🏿*", "*🤘🏿*", "*🤙🏿*", "*🫵🏿*", "*🫱🏿*", "*🫲🏿*", "*🫳🏿*", "*🫴🏿*", "*👈🏿*", "*👉🏿*", "*👆🏿*", "*🖕🏿*", "*👇🏿*", "*☝🏿*", "*👍🏿*", "*👎🏿*", "*✊🏿*", "*👊🏿*", "*🤛🏿*", "*🤜🏿*", "*👏🏿*", "*🫶🏿*", "*🙌🏿*", "*👐🏿*", "*🤲🏿*", "*🙏🏿*", "*✍🏿*", "*🤳🏿*", "*💪🏿*", "*🦵🏿*", "*🦶🏿*", "*👂🏿*", "*🦻🏿*", "*👃🏿*", "*👶🏿*", "*👧🏿*", "*🧒🏿*", "*👦🏿*", "*👩🏿*", "*🧑🏿*", "*👨🏿*", "*👩🏿‍🦱*", "*🧑🏿‍🦱*", "*👨🏿‍🦱*", "*👩🏿‍🦰*", "*🧑🏿‍🦰*", "*👨🏿‍🦰*", "*👱🏿‍♀️*", "*👱🏿*", "*👱🏿‍♂️*", "*👩🏿‍🦳*", "*🧑🏿‍🦳*", "*👨🏿‍🦳*", "*👩🏿‍🦲*", "*🧑🏿‍🦲*", "*👨🏿‍🦲*", "*🧔🏿‍♀️*", "*🧔🏿*", "*🧔🏿‍♂️*", "*👵🏿*", "*🧓🏿*", "*👴🏿*", "*👲🏿*", "*👳🏿‍♀️*", "*👳🏿*", "*👳🏿‍♂️*", "*🧕🏿*", "*👮🏿‍♀️*", "*👮🏿*", "*👮🏿‍♂️*", "*👷🏿‍♀️*", "*👷🏿*", "*👷🏿‍♂️*", "*💂🏿‍♀️*", "*💂🏿*", "*💂🏿‍♂️*", "*🕵🏿‍♀️*", "*🕵🏿*", "*🕵🏿‍♂️*", "*👩🏿‍⚕️*", "*🧑🏿‍⚕️*", "*👨🏿‍⚕️*", "*👩🏿‍🌾*", "*🧑🏿‍🌾*", "*👨🏿‍🌾*", "*👩🏿‍🍳*", "*🧑🏿‍🍳*", "*👨🏿‍🍳*", "*👩🏿‍🎓*", "*🧑🏿‍🎓*", "*👨🏿‍🎓*", "*👩🏿‍🎤*", "*🧑🏿‍🎤*", "*👨🏿‍🎤*", "*👩🏿‍🏫*", "*🧑🏿‍🏫*", "*👨🏿‍🏫*", "*👩🏿‍🏭*", "*🧑🏿‍🏭*", "*👨🏿‍🏭*", "*👩🏿‍💻*", "*🧑🏿‍💻*", "*👨🏿‍💻*", "*👩🏿‍💼*", "*🧑🏿‍💼*", "*👨🏿‍💼*", "*👩🏿‍🔧*", "*🧑🏿‍🔧*", "*👨🏿‍🔧*", "*👩🏿‍🔬*", "*🧑🏿‍🔬*", "*👨🏿‍🔬*", "*👩🏿‍🎨*", "*🧑🏿‍🎨*", "*👨🏿‍🎨*", "*👩🏿‍🚒*", "*🧑🏿‍🚒*", "*👨🏿‍🚒*", "*👩🏿‍✈️*", "*🧑🏿‍✈️*", "*👨🏿‍✈️*", "*👩🏿‍🚀*", "*🧑🏿‍🚀*", "*👨🏿‍🚀*", "*👩🏿‍⚖️*", "*🧑🏿‍⚖️*", "*👨🏿‍⚖️*", "*👰🏿‍♀️*", "*👰🏿*", "*👰🏿‍♂️*", "*🤵🏿‍♀️*", "*🤵🏿*", "*🤵🏿‍♂️*", "*👸🏿*", "*🫅🏿*", "*🤴🏿*", "*🥷🏿*", "*🦸🏿‍♀️*", "*🦸🏿*", "*🦸🏿‍♂️*", "*🦹🏿‍♀️*", "*🦹🏿*", "*🦹🏿‍♂️*", "*🤶🏿*", "*🧑🏿‍🎄*", "*🎅🏿*", "*🧙🏿‍♀️*", "*🧙🏿*", "*🧙🏿‍♂️*", "*🧝🏿‍♀️*", "*🧝🏿*", "*🧝🏿‍♂️*", "*🧛🏿‍♀️*", "*🧛🏿*", "*🧛🏿‍♂️*", "*🧜🏿‍♀️*", "*🧜🏿*", "*🧜🏿‍♂️*", "*🧚🏿‍♀️*", "*🧚🏿*", "*🧚🏿‍♂️*", "*👼🏿*", "*🤰🏿*", "*🫄🏿*", "*🫃🏿*", "*🤱🏿*", "*👩🏿‍🍼*", "*🧑🏿‍🍼*", "*👨🏿‍🍼*", "*🙇🏿‍♀️*", "*🙇🏿*", "*🙇🏿‍♂️*", "*💁🏿‍♀️*", "*💁🏿*", "*💁🏿‍♂️*", "*🙅🏿‍♀️*", "*🙅🏿*", "*🙅🏿‍♂️*", "*🙆🏿‍♀️*", "*🙆🏿*", "*🙆🏿‍♂️*", "*🙋🏿‍♀️*", "*🙋🏿*", "*🙋🏿‍♂️*", "*🧏🏿‍♀️*", "*🧏🏿*", "*🧏🏿‍♂️*", "*🤦🏿‍♀️*", "*🤦🏿*", "*🤦🏿‍♂️*", "*🤷🏿‍♀️*", "*🤷🏿*", "*🤷🏿‍♂️*", "*🙎🏿‍♀️*", "*🙎🏿*", "*🙎🏿‍♂️*", "*🙍🏿‍♀️*", "*🙍🏿*", "*🙍🏿‍♂️*", "*💇🏿‍♀️*", "*💇🏿*", "*💇🏿‍♂️*", "*💆🏿‍♀️*", "*💆🏿*", "*💆🏿‍♂️*", "*🧖🏿‍♀️*", "*🧖🏿*", "*🧖🏿‍♂️*", "*💃🏿*", "*🕺🏿*", "*🕴🏿*", "*👩🏿‍🦽*", "*🧑🏿‍🦽*", "*👨🏿‍🦽*", "*👩🏿‍🦼*", "*🧑🏿‍🦼*", "*👨🏿‍🦼*", "*🚶🏿‍♀️*", "*🚶🏿*", "*🚶🏿‍♂️*", "*👩🏿‍🦯*", "*🧑🏿‍🦯*", "*👨🏿‍🦯*", "*🧎🏿‍♀️*", "*🧎🏿*", "*🧎🏿‍♂️*", "*🏃🏿‍♀️*", "*🏃🏿*", "*🏃🏿‍♂️*", "*🧍🏿‍♀️*", "*🧍🏿*", "*🧍🏿‍♂️*", "*👭🏿*", "*🧑🏿‍🤝‍🧑🏿*", "*👬🏿*", "*👫🏿*", "*🧗🏿‍♀️*", "*🧗🏿*", "*🧗🏿‍♂️*", "*🏇🏿*", "*🏂🏿*", "*🏌🏿‍♀️*", "*🏌🏿*", "*🏌🏿‍♂️*", "*🏄🏿‍♀️*", "*🏄🏿*", "*🏄🏿‍♂️*", "*🚣🏿‍♀️*", "*🚣🏿*", "*🚣🏿‍♂️*", "*🏊🏿‍♀️*", "*🏊🏿*", "*🏊🏿‍♂️*", "*⛹🏿‍♀️*", "*⛹🏿*", "*⛹🏿‍♂️*", "*🏋🏿‍♀️*", "*🏋🏿*", "*🏋🏿‍♂️*", "*🚴🏿‍♀️*", "*🚴🏿*", "*🚴🏿‍♂️*", "*🚵🏿‍♀️*", "*🚵🏿*", "*🚵🏿‍♂️*", "*🤸🏿‍♀️*", "*🤸🏿*", "*🤸🏿‍♂️*", "*🤽🏿‍♀️*", "*🤽🏿*", "*🤽🏿‍♂️*", "*🤾🏿‍♀️*", "*🤾🏿*", "*🤾🏿‍♂️*", "*🤹🏿‍♀️*", "*🤹🏿*", "*🤹🏿‍♂️*", "*🧘🏿‍♀️*", "*🧘🏿*", "*🧘🏿‍♂️*", "*🛀🏿*", "*🛌🏿*", "*🐶*", "*🐱*", "*🐭*", "*🐹*", "*🐰*", "*🦊*", "*🐻*", "*🐼*", "*🐻‍❄️*", "*🐨*", "*🐯*", "*🦁*", "*🐮*", "*🐷*", "*🐽*", "*🐸*", "*🐵*", "*🙈*", "*🙉*", "*🙊*", "*🐒*", "*🐔*", "*🐧*", "*🐦*", "*🐤*", "*🐣*", "*🐥*")))
```

## [HIGH] Potential Defense Evasion Activity Via Emoji Usage In CommandLine - 3

Detects the usage of emojis in the command line, this could be a sign of potential defense evasion activity.

author: @Kostastsale, TheDFIRReport | status: test | rule: `process_creation/proc_creation_win_susp_emoji_usage_in_cli_3.yml` | id: `f9578658-9e71-4711-b634-3f9b50cd3c06` | tags: attack.stealth

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_process_image_command_line in ("*🦆*", "*🦅*", "*🦉*", "*🦇*", "*🐺*", "*🐗*", "*🐴*", "*🦄*", "*🐝*", "*🪱*", "*🐛*", "*🦋*", "*🐌*", "*🐞*", "*🐜*", "*🪰*", "*🪲*", "*🪳*", "*🦟*", "*🦗*", "*🕷*", "*🕸*", "*🦂*", "*🐢*", "*🐍*", "*🦎*", "*🦖*", "*🦕*", "*🐙*", "*🦑*", "*🦐*", "*🦞*", "*🦀*", "*🪸*", "*🐡*", "*🐠*", "*🐟*", "*🐬*", "*🐳*", "*🐋*", "*🦈*", "*🐊*", "*🐅*", "*🐆*", "*🦓*", "*🦍*", "*🦧*", "*🦣*", "*🐘*", "*🦛*", "*🦏*", "*🐪*", "*🐫*", "*🦒*", "*🦘*", "*🦬*", "*🐃*", "*🐂*", "*🐄*", "*🐎*", "*🐖*", "*🐏*", "*🐑*", "*🦙*", "*🐐*", "*🦌*", "*🐕*", "*🐩*", "*🦮*", "*🐕‍🦺*", "*🐈*", "*🐈‍⬛*", "*🪶*", "*🐓*", "*🦃*", "*🦤*", "*🦚*", "*🦜*", "*🦢*", "*🦩*", "*🕊*", "*🐇*", "*🦝*", "*🦨*", "*🦡*", "*🦫*", "*🦦*", "*🦥*", "*🐁*", "*🐀*", "*🐿*", "*🦔*", "*🐾*", "*🐉*", "*🐲*", "*🌵*", "*🎄*", "*🌲*", "*🌳*", "*🌴*", "*🪹*", "*🪺*", "*🪵*", "*🌱*", "*🌿*", "*☘️*", "*🍀*", "*🎍*", "*🪴*", "*🎋*", "*🍃*", "*🍂*", "*🍁*", "*🍄*", "*🐚*", "*🪨*", "*🌾*", "*💐*", "*🌷*", "*🪷*", "*🌹*", "*🥀*", "*🌺*", "*🌸*", "*🌼*", "*🌻*", "*🌞*", "*🌝*", "*🌛*", "*🌜*", "*🌚*", "*🌕*", "*🌖*", "*🌗*", "*🌘*", "*🌑*", "*🌒*", "*🌓*", "*🌔*", "*🌙*", "*🌎*", "*🌍*", "*🌏*", "*🪐*", "*💫*", "*⭐️*", "*🌟*", "*✨*", "*⚡️*", "*☄️*", "*💥*", "*🔥*", "*🌪*", "*🌈*", "*☀️*", "*🌤*", "*⛅️*", "*🌥*", "*☁️*", "*🌦*", "*🌧*", "*⛈*", "*🌩*", "*🌨*", "*❄️*", "*☃️*", "*⛄️*", "*🌬*", "*💨*", "*💧*", "*💦*", "*🫧*", "*☔️*", "*☂️*", "*🌊*", "*🌫🍏*", "*🍎*", "*🍐*", "*🍊*", "*🍋*", "*🍌*", "*🍉*", "*🍇*", "*🍓*", "*🫐*", "*🍈*", "*🍒*", "*🍑*", "*🥭*", "*🍍*", "*🥥*", "*🥝*", "*🍅*", "*🍆*", "*🥑*", "*🥦*", "*🥬*", "*🥒*", "*🌶*", "*🫑*", "*🌽*", "*🥕*", "*🫒*", "*🧄*", "*🧅*", "*🥔*", "*🍠*", "*🫘*", "*🥐*", "*🥯*", "*🍞*", "*🥖*", "*🥨*", "*🧀*", "*🥚*", "*🍳*", "*🧈*", "*🥞*", "*🧇*", "*🥓*", "*🥩*", "*🍗*", "*🍖*", "*🦴*", "*🌭*", "*🍔*", "*🍟*", "*🍕*", "*🫓*", "*🥪*", "*🥙*", "*🧆*", "*🌮*", "*🌯*", "*🫔*", "*🥗*", "*🥘*", "*🫕*", "*🥫*", "*🍝*", "*🍜*", "*🍲*", "*🍛*", "*🍣*", "*🍱*", "*🥟*", "*🦪*", "*🍤*", "*🍙*", "*🍚*", "*🍘*", "*🍥*", "*🥠*", "*🥮*", "*🍢*", "*🍡*", "*🍧*", "*🍨*", "*🍦*", "*🥧*", "*🧁*", "*🍰*", "*🎂*", "*🍮*", "*🍭*", "*🍬*", "*🍫*", "*🍿*", "*🍩*", "*🍪*", "*🌰*", "*🥜*", "*🍯*", "*🥛*", "*🍼*", "*🫖*", "*☕️*", "*🍵*", "*🧃*", "*🥤*", "*🧋*", "*🫙*", "*🍶*", "*🍺*", "*🍻*", "*🥂*", "*🍷*", "*🫗*", "*🥃*", "*🍸*", "*🍹*", "*🧉*", "*🍾*", "*🧊*", "*🥄*", "*🍴*", "*🍽*", "*🥣*", "*🥡*", "*🥢*", "*🧂*", "*⚽️*", "*🏀*", "*🏈*", "*⚾️*", "*🥎*", "*🎾*", "*🏐*", "*🏉*", "*🥏*", "*🎱*", "*🪀*", "*🏓*", "*🏸*", "*🏒*", "*🏑*", "*🥍*", "*🏏*", "*🪃*", "*🥅*", "*⛳️*", "*🪁*", "*🏹*", "*🎣*", "*🤿*", "*🥊*", "*🥋*", "*🎽*", "*🛹*", "*🛼*", "*🛷*", "*⛸*", "*🥌*", "*🎿*", "*⛷*", "*🏂*", "*🪂*", "*🏋️‍♀️*", "*🏋️*", "*🏋️‍♂️*", "*🤼‍♀️*", "*🤼*", "*🤼‍♂️*", "*🤸‍♀️*", "*🤸*", "*🤸‍♂️*", "*⛹️‍♀️*", "*⛹️*", "*⛹️‍♂️*", "*🤺*", "*🤾‍♀️*", "*🤾*", "*🤾‍♂️*", "*🏌️‍♀️*", "*🏌️*", "*🏌️‍♂️*", "*🏇*", "*🧘‍♀️*", "*🧘*", "*🧘‍♂️*", "*🏄‍♀️*", "*🏄*", "*🏄‍♂️*", "*🏊‍♀️*", "*🏊*", "*🏊‍♂️*", "*🤽‍♀️*", "*🤽*", "*🤽‍♂️*", "*🚣‍♀️*", "*🚣*", "*🚣‍♂️*", "*🧗‍♀️*", "*🧗*", "*🧗‍♂️*", "*🚵‍♀️*", "*🚵*", "*🚵‍♂️*", "*🚴‍♀️*", "*🚴*", "*🚴‍♂️*", "*🏆*", "*🥇*", "*🥈*", "*🥉*", "*🏅*", "*🎖*", "*🏵*", "*🎗*", "*🎫*", "*🎟*", "*🎪*", "*🤹*", "*🤹‍♂️*", "*🤹‍♀️*", "*🎭*", "*🩰*", "*🎨*", "*🎬*", "*🎤*", "*🎧*", "*🎼*", "*🎹*", "*🥁*", "*🪘*", "*🎷*", "*🎺*", "*🪗*", "*🎸*", "*🪕*", "*🎻*", "*🎲*", "*♟*", "*🎯*", "*🎳*", "*🎮*", "*🎰*", "*🧩*", "*🚗*", "*🚕*", "*🚙*", "*🚌*", "*🚎*", "*🏎*", "*🚓*", "*🚑*", "*🚒*", "*🚐*", "*🛻*", "*🚚*", "*🚛*", "*🚜*", "*🦯*", "*🦽*", "*🦼*", "*🛴*", "*🚲*", "*🛵*", "*🏍*", "*🛺*", "*🚨*", "*🚔*", "*🚍*", "*🚘*", "*🚖*", "*🛞*", "*🚡*", "*🚠*", "*🚟*", "*🚃*", "*🚋*", "*🚞*", "*🚝*", "*🚄*", "*🚅*", "*🚈*", "*🚂*", "*🚆*", "*🚇*", "*🚊*", "*🚉*", "*✈️*", "*🛫*", "*🛬*", "*🛩*", "*💺*", "*🛰*", "*🚀*", "*🛸*", "*🚁*", "*🛶*", "*⛵️*", "*🚤*", "*🛥*", "*🛳*", "*⛴*", "*🚢*", "*⚓️*", "*🛟*", "*🪝*", "*⛽️*", "*🚧*", "*🚦*", "*🚥*", "*🚏*", "*🗺*", "*🗿*", "*🗽*", "*🗼*", "*🏰*", "*🏯*", "*🏟*", "*🎡*", "*🎢*", "*🛝*", "*🎠*", "*⛲️*", "*⛱*", "*🏖*", "*🏝*", "*🏜*", "*🌋*", "*⛰*", "*🏔*", "*🗻*", "*🏕*", "*⛺️*", "*🛖*", "*🏠*", "*🏡*", "*🏘*", "*🏚*", "*🏗*", "*🏭*", "*🏢*", "*🏬*", "*🏣*", "*🏤*", "*🏥*", "*🏦*", "*🏨*", "*🏪*", "*🏫*", "*🏩*", "*💒*", "*🏛*", "*⛪️*", "*🕌*", "*🕍*", "*🛕*", "*🕋*", "*⛩*", "*🛤*", "*🛣*", "*🗾*", "*🎑*", "*🏞*", "*🌅*", "*🌄*", "*🌠*", "*🎇*", "*🎆*", "*🌇*", "*🌆*", "*🏙*", "*🌃*", "*🌌*", "*🌉*", "*🌁*", "*⌚️*", "*📱*", "*📲*", "*💻*", "*⌨️*", "*🖥*", "*🖨*", "*🖱*", "*🖲*", "*🕹*", "*🗜*", "*💽*", "*💾*", "*💿*", "*📀*", "*📼*", "*📷*", "*📸*", "*📹*", "*🎥*", "*📽*", "*🎞*", "*📞*", "*☎️*", "*📟*", "*📠*", "*📺*", "*📻*", "*🎙*", "*🎚*", "*🎛*", "*🧭*", "*⏱*", "*⏲*", "*⏰*", "*🕰*", "*⌛️*", "*⏳*", "*📡*", "*🔋*", "*🪫*", "*🔌*", "*💡*", "*🔦*", "*🕯*", "*🪔*", "*🧯*", "*🛢*", "*💸*", "*💵*", "*💴*", "*💶*", "*💷*", "*🪙*", "*💰*", "*💳*", "*💎*", "*⚖️*", "*🪜*", "*🧰*", "*🪛*", "*🔧*", "*🔨*", "*⚒*", "*🛠*", "*⛏*", "*🪚*", "*🔩*", "*⚙️*", "*🪤*", "*🧱*", "*⛓*", "*🧲*", "*🔫*", "*💣*", "*🧨*", "*🪓*", "*🔪*", "*🗡*", "*⚔️*", "*🛡*", "*🚬*", "*⚰️*", "*🪦*", "*⚱️*", "*🏺*", "*🔮*", "*📿*", "*🧿*", "*🪬*", "*💈*", "*⚗️*", "*🔭*", "*🔬*", "*🕳*", "*🩹*", "*🩺*", "*🩻*", "*🩼*", "*💊*", "*💉*", "*🩸*", "*🧬*", "*🦠*", "*🧫*", "*🧪*", "*🌡*", "*🧹*", "*🪠*", "*🧺*", "*🧻*", "*🚽*", "*🚰*", "*🚿*", "*🛁*", "*🛀*", "*🧼*", "*🪥*", "*🪒*", "*🧽*", "*🪣*", "*🧴*", "*🛎*", "*🔑*", "*🗝*", "*🚪*", "*🪑*", "*🛋*", "*🛏*", "*🛌*", "*🧸*", "*🪆*", "*🖼*", "*🪞*", "*🪟*", "*🛍*", "*🛒*", "*🎁*", "*🎈*", "*🎏*", "*🎀*", "*🪄*", "*🪅*", "*🎊*", "*🎉*", "*🪩*", "*🎎*", "*🏮*", "*🎐*", "*🧧*", "*✉️*", "*📩*", "*📨*", "*📧*", "*💌*", "*📥*", "*📤*", "*📦*", "*🏷*", "*🪧*", "*📪*", "*📫*", "*📬*", "*📭*", "*📮*", "*📯*", "*📜*", "*📃*", "*📄*", "*📑*", "*🧾*", "*📊*", "*📈*", "*📉*", "*🗒*", "*🗓*", "*📆*", "*📅*", "*🗑*", "*🪪*", "*📇*", "*🗃*", "*🗳*", "*🗄*", "*📋*", "*📁*", "*📂*", "*🗂*", "*🗞*", "*📰*", "*📓*", "*📔*", "*📒*", "*📕*", "*📗*", "*📘*", "*📙*", "*📚*", "*📖*", "*🔖*", "*🧷*", "*🔗*", "*📎*", "*🖇*", "*📐*", "*📏*", "*🧮*", "*📌*", "*📍*", "*✂️*", "*🖊*", "*🖋*", "*✒️*", "*🖌*", "*🖍*", "*📝*", "*✏️*", "*🔍*", "*🔎*", "*🔏*", "*🔐*", "*🔒*", "*🔓❤️*", "*🧡*", "*💛*", "*💚*", "*💙*", "*💜*", "*🖤*", "*🤍*", "*🤎*", "*❤️‍🔥*", "*❤️‍🩹*", "*💔*", "*❣️*", "*💕*", "*💞*", "*💓*", "*💗*", "*💖*", "*💘*", "*💝*", "*💟*", "*☮️*", "*✝️*", "*☪️*", "*🕉*", "*☸️*", "*✡️*", "*🔯*", "*🕎*", "*☯️*", "*☦️*", "*🛐*", "*⛎*", "*♈️*", "*♉️*", "*♊️*", "*♋️*", "*♌️*", "*♍️*", "*♎️*", "*♏️*", "*♐️*", "*♑️*", "*♒️*", "*♓️*", "*🆔*", "*⚛️*", "*🉑*", "*☢️*", "*☣️*", "*📴*", "*📳*", "*🈶*", "*🈚️*", "*🈸*", "*🈺*", "*🈷️*", "*✴️*", "*🆚*", "*💮*", "*🉐*", "*㊙️*", "*㊗️*", "*🈴*", "*🈵*", "*🈹*", "*🈲*", "*🅰️*", "*🅱️*", "*🆎*", "*🆑*", "*🅾️*", "*🆘*", "*❌*", "*⭕️*", "*🛑*", "*⛔️*", "*📛*", "*🚫*", "*💯*", "*💢*", "*♨️*", "*🚷*", "*🚯*", "*🚳*", "*🚱*", "*🔞*", "*📵*", "*🚭*", "*❗️*", "*❕*", "*❓*", "*❔*", "*‼️*", "*⁉️*", "*🔅*", "*🔆*", "*〽️*", "*⚠️*", "*🚸*", "*🔱*", "*⚜️*", "*🔰*", "*♻️*", "*✅*", "*🈯️*", "*💹*", "*❇️*", "*✳️*", "*❎*", "*🌐*", "*💠*", "*Ⓜ️*", "*🌀*", "*💤*", "*🏧*", "*🚾*", "*♿️*", "*🅿️*", "*🛗*", "*🈳*", "*🈂️*", "*🛂*", "*🛃*", "*🛄*", "*🛅*", "*🚹*", "*🚺*", "*🚼*", "*⚧*", "*🚻*", "*🚮*", "*🎦*", "*📶*", "*🈁*", "*🔣*", "*ℹ️*", "*🔤*", "*🔡*", "*🔠*", "*🆖*", "*🆗*", "*🆙*", "*🆒*", "*🆕*", "*🆓*", "*0️⃣*", "*1️⃣*", "*2️⃣*", "*3️⃣*", "*4️⃣*", "*5️⃣*", "*6️⃣*", "*7️⃣*", "*8️⃣*", "*9️⃣*", "*🔟*", "*🔢*", "*#️⃣*", "*️⃣*", "*⏏️*", "*▶️*", "*⏸*", "*⏯*", "*⏹*", "*⏺*", "*⏭*", "*⏮*", "*⏩*", "*⏪*", "*⏫*", "*⏬*", "*◀️*", "*🔼*", "*🔽*", "*➡️*", "*⬅️*", "*⬆️*", "*⬇️*", "*↗️*", "*↘️*", "*↙️*", "*↖️*", "*↕️*", "*↔️*", "*↪️*", "*↩️*", "*⤴️*", "*⤵️*", "*🔀*", "*🔁*", "*🔂*", "*🔄*", "*🔃*", "*🎵*", "*🎶*", "*➕*", "*➖*", "*➗*", "*✖️*", "*🟰*", "*♾*", "*💲*", "*💱*", "*™️*", "*©️*", "*®️*", "*〰️*", "*➰*", "*➿*", "*🔚*", "*🔙*", "*🔛*", "*🔝*", "*🔜*", "*✔️*", "*☑️*", "*🔘*", "*🔴*", "*🟠*", "*🟡*", "*🟢*", "*🔵*", "*🟣*", "*⚫️*", "*⚪️*", "*🟤*", "*🔺*", "*🔻*")))
```

## [HIGH] Potential Defense Evasion Activity Via Emoji Usage In CommandLine - 4

Detects the usage of emojis in the command line, this could be a sign of potential defense evasion activity.

author: @Kostastsale, TheDFIRReport | status: test | rule: `process_creation/proc_creation_win_susp_emoji_usage_in_cli_4.yml` | id: `225274c4-8dd1-40db-9e09-71dff4f6fb3c` | tags: attack.stealth

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_process_image_command_line in ("*🔸*", "*🔹*", "*🔶*", "*🔷*", "*🔳*", "*🔲*", "*▪️*", "*▫️*", "*◾️*", "*◽️*", "*◼️*", "*◻️*", "*🟥*", "*🟧*", "*🟨*", "*🟩*", "*🟦*", "*🟪*", "*⬛️*", "*⬜️*", "*🟫*", "*🔈*", "*🔇*", "*🔉*", "*🔊*", "*🔔*", "*🔕*", "*📣*", "*📢*", "*👁‍🗨*", "*💬*", "*💭*", "*🗯*", "*♠️*", "*♣️*", "*♥️*", "*♦️*", "*🃏*", "*🎴*", "*🀄️*", "*🕐*", "*🕑*", "*🕒*", "*🕓*", "*🕔*", "*🕕*", "*🕖*", "*🕗*", "*🕘*", "*🕙*", "*🕚*", "*🕛*", "*🕜*", "*🕝*", "*🕞*", "*🕟*", "*🕠*", "*🕡*", "*🕢*", "*🕣*", "*🕤*", "*🕥*", "*🕦*", "*🕧✢*", "*✣*", "*✤*", "*✥*", "*✦*", "*✧*", "*★*", "*☆*", "*✯*", "*✡︎*", "*✩*", "*✪*", "*✫*", "*✬*", "*✭*", "*✮*", "*✶*", "*✷*", "*✵*", "*✸*", "*✹*", "*→*", "*⇒*", "*⟹*", "*⇨*", "*⇾*", "*➾*", "*⇢*", "*☛*", "*☞*", "*➔*", "*➜*", "*➙*", "*➛*", "*➝*", "*➞*", "*♠︎*", "*♣︎*", "*♥︎*", "*♦︎*", "*♤*", "*♧*", "*♡*", "*♢*", "*♚*", "*♛*", "*♜*", "*♝*", "*♞*", "*♟*", "*♔*", "*♕*", "*♖*", "*♗*", "*♘*", "*♙*", "*⚀*", "*⚁*", "*⚂*", "*⚃*", "*⚄*", "*⚅*", "*🂠*", "*⚈*", "*⚉*", "*⚆*", "*⚇*", "*𓀀*", "*𓀁*", "*𓀂*", "*𓀃*", "*𓀄*", "*𓀅*", "*𓀆*", "*𓀇*", "*𓀈*", "*𓀉*", "*𓀊*", "*𓀋*", "*𓀌*", "*𓀍*", "*𓀎*", "*𓀏*", "*𓀐*", "*𓀑*", "*𓀒*", "*𓀓*", "*𓀔*", "*𓀕*", "*𓀖*", "*𓀗*", "*𓀘*", "*𓀙*", "*𓀚*", "*𓀛*", "*𓀜*", "*𓀝🏳️*", "*🏴*", "*🏁*", "*🚩*", "*🏳️‍🌈*", "*🏳️‍⚧️*", "*🏴‍☠️*", "*🇦🇫*", "*🇦🇽*", "*🇦🇱*", "*🇩🇿*", "*🇦🇸*", "*🇦🇩*", "*🇦🇴*", "*🇦🇮*", "*🇦🇶*", "*🇦🇬*", "*🇦🇷*", "*🇦🇲*", "*🇦🇼*", "*🇦🇺*", "*🇦🇹*", "*🇦🇿*", "*🇧🇸*", "*🇧🇭*", "*🇧🇩*", "*🇧🇧*", "*🇧🇾*", "*🇧🇪*", "*🇧🇿*", "*🇧🇯*", "*🇧🇲*", "*🇧🇹*", "*🇧🇴*", "*🇧🇦*", "*🇧🇼*", "*🇧🇷*", "*🇮🇴*", "*🇻🇬*", "*🇧🇳*", "*🇧🇬*", "*🇧🇫*", "*🇧🇮*", "*🇰🇭*", "*🇨🇲*", "*🇨🇦*", "*🇮🇨*", "*🇨🇻*", "*🇧🇶*", "*🇰🇾*", "*🇨🇫*", "*🇹🇩*", "*🇨🇱*", "*🇨🇳*", "*🇨🇽*", "*🇨🇨*", "*🇨🇴*", "*🇰🇲*", "*🇨🇬*", "*🇨🇩*", "*🇨🇰*", "*🇨🇷*", "*🇨🇮*", "*🇭🇷*", "*🇨🇺*", "*🇨🇼*", "*🇨🇾*", "*🇨🇿*", "*🇩🇰*", "*🇩🇯*", "*🇩🇲*", "*🇩🇴*", "*🇪🇨*", "*🇪🇬*", "*🇸🇻*", "*🇬🇶*", "*🇪🇷*", "*🇪🇪*", "*🇪🇹*", "*🇪🇺*", "*🇫🇰*", "*🇫🇴*", "*🇫🇯*", "*🇫🇮*", "*🇫🇷*", "*🇬🇫*", "*🇵🇫*", "*🇹🇫*", "*🇬🇦*", "*🇬🇲*", "*🇬🇪*", "*🇩🇪*", "*🇬🇭*", "*🇬🇮*", "*🇬🇷*", "*🇬🇱*", "*🇬🇩*", "*🇬🇵*", "*🇬🇺*", "*🇬🇹*", "*🇬🇬*", "*🇬🇳*", "*🇬🇼*", "*🇬🇾*", "*🇭🇹*", "*🇭🇳*", "*🇭🇰*", "*🇭🇺*", "*🇮🇸*", "*🇮🇳*", "*🇮🇩*", "*🇮🇷*", "*🇮🇶*", "*🇮🇪*", "*🇮🇲*", "*🇮🇱*", "*🇮🇹*", "*🇯🇲*", "*🇯🇵*", "*🎌*", "*🇯🇪*", "*🇯🇴*", "*🇰🇿*", "*🇰🇪*", "*🇰🇮*", "*🇽🇰*", "*🇰🇼*", "*🇰🇬*", "*🇱🇦*", "*🇱🇻*", "*🇱🇧*", "*🇱🇸*", "*🇱🇷*", "*🇱🇾*", "*🇱🇮*", "*🇱🇹*", "*🇱🇺*", "*🇲🇴*", "*🇲🇰*", "*🇲🇬*", "*🇲🇼*", "*🇲🇾*", "*🇲🇻*", "*🇲🇱*", "*🇲🇹*", "*🇲🇭*", "*🇲🇶*", "*🇲🇷*", "*🇲🇺*", "*🇾🇹*", "*🇲🇽*", "*🇫🇲*", "*🇲🇩*", "*🇲🇨*", "*🇲🇳*", "*🇲🇪*", "*🇲🇸*", "*🇲🇦*", "*🇲🇿*", "*🇲🇲*", "*🇳🇦*", "*🇳🇷*", "*🇳🇵*", "*🇳🇱*", "*🇳🇨*", "*🇳🇿*", "*🇳🇮*", "*🇳🇪*", "*🇳🇬*", "*🇳🇺*", "*🇳🇫*", "*🇰🇵*", "*🇲🇵*", "*🇳🇴*", "*🇴🇲*", "*🇵🇰*", "*🇵🇼*", "*🇵🇸*", "*🇵🇦*", "*🇵🇬*", "*🇵🇾*", "*🇵🇪*", "*🇵🇭*", "*🇵🇳*", "*🇵🇱*", "*🇵🇹*", "*🇵🇷*", "*🇶🇦*", "*🇷🇪*", "*🇷🇴*", "*🇷🇺*", "*🇷🇼*", "*🇼🇸*", "*🇸🇲*", "*🇸🇦*", "*🇸🇳*", "*🇷🇸*", "*🇸🇨*", "*🇸🇱*", "*🇸🇬*", "*🇸🇽*", "*🇸🇰*", "*🇸🇮*", "*🇬🇸*", "*🇸🇧*", "*🇸🇴*", "*🇿🇦*", "*🇰🇷*", "*🇸🇸*", "*🇪🇸*", "*🇱🇰*", "*🇧🇱*", "*🇸🇭*", "*🇰🇳*", "*🇱🇨*", "*🇵🇲*", "*🇻🇨*", "*🇸🇩*", "*🇸🇷*", "*🇸🇿*", "*🇸🇪*", "*🇨🇭*", "*🇸🇾*", "*🇹🇼*", "*🇹🇯*", "*🇹🇿*", "*🇹🇭*", "*🇹🇱*", "*🇹🇬*", "*🇹🇰*", "*🇹🇴*", "*🇹🇹*", "*🇹🇳*", "*🇹🇷*", "*🇹🇲*", "*🇹🇨*", "*🇹🇻*", "*🇻🇮*", "*🇺🇬*", "*🇺🇦*", "*🇦🇪*", "*🇬🇧*", "*🏴󠁧󠁢󠁥󠁮󠁧󠁿*", "*🏴󠁧󠁢󠁳󠁣󠁴󠁿*", "*🏴󠁧󠁢󠁷󠁬󠁳󠁿*", "*🇺🇳*", "*🇺🇸*", "*🇺🇾*", "*🇺🇿*", "*🇻🇺*", "*🇻🇦*", "*🇻🇪*", "*🇻🇳*", "*🇼🇫*", "*🇪🇭*", "*🇾🇪*", "*🇿🇲*", "*🇿🇼🫠*", "*🫢*", "*🫣*", "*🫡*", "*🫥*", "*🫤*", "*🥹*", "*🫱*", "*🫱🏻*", "*🫱🏼*", "*🫱🏽*", "*🫱🏾*", "*🫱🏿*", "*🫲*", "*🫲🏻*", "*🫲🏼*", "*🫲🏽*", "*🫲🏾*", "*🫲🏿*", "*🫳*", "*🫳🏻*", "*🫳🏼*", "*🫳🏽*", "*🫳🏾*", "*🫳🏿*", "*🫴*", "*🫴🏻*", "*🫴🏼*", "*🫴🏽*", "*🫴🏾*", "*🫴🏿*", "*🫰*", "*🫰🏻*", "*🫰🏼*", "*🫰🏽*", "*🫰🏾*", "*🫰🏿*", "*🫵*", "*🫵🏻*", "*🫵🏼*", "*🫵🏽*", "*🫵🏾*", "*🫵🏿*", "*🫶*", "*🫶🏻*", "*🫶🏼*", "*🫶🏽*", "*🫶🏾*", "*🫶🏿*", "*🤝🏻*", "*🤝🏼*", "*🤝🏽*", "*🤝🏾*", "*🤝🏿*", "*🫱🏻‍🫲🏼*", "*🫱🏻‍🫲🏽*", "*🫱🏻‍🫲🏾*", "*🫱🏻‍🫲🏿*", "*🫱🏼‍🫲🏻*", "*🫱🏼‍🫲🏽*", "*🫱🏼‍🫲🏾*", "*🫱🏼‍🫲🏿*", "*🫱🏽‍🫲🏻*", "*🫱🏽‍🫲🏼*", "*🫱🏽‍🫲🏾*", "*🫱🏽‍🫲🏿*", "*🫱🏾‍🫲🏻*", "*🫱🏾‍🫲🏼*", "*🫱🏾‍🫲🏽*", "*🫱🏾‍🫲🏿*", "*🫱🏿‍🫲🏻*", "*🫱🏿‍🫲🏼*", "*🫱🏿‍🫲🏽*", "*🫱🏿‍🫲🏾*", "*🫦*", "*🫅*", "*🫅🏻*", "*🫅🏼*", "*🫅🏽*", "*🫅🏾*", "*🫅🏿*", "*🫃*", "*🫃🏻*", "*🫃🏼*", "*🫃🏽*", "*🫃🏾*", "*🫃🏿*", "*🫄*", "*🫄🏻*", "*🫄🏼*", "*🫄🏽*", "*🫄🏾*", "*🫄🏿*", "*🧌*", "*🪸*", "*🪷*", "*🪹*", "*🪺*", "*🫘*", "*🫗*", "*🫙*", "*🛝*", "*🛞*", "*🛟*", "*🪬*", "*🪩*", "*🪫*", "*🩼*", "*🩻*", "*🫧*", "*🪪*", "*🟰*", "*😮‍💨*", "*😵‍💫*", "*😶‍🌫️*", "*❤️‍🔥*", "*❤️‍🩹*", "*🧔‍♀️*", "*🧔🏻‍♀️*", "*🧔🏼‍♀️*", "*🧔🏽‍♀️*", "*🧔🏾‍♀️*", "*🧔🏿‍♀️*", "*🧔‍♂️*", "*🧔🏻‍♂️*", "*🧔🏼‍♂️*", "*🧔🏽‍♂️*", "*🧔🏾‍♂️*", "*🧔🏿‍♂️*", "*💑🏻*", "*💑🏼*", "*💑🏽*", "*💑🏾*", "*💑🏿*", "*💏🏻*", "*💏🏼*", "*💏🏽*", "*💏🏾*", "*💏🏿*", "*👨🏻‍❤️‍👨🏻*", "*👨🏻‍❤️‍👨🏼*", "*👨🏻‍❤️‍👨🏽*", "*👨🏻‍❤️‍👨🏾*", "*👨🏻‍❤️‍👨🏿*", "*👨🏼‍❤️‍👨🏻*", "*👨🏼‍❤️‍👨🏼*", "*👨🏼‍❤️‍👨🏽*", "*👨🏼‍❤️‍👨🏾*", "*👨🏼‍❤️‍👨🏿*", "*👨🏽‍❤️‍👨🏻*", "*👨🏽‍❤️‍👨🏼*", "*👨🏽‍❤️‍👨🏽*", "*👨🏽‍❤️‍👨🏾*", "*👨🏽‍❤️‍👨🏿*", "*👨🏾‍❤️‍👨🏻*", "*👨🏾‍❤️‍👨🏼*", "*👨🏾‍❤️‍👨🏽*", "*👨🏾‍❤️‍👨🏾*", "*👨🏾‍❤️‍👨🏿*", "*👨🏿‍❤️‍👨🏻*", "*👨🏿‍❤️‍👨🏼*", "*👨🏿‍❤️‍👨🏽*", "*👨🏿‍❤️‍👨🏾*", "*👨🏿‍❤️‍👨🏿*", "*👩🏻‍❤️‍👨🏻*", "*👩🏻‍❤️‍👨🏼*", "*👩🏻‍❤️‍👨🏽*", "*👩🏻‍❤️‍👨🏾*", "*👩🏻‍❤️‍👨🏿*", "*👩🏻‍❤️‍👩🏻*", "*👩🏻‍❤️‍👩🏼*", "*👩🏻‍❤️‍👩🏽*", "*👩🏻‍❤️‍👩🏾*", "*👩🏻‍❤️‍👩🏿*", "*👩🏼‍❤️‍👨🏻*", "*👩🏼‍❤️‍👨🏼*", "*👩🏼‍❤️‍👨🏽*", "*👩🏼‍❤️‍👨🏾*", "*👩🏼‍❤️‍👨🏿*", "*👩🏼‍❤️‍👩🏻*", "*👩🏼‍❤️‍👩🏼*", "*👩🏼‍❤️‍👩🏽*", "*👩🏼‍❤️‍👩🏾*", "*👩🏼‍❤️‍👩🏿*", "*👩🏽‍❤️‍👨🏻*", "*👩🏽‍❤️‍👨🏼*", "*👩🏽‍❤️‍👨🏽*", "*👩🏽‍❤️‍👨🏾*", "*👩🏽‍❤️‍👨🏿*", "*👩🏽‍❤️‍👩🏻*", "*👩🏽‍❤️‍👩🏼*", "*👩🏽‍❤️‍👩🏽*", "*👩🏽‍❤️‍👩🏾*", "*👩🏽‍❤️‍👩🏿*", "*👩🏾‍❤️‍👨🏻*", "*👩🏾‍❤️‍👨🏼*", "*👩🏾‍❤️‍👨🏽*", "*👩🏾‍❤️‍👨🏾*", "*👩🏾‍❤️‍👨🏿*", "*👩🏾‍❤️‍👩🏻*", "*👩🏾‍❤️‍👩🏼*", "*👩🏾‍❤️‍👩🏽*", "*👩🏾‍❤️‍👩🏾*", "*👩🏾‍❤️‍👩🏿*", "*👩🏿‍❤️‍👨🏻*", "*👩🏿‍❤️‍👨🏼*", "*👩🏿‍❤️‍👨🏽*", "*👩🏿‍❤️‍👨🏾*", "*👩🏿‍❤️‍👨🏿*", "*👩🏿‍❤️‍👩🏻*", "*👩🏿‍❤️‍👩🏼*", "*👩🏿‍❤️‍👩🏽*", "*👩🏿‍❤️‍👩🏾*", "*👩🏿‍❤️‍👩🏿*", "*🧑🏻‍❤️‍🧑🏼*", "*🧑🏻‍❤️‍🧑🏽*", "*🧑🏻‍❤️‍🧑🏾*", "*🧑🏻‍❤️‍🧑🏿*", "*🧑🏼‍❤️‍🧑🏻*", "*🧑🏼‍❤️‍🧑🏽*", "*🧑🏼‍❤️‍🧑🏾*", "*🧑🏼‍❤️‍🧑🏿*", "*🧑🏽‍❤️‍🧑🏻*", "*🧑🏽‍❤️‍🧑🏼*", "*🧑🏽‍❤️‍🧑🏾*", "*🧑🏽‍❤️‍🧑🏿*", "*🧑🏾‍❤️‍🧑🏻*", "*🧑🏾‍❤️‍🧑🏼*", "*🧑🏾‍❤️‍🧑🏽*", "*🧑🏾‍❤️‍🧑🏿*", "*🧑🏿‍❤️‍🧑🏻*", "*🧑🏿‍❤️‍🧑🏼*", "*🧑🏿‍❤️‍🧑🏽*", "*🧑🏿‍❤️‍🧑🏾*", "*👨🏻‍❤️‍💋‍👨🏻*", "*👨🏻‍❤️‍💋‍👨🏼*", "*👨🏻‍❤️‍💋‍👨🏽*", "*👨🏻‍❤️‍💋‍👨🏾*", "*👨🏻‍❤️‍💋‍👨🏿*", "*👨🏼‍❤️‍💋‍👨🏻*", "*👨🏼‍❤️‍💋‍👨🏼*", "*👨🏼‍❤️‍💋‍👨🏽*", "*👨🏼‍❤️‍💋‍👨🏾*", "*👨🏼‍❤️‍💋‍👨🏿*", "*👨🏽‍❤️‍💋‍👨🏻*", "*👨🏽‍❤️‍💋‍👨🏼*", "*👨🏽‍❤️‍💋‍👨🏽*", "*👨🏽‍❤️‍💋‍👨🏾*", "*👨🏽‍❤️‍💋‍👨🏿*", "*👨🏾‍❤️‍💋‍👨🏻*", "*👨🏾‍❤️‍💋‍👨🏼*", "*👨🏾‍❤️‍💋‍👨🏽*", "*👨🏾‍❤️‍💋‍👨🏾*", "*👨🏾‍❤️‍💋‍👨🏿*", "*👨🏿‍❤️‍💋‍👨🏻*", "*👨🏿‍❤️‍💋‍👨🏼*", "*👨🏿‍❤️‍💋‍👨🏽*", "*👨🏿‍❤️‍💋‍👨🏾*", "*👨🏿‍❤️‍💋‍👨🏿*", "*👩🏻‍❤️‍💋‍👨🏻*", "*👩🏻‍❤️‍💋‍👨🏼*", "*👩🏻‍❤️‍💋‍👨🏽*", "*👩🏻‍❤️‍💋‍👨🏾*", "*👩🏻‍❤️‍💋‍👨🏿*", "*👩🏻‍❤️‍💋‍👩🏻*", "*👩🏻‍❤️‍💋‍👩🏼*", "*👩🏻‍❤️‍💋‍👩🏽*", "*👩🏻‍❤️‍💋‍👩🏾*", "*👩🏻‍❤️‍💋‍👩🏿*", "*👩🏼‍❤️‍💋‍👨🏻*", "*👩🏼‍❤️‍💋‍👨🏼*", "*👩🏼‍❤️‍💋‍👨🏽*", "*👩🏼‍❤️‍💋‍👨🏾*", "*👩🏼‍❤️‍💋‍👨🏿*", "*👩🏼‍❤️‍💋‍👩🏻*", "*👩🏼‍❤️‍💋‍👩🏼*", "*👩🏼‍❤️‍💋‍👩🏽*", "*👩🏼‍❤️‍💋‍👩🏾*", "*👩🏼‍❤️‍💋‍👩🏿*", "*👩🏽‍❤️‍💋‍👨🏻*", "*👩🏽‍❤️‍💋‍👨🏼*", "*👩🏽‍❤️‍💋‍👨🏽*", "*👩🏽‍❤️‍💋‍👨🏾*", "*👩🏽‍❤️‍💋‍👨🏿*", "*👩🏽‍❤️‍💋‍👩🏻*", "*👩🏽‍❤️‍💋‍👩🏼*", "*👩🏽‍❤️‍💋‍👩🏽*", "*👩🏽‍❤️‍💋‍👩🏾*", "*👩🏽‍❤️‍💋‍👩🏿*", "*👩🏾‍❤️‍💋‍👨🏻*", "*👩🏾‍❤️‍💋‍👨🏼*", "*👩🏾‍❤️‍💋‍👨🏽*", "*👩🏾‍❤️‍💋‍👨🏾*", "*👩🏾‍❤️‍💋‍👨🏿*", "*👩🏾‍❤️‍💋‍👩🏻*", "*👩🏾‍❤️‍💋‍👩🏼*", "*👩🏾‍❤️‍💋‍👩🏽*", "*👩🏾‍❤️‍💋‍👩🏾*", "*👩🏾‍❤️‍💋‍👩🏿*", "*👩🏿‍❤️‍💋‍👨🏻*", "*👩🏿‍❤️‍💋‍👨🏼*", "*👩🏿‍❤️‍💋‍👨🏽*", "*👩🏿‍❤️‍💋‍👨🏾*", "*👩🏿‍❤️‍💋‍👨🏿*", "*👩🏿‍❤️‍💋‍👩🏻*", "*👩🏿‍❤️‍💋‍👩🏼*", "*👩🏿‍❤️‍💋‍👩🏽*", "*👩🏿‍❤️‍💋‍👩🏾*", "*👩🏿‍❤️‍💋‍👩🏿*", "*🧑🏻‍❤️‍💋‍🧑🏼*", "*🧑🏻‍❤️‍💋‍🧑🏽*", "*🧑🏻‍❤️‍💋‍🧑🏾*", "*🧑🏻‍❤️‍💋‍🧑🏿*", "*🧑🏼‍❤️‍💋‍🧑🏻*", "*🧑🏼‍❤️‍💋‍🧑🏽*", "*🧑🏼‍❤️‍💋‍🧑🏾*", "*🧑🏼‍❤️‍💋‍🧑🏿*", "*🧑🏽‍❤️‍💋‍🧑🏻*", "*🧑🏽‍❤️‍💋‍🧑🏼*", "*🧑🏽‍❤️‍💋‍🧑🏾*", "*🧑🏽‍❤️‍💋‍🧑🏿*", "*🧑🏾‍❤️‍💋‍🧑🏻*", "*🧑🏾‍❤️‍💋‍🧑🏼*", "*🧑🏾‍❤️‍💋‍🧑🏽*", "*🧑🏾‍❤️‍💋‍🧑🏿*", "*🧑🏿‍❤️‍💋‍🧑🏻*", "*🧑🏿‍❤️‍💋‍🧑🏼*", "*🧑🏿‍❤️‍💋‍🧑🏽*", "*🧑🏿‍❤️‍💋‍🧑🏾*")))
```

## [HIGH] Potential Defense Evasion Via Right-to-Left Override

Detects the presence of the "u202+E" character, which causes a terminal, browser, or operating system to render text in a right-to-left sequence.
This character is used as an obfuscation and masquerading techniques by adversaries to trick users into opening malicious files.

author: Micah Babinski, @micahbabinski, Swachchhanda Shrawan Poudel (Nextron Systems), Luc Génaux | status: test | rule: `process_creation/proc_creation_win_susp_right_to_left_override.yml` | id: `ad691d92-15f2-4181-9aa4-723c74f9ddc3` | tags: attack.stealth, attack.t1036.002

False positives: Commandlines that contains scriptures such as arabic or hebrew might make use of this character

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_process_image_command_line in ("*\u202e*", "*[U+202E]*", "*‮*")))
```

## [HIGH] Potential LSASS Process Dump Via Procdump

Detects potential credential harvesting attempts through LSASS memory dumps using ProcDump.
This rule identifies suspicious command-line patterns that combine memory dump flags (-ma, -mm, -mp) with LSASS-related process markers.
LSASS (Local Security Authority Subsystem Service) contains sensitive authentication data including plaintext passwords, NTLM hashes, and Kerberos tickets in memory.
Attackers commonly dump LSASS memory to extract credentials for lateral movement and privilege escalation.

author: Florian Roth (Nextron Systems) | status: stable | rule: `process_creation/proc_creation_win_sysinternals_procdump_lsass.yml` | id: `5afee48e-67dd-4e03-a783-f74259dcf998` | tags: attack.stealth, attack.t1036, attack.credential-access, attack.t1003.001

False positives: Unlikely, because no one should dump an lsass process memory; Another tool that uses command line flags similar to ProcDump

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((action_process_image_command_line contains " -ma " or action_process_image_command_line contains " /ma " or action_process_image_command_line contains " –ma " or action_process_image_command_line contains " —ma " or action_process_image_command_line contains " ―ma " or action_process_image_command_line contains " -mm " or action_process_image_command_line contains " /mm " or action_process_image_command_line contains " –mm " or action_process_image_command_line contains " —mm " or action_process_image_command_line contains " ―mm " or action_process_image_command_line contains " -mp " or action_process_image_command_line contains " /mp " or action_process_image_command_line contains " –mp " or action_process_image_command_line contains " —mp " or action_process_image_command_line contains " ―mp ") and (action_process_image_command_line in ("* ls*", "* keyiso*", "* samss*"))))
```

## [HIGH] Potential LethalHTA Technique Execution

Detects potential LethalHTA technique where the "mshta.exe" is spawned by an "svchost.exe" process

author: Markus Neis | status: test | rule: `process_creation/proc_creation_win_mshta_lethalhta_technique.yml` | id: `ed5d72a6-f8f4-479d-ba79-02f6a80d7471` | tags: attack.stealth, attack.t1218.005

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (actor_process_image_path contains "\svchost.exe" and action_process_image_path contains "\mshta.exe"))
```

## [HIGH] Potential MSTSC Shadowing Activity

Detects RDP session hijacking by using MSTSC shadowing

author: Florian Roth (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_mstsc_rdp_hijack_shadowing.yml` | id: `6ba5a05f-b095-4f0a-8654-b825f4f16334` | tags: attack.lateral-movement, attack.t1563.002

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_process_image_command_line contains "noconsentprompt" and action_process_image_command_line contains "shadow:"))
```

## [HIGH] Potential Meterpreter/CobaltStrike Activity

Detects the use of getsystem Meterpreter/Cobalt Strike command by detecting a specific service starting

author: Teymur Kheirkhabarov, Ecco, Florian Roth | status: test | rule: `process_creation/proc_creation_win_hktl_meterpreter_getsystem.yml` | id: `15619216-e993-4721-b590-4c520615a67d` | tags: attack.privilege-escalation, attack.stealth, attack.t1134.001, attack.t1134.002

False positives: Commandlines containing components like cmd accidentally; Jobs and services started with cmd

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (actor_process_image_path contains "\services.exe" and (((action_process_image_command_line contains "/c" and action_process_image_command_line contains "echo" and action_process_image_command_line contains "\pipe\") and (action_process_image_command_line in ("*cmd*", "*%COMSPEC%*"))) or (action_process_image_command_line contains "rundll32" and action_process_image_command_line contains ".dll,a" and action_process_image_command_line contains "/p:")) and (not action_process_image_command_line contains "MpCmdRun")))
```

## [HIGH] Potential Mpclient.DLL Sideloading Via Defender Binaries

Detects potential sideloading of "mpclient.dll" by Windows Defender processes ("MpCmdRun" and "NisSrv") from their non-default directory.

author: Bhabesh Raj | status: test | rule: `process_creation/proc_creation_win_mpcmdrun_dll_sideload_defender.yml` | id: `7002aa10-b8d4-47ae-b5ba-51ab07e228b9` | tags: attack.privilege-escalation, attack.persistence, attack.execution, attack.stealth, attack.t1574.001

False positives: Unlikely

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((action_process_image_path in ("*\MpCmdRun.exe", "*\NisSrv.exe")) and (not (action_process_image_path in ("C:\Program Files (x86)\Windows Defender\*", "C:\Program Files\Microsoft Security Client\*", "C:\Program Files\Windows Defender\*", "C:\ProgramData\Microsoft\Windows Defender\Platform\*", "C:\Windows\WinSxS\*")))))
```

## [HIGH] Potential Persistence Via Logon Scripts - CommandLine

Detects the addition of a new LogonScript to the registry value "UserInitMprLogonScript" for potential persistence

author: Tom Ueltschi (@c_APT_ure) | status: test | rule: `process_creation/proc_creation_win_registry_logon_script.yml` | id: `21d856f9-9281-4ded-9377-51a1a6e2a432` | tags: attack.privilege-escalation, attack.persistence, attack.t1037.001

False positives: Legitimate addition of Logon Scripts via the command line by administrators or third party tools

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and action_process_image_command_line contains "UserInitMprLogonScript")
```

## [HIGH] Potential Persistence Via Powershell Search Order Hijacking - Task

Detects suspicious powershell execution via a schedule task where the command ends with an suspicious flags to hide the powershell instance instead of executeing scripts or commands. This could be a sign of persistence via PowerShell "Get-Variable" technique as seen being used in Colibri Loader

author: pH-T (Nextron Systems), Florian Roth (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_schtasks_powershell_persistence.yml` | id: `b66474aa-bd92-4333-a16c-298155b120df` | tags: attack.privilege-escalation, attack.execution, attack.persistence, attack.t1053.005, attack.t1059.001

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (actor_process_image_path = "C:\WINDOWS\System32\svchost.exe" and (actor_process_command_line contains "-k netsvcs" and actor_process_command_line contains "-s Schedule") and (action_process_image_command_line in ("* -windowstyle hidden", "* -w hidden", "* -ep bypass", "* -noni"))))
```

## [HIGH] Potential PowerShell Execution Policy Tampering - ProcCreation

Detects changes to the PowerShell execution policy registry key in order to bypass signing requirements for script execution from the CommandLine

author: Nasreddine Bencherchali (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_registry_set_unsecure_powershell_policy.yml` | id: `cf2e938e-9a3e-4fe8-a347-411642b28a9f` | tags: attack.defense-impairment

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((action_process_image_command_line in ("*\ShellIds\Microsoft.PowerShell\ExecutionPolicy*", "*\Policies\Microsoft\Windows\PowerShell\ExecutionPolicy*")) and (action_process_image_command_line in ("*Bypass*", "*RemoteSigned*", "*Unrestricted*"))))
```

## [HIGH] Potential PowerShell Obfuscation Via WCHAR/CHAR

Detects suspicious encoded character syntax often used for defense evasion

author: Florian Roth (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_powershell_obfuscation_via_utf8.yml` | id: `e312efd0-35a1-407f-8439-b8d434b438a6` | tags: attack.execution, attack.stealth, attack.t1059.001, attack.t1027

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_process_image_command_line in ("*[char]0x*", "*(WCHAR)0x*")))
```

## [HIGH] Potential Privilege Escalation To LOCAL SYSTEM

Detects unknown program using commandline flags usually used by tools such as PsExec and PAExec to start programs with SYSTEM Privileges

author: Florian Roth (Nextron Systems), Nasreddine Bencherchali (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_sysinternals_susp_psexec_paexec_flags.yml` | id: `207b0396-3689-42d9-8399-4222658efc99` | tags: attack.resource-development, attack.t1587.001

False positives: Weird admins that rename their tools; Software companies that bundle PsExec/PAExec with their software and rename it, so that it is less embarrassing

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((action_process_image_command_line contains " -s cmd" or action_process_image_command_line contains " /s cmd" or action_process_image_command_line contains " –s cmd" or action_process_image_command_line contains " —s cmd" or action_process_image_command_line contains " ―s cmd" or action_process_image_command_line contains " -s -i cmd" or action_process_image_command_line contains " -s /i cmd" or action_process_image_command_line contains " -s –i cmd" or action_process_image_command_line contains " -s —i cmd" or action_process_image_command_line contains " -s ―i cmd" or action_process_image_command_line contains " /s -i cmd" or action_process_image_command_line contains " /s /i cmd" or action_process_image_command_line contains " /s –i cmd" or action_process_image_command_line contains " /s —i cmd" or action_process_image_command_line contains " /s ―i cmd" or action_process_image_command_line contains " –s -i cmd" or action_process_image_command_line contains " –s /i cmd" or action_process_image_command_line contains " –s –i cmd" or action_process_image_command_line contains " –s —i cmd" or action_process_image_command_line contains " –s ―i cmd" or action_process_image_command_line contains " —s -i cmd" or action_process_image_command_line contains " —s /i cmd" or action_process_image_command_line contains " —s –i cmd" or action_process_image_command_line contains " —s —i cmd" or action_process_image_command_line contains " —s ―i cmd" or action_process_image_command_line contains " ―s -i cmd" or action_process_image_command_line contains " ―s /i cmd" or action_process_image_command_line contains " ―s –i cmd" or action_process_image_command_line contains " ―s —i cmd" or action_process_image_command_line contains " ―s ―i cmd" or action_process_image_command_line contains " -i -s cmd" or action_process_image_command_line contains " -i /s cmd" or action_process_image_command_line contains " -i –s cmd" or action_process_image_command_line contains " -i —s cmd" or action_process_image_command_line contains " -i ―s cmd" or action_process_image_command_line contains " /i -s cmd" or action_process_image_command_line contains " /i /s cmd" or action_process_image_command_line contains " /i –s cmd" or action_process_image_command_line contains " /i —s cmd" or action_process_image_command_line contains " /i ―s cmd" or action_process_image_command_line contains " –i -s cmd" or action_process_image_command_line contains " –i /s cmd" or action_process_image_command_line contains " –i –s cmd" or action_process_image_command_line contains " –i —s cmd" or action_process_image_command_line contains " –i ―s cmd" or action_process_image_command_line contains " —i -s cmd" or action_process_image_command_line contains " —i /s cmd" or action_process_image_command_line contains " —i –s cmd" or action_process_image_command_line contains " —i —s cmd" or action_process_image_command_line contains " —i ―s cmd" or action_process_image_command_line contains " ―i -s cmd" or action_process_image_command_line contains " ―i /s cmd" or action_process_image_command_line contains " ―i –s cmd" or action_process_image_command_line contains " ―i —s cmd" or action_process_image_command_line contains " ―i ―s cmd" or action_process_image_command_line contains " -s pwsh" or action_process_image_command_line contains " /s pwsh" or action_process_image_command_line contains " –s pwsh" or action_process_image_command_line contains " —s pwsh" or action_process_image_command_line contains " ―s pwsh" or action_process_image_command_line contains " -s -i pwsh" or action_process_image_command_line contains " -s /i pwsh" or action_process_image_command_line contains " -s –i pwsh" or action_process_image_command_line contains " -s —i pwsh" or action_process_image_command_line contains " -s ―i pwsh" or action_process_image_command_line contains " /s -i pwsh" or action_process_image_command_line contains " /s /i pwsh" or action_process_image_command_line contains " /s –i pwsh" or action_process_image_command_line contains " /s —i pwsh" or action_process_image_command_line contains " /s ―i pwsh" or action_process_image_command_line contains " –s -i pwsh" or action_process_image_command_line contains " –s /i pwsh" or action_process_image_command_line contains " –s –i pwsh" or action_process_image_command_line contains " –s —i pwsh" or action_process_image_command_line contains " –s ―i pwsh" or action_process_image_command_line contains " —s -i pwsh" or action_process_image_command_line contains " —s /i pwsh" or action_process_image_command_line contains " —s –i pwsh" or action_process_image_command_line contains " —s —i pwsh" or action_process_image_command_line contains " —s ―i pwsh" or action_process_image_command_line contains " ―s -i pwsh" or action_process_image_command_line contains " ―s /i pwsh" or action_process_image_command_line contains " ―s –i pwsh" or action_process_image_command_line contains " ―s —i pwsh" or action_process_image_command_line contains " ―s ―i pwsh" or action_process_image_command_line contains " -i -s pwsh" or action_process_image_command_line contains " -i /s pwsh" or action_process_image_command_line contains " -i –s pwsh" or action_process_image_command_line contains " -i —s pwsh" or action_process_image_command_line contains " -i ―s pwsh" or action_process_image_command_line contains " /i -s pwsh" or action_process_image_command_line contains " /i /s pwsh" or action_process_image_command_line contains " /i –s pwsh" or action_process_image_command_line contains " /i —s pwsh" or action_process_image_command_line contains " /i ―s pwsh" or action_process_image_command_line contains " –i -s pwsh" or action_process_image_command_line contains " –i /s pwsh" or action_process_image_command_line contains " –i –s pwsh" or action_process_image_command_line contains " –i —s pwsh" or action_process_image_command_line contains " –i ―s pwsh" or action_process_image_command_line contains " —i -s pwsh" or action_process_image_command_line contains " —i /s pwsh" or action_process_image_command_line contains " —i –s pwsh" or action_process_image_command_line contains " —i —s pwsh" or action_process_image_command_line contains " —i ―s pwsh" or action_process_image_command_line contains " ―i -s pwsh" or action_process_image_command_line contains " ―i /s pwsh" or action_process_image_command_line contains " ―i –s pwsh" or action_process_image_command_line contains " ―i —s pwsh" or action_process_image_command_line contains " ―i ―s pwsh" or action_process_image_command_line contains " -s powershell" or action_process_image_command_line contains " /s powershell" or action_process_image_command_line contains " –s powershell" or action_process_image_command_line contains " —s powershell" or action_process_image_command_line contains " ―s powershell" or action_process_image_command_line contains " -s -i powershell" or action_process_image_command_line contains " -s /i powershell" or action_process_image_command_line contains " -s –i powershell" or action_process_image_command_line contains " -s —i powershell" or action_process_image_command_line contains " -s ―i powershell" or action_process_image_command_line contains " /s -i powershell" or action_process_image_command_line contains " /s /i powershell" or action_process_image_command_line contains " /s –i powershell" or action_process_image_command_line contains " /s —i powershell" or action_process_image_command_line contains " /s ―i powershell" or action_process_image_command_line contains " –s -i powershell" or action_process_image_command_line contains " –s /i powershell" or action_process_image_command_line contains " –s –i powershell" or action_process_image_command_line contains " –s —i powershell" or action_process_image_command_line contains " –s ―i powershell" or action_process_image_command_line contains " —s -i powershell" or action_process_image_command_line contains " —s /i powershell" or action_process_image_command_line contains " —s –i powershell" or action_process_image_command_line contains " —s —i powershell" or action_process_image_command_line contains " —s ―i powershell" or action_process_image_command_line contains " ―s -i powershell" or action_process_image_command_line contains " ―s /i powershell" or action_process_image_command_line contains " ―s –i powershell" or action_process_image_command_line contains " ―s —i powershell" or action_process_image_command_line contains " ―s ―i powershell" or action_process_image_command_line contains " -i -s powershell" or action_process_image_command_line contains " -i /s powershell" or action_process_image_command_line contains " -i –s powershell" or action_process_image_command_line contains " -i —s powershell" or action_process_image_command_line contains " -i ―s powershell" or action_process_image_command_line contains " /i -s powershell" or action_process_image_command_line contains " /i /s powershell" or action_process_image_command_line contains " /i –s powershell" or action_process_image_command_line contains " /i —s powershell" or action_process_image_command_line contains " /i ―s powershell" or action_process_image_command_line contains " –i -s powershell" or action_process_image_command_line contains " –i /s powershell" or action_process_image_command_line contains " –i –s powershell" or action_process_image_command_line contains " –i —s powershell" or action_process_image_command_line contains " –i ―s powershell" or action_process_image_command_line contains " —i -s powershell" or action_process_image_command_line contains " —i /s powershell" or action_process_image_command_line contains " —i –s powershell" or action_process_image_command_line contains " —i —s powershell" or action_process_image_command_line contains " —i ―s powershell" or action_process_image_command_line contains " ―i -s powershell" or action_process_image_command_line contains " ―i /s powershell" or action_process_image_command_line contains " ―i –s powershell" or action_process_image_command_line contains " ―i —s powershell" or action_process_image_command_line contains " ―i ―s powershell") and (not (action_process_image_command_line in ("*paexec*", "*PsExec*", "*accepteula*")))))
```

## [HIGH] Potential Process Injection Via Msra.EXE

Detects potential process injection via Microsoft Remote Asssistance (Msra.exe) by looking at suspicious child processes spawned from the aforementioned process. It has been a target used by many threat actors and used for discovery and persistence tactics

author: Alexander McDonald | status: test | rule: `process_creation/proc_creation_win_msra_process_injection.yml` | id: `744a188b-0415-4792-896f-11ddb0588dbc` | tags: attack.privilege-escalation, attack.stealth, attack.t1055

False positives: Legitimate use of Msra.exe

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (actor_process_image_path contains "\msra.exe" and actor_process_command_line contains "msra.exe" and (action_process_image_path in ("*\arp.exe", "*\cmd.exe", "*\net.exe", "*\netstat.exe", "*\nslookup.exe", "*\route.exe", "*\schtasks.exe", "*\whoami.exe"))))
```

## [HIGH] Potential Provisioning Registry Key Abuse For Binary Proxy Execution

Detects potential abuse of the provisioning registry key for indirect command execution through "Provlaunch.exe".

author: Nasreddine Bencherchali (Nextron Systems), Swachchhanda Shrawan Poudel | status: test | rule: `process_creation/proc_creation_win_registry_provlaunch_provisioning_command.yml` | id: `2a4b3e61-9d22-4e4a-b60f-6e8f0cde6f25` | tags: attack.stealth, attack.t1218

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and action_process_image_command_line contains "SOFTWARE\Microsoft\Provisioning\Commands\")
```

## [HIGH] Potential PsExec Remote Execution

Detects potential psexec command that initiate execution on a remote systems via common commandline flags used by the utility

author: Florian Roth (Nextron Systems), Nasreddine Bencherchali (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_sysinternals_psexec_remote_execution.yml` | id: `ea011323-7045-460b-b2d7-0f7442ea6b38` | tags: attack.resource-development, attack.t1587.001

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((action_process_image_command_line contains "accepteula" and action_process_image_command_line contains " -u " and action_process_image_command_line contains " -p " and action_process_image_command_line contains " \\") and (not (action_process_image_command_line in ("*\\localhost*", "*\\127.*")))))
```

## [HIGH] Potential RDP Tunneling Via Plink

Execution of plink to perform data exfiltration and tunneling

author: Florian Roth (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_plink_susp_tunneling.yml` | id: `f38ce0b9-5e97-4b47-a211-7dc8d8b871da` | tags: attack.command-and-control, attack.t1572

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((action_process_image_path contains "\plink.exe" and action_process_image_command_line contains ":127.0.0.1:3389") or ((action_process_image_path contains "\plink.exe" and action_process_image_command_line contains ":3389") and (action_process_image_command_line in ("* -P 443*", "* -P 22*")))))
```

## [HIGH] Potential RDP Tunneling Via SSH

Execution of ssh.exe to perform data exfiltration and tunneling through RDP

author: Nasreddine Bencherchali (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_ssh_rdp_tunneling.yml` | id: `f7d7ebd5-a016-46e2-9c54-f9932f2d386d` | tags: attack.command-and-control, attack.t1572

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_process_image_path contains "\ssh.exe" and action_process_image_command_line contains ":3389"))
```

## [HIGH] Potential Renamed Rundll32 Execution

Detects when 'DllRegisterServer' is called in the commandline and the image is not rundll32. This could mean that the 'rundll32' utility has been renamed in order to avoid detection

author: Nasreddine Bencherchali (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_renamed_rundll32_dllregisterserver.yml` | id: `2569ed8c-1147-498a-9b8c-2ad3656b10ed` | tags: attack.execution

False positives: Unlikely

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_process_image_command_line contains "DllRegisterServer" and (not action_process_image_path contains "\rundll32.exe")))
```

## [HIGH] Potential SysInternals ProcDump Evasion

Detects uses of the SysInternals ProcDump utility in which ProcDump or its output get renamed, or a dump file is moved or copied to a different name

author: Florian Roth (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_sysinternals_procdump_evasion.yml` | id: `79b06761-465f-4f88-9ef2-150e24d3d737` | tags: attack.stealth, attack.t1036, attack.t1003.001, attack.credential-access

False positives: False positives are expected in cases in which ProcDump just gets copied to a different directory without any renaming

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((action_process_image_command_line in ("*copy procdump*", "*move procdump*")) or ((action_process_image_command_line contains "copy " and action_process_image_command_line contains ".dmp ") and (action_process_image_command_line in ("*2.dmp*", "*lsass*", "*out.dmp*"))) or (action_process_image_command_line in ("*copy lsass.exe_*", "*move lsass.exe_*"))))
```

## [HIGH] Potential Tampering With Security Products Via WMIC

Detects uninstallation or termination of security products using the WMIC utility

author: Florian Roth (Nextron Systems), Nasreddine Bencherchali (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_wmic_uninstall_security_products.yml` | id: `847d5ff3-8a31-4737-a970-aeae8fe21765` | tags: attack.defense-impairment, attack.t1685

False positives: Legitimate administration

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((((action_process_image_command_line contains "wmic" and action_process_image_command_line contains "product " and action_process_image_command_line contains "uninstall") and (action_process_image_command_line contains "-nointeractive" or action_process_image_command_line contains "/nointeractive" or action_process_image_command_line contains "–nointeractive" or action_process_image_command_line contains "—nointeractive" or action_process_image_command_line contains "―nointeractive")) or ((action_process_image_command_line contains "wmic" and action_process_image_command_line contains "caption like ") and (action_process_image_command_line in ("*call delete*", "*call terminate*"))) or (action_process_image_command_line contains "process " and action_process_image_command_line contains "where " and action_process_image_command_line contains "delete")) and (action_process_image_command_line in ("*%carbon%*", "*%cylance%*", "*%endpoint%*", "*%eset%*", "*%malware%*", "*%Sophos%*", "*%symantec%*", "*Antivirus*", "*AVG *", "*Carbon Black*", "*CarbonBlack*", "*Cb Defense Sensor 64-bit*", "*Crowdstrike Sensor*", "*Cylance *", "*Dell Threat Defense*", "*DLP Endpoint*", "*Endpoint Detection*", "*Endpoint Protection*", "*Endpoint Security*", "*Endpoint Sensor*", "*ESET File Security*", "*LogRhythm System Monitor Service*", "*Malwarebytes*", "*McAfee Agent*", "*Microsoft Security Client*", "*Sophos Anti-Virus*", "*Sophos AutoUpdate*", "*Sophos Credential Store*", "*Sophos Management Console*", "*Sophos Management Database*", "*Sophos Management Server*", "*Sophos Remote Management System*", "*Sophos Update Manager*", "*Threat Protection*", "*VirusScan*", "*Webroot SecureAnywhere*", "*Windows Defender*"))))
```

## [HIGH] Potential WinAPI Calls Via CommandLine

Detects the use of WinAPI Functions via the commandline. As seen used by threat actors via the tool winapiexec

author: Nasreddine Bencherchali (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_susp_inline_win_api_access.yml` | id: `ba3f5c1b-6272-4119-9dbd-0bc8d21c2702` | tags: attack.execution, attack.t1106

False positives: Some legitimate action or applications may use these functions. Investigate further to determine the legitimacy of the activity.

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((action_process_image_command_line in ("*AddSecurityPackage*", "*AdjustTokenPrivileges*", "*Advapi32*", "*CloseHandle*", "*CreateProcessWithToken*", "*CreatePseudoConsole*", "*CreateRemoteThread*", "*CreateThread*", "*CreateUserThread*", "*DangerousGetHandle*", "*DuplicateTokenEx*", "*EnumerateSecurityPackages*", "*FreeHGlobal*", "*FreeLibrary*", "*GetDelegateForFunctionPointer*", "*GetLogonSessionData*", "*GetModuleHandle*", "*GetProcAddress*", "*GetProcessHandle*", "*GetTokenInformation*", "*ImpersonateLoggedOnUser*", "*kernel32*", "*LoadLibrary*", "*memcpy*", "*MiniDumpWriteDump*", "*ntdll*", "*OpenDesktop*", "*OpenProcess*", "*OpenProcessToken*", "*OpenThreadToken*", "*OpenWindowStation*", "*PtrToString*", "*QueueUserApc*", "*ReadProcessMemory*", "*RevertToSelf*", "*RtlCreateUserThread*", "*secur32*", "*SetThreadToken*", "*VirtualAlloc*", "*VirtualFree*", "*VirtualProtect*", "*WaitForSingleObject*", "*WriteInt32*", "*WriteProcessMemory*", "*ZeroFreeGlobalAllocUnicode*")) and (not ((action_process_image_path contains "\MpCmdRun.exe" and action_process_image_command_line contains "GetLoadLibraryWAddress32") or (actor_process_image_path contains "\CompatTelRunner.exe" and (action_process_image_command_line in ("*FreeHGlobal*", "*PtrToString*", "*kernel32*", "*CloseHandle*")))))))
```

## [HIGH] Potentially Suspicious ASP.NET Compilation Via AspNetCompiler

Detects execution of "aspnet_compiler.exe" with potentially suspicious paths for compilation.

author: Nasreddine Bencherchali (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_aspnet_compiler_susp_paths.yml` | id: `9f50fe98-fe5c-4a2d-86c7-fad7f63ed622` | tags: attack.execution, attack.stealth, attack.t1127

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((action_process_image_path in ("*:\Windows\Microsoft.NET\Framework\*", "*:\Windows\Microsoft.NET\Framework64\*", "*:\Windows\Microsoft.NET\FrameworkArm\*", "*:\Windows\Microsoft.NET\FrameworkArm64\*")) and action_process_image_path contains "\aspnet_compiler.exe" and (action_process_image_command_line in ("*\Users\Public\*", "*\AppData\Local\Temp\*", "*\AppData\Local\Roaming\*", "*:\Temp\*", "*:\Windows\Temp\*", "*:\Windows\System32\Tasks\*", "*:\Windows\Tasks\*"))))
```

## [HIGH] Potentially Suspicious Call To Win32_NTEventlogFile Class

Detects usage of the WMI class "Win32_NTEventlogFile" in a potentially suspicious way (delete, backup, change permissions, etc.) from a PowerShell script

author: Nasreddine Bencherchali (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_susp_nteventlogfile_usage.yml` | id: `caf201a9-c2ce-4a26-9c3a-2b9525413711` | tags: attack.defense-impairment

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_process_image_command_line contains "Win32_NTEventlogFile" and (action_process_image_command_line in ("*.BackupEventlog(*", "*.ChangeSecurityPermissions(*", "*.ChangeSecurityPermissionsEx(*", "*.ClearEventLog(*", "*.Delete(*", "*.DeleteEx(*", "*.Rename(*", "*.TakeOwnerShip(*", "*.TakeOwnerShipEx(*"))))
```

## [HIGH] Potentially Suspicious Child Process Of Regsvr32

Detects potentially suspicious child processes of "regsvr32.exe".

author: elhoim, Florian Roth (Nextron Systems), Nasreddine Bencherchali (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_regsvr32_susp_child_process.yml` | id: `6f0947a4-1c5e-4e0d-8ac7-53159b8f23ca` | tags: attack.stealth, attack.t1218.010

False positives: Unlikely, but can rarely occur. Apply additional filters accordingly.

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((actor_process_image_path contains "\regsvr32.exe" and (action_process_image_path in ("*\calc.exe", "*\cscript.exe", "*\explorer.exe", "*\mshta.exe", "*\net.exe", "*\net1.exe", "*\nltest.exe", "*\notepad.exe", "*\powershell.exe", "*\pwsh.exe", "*\reg.exe", "*\schtasks.exe", "*\werfault.exe", "*\wscript.exe"))) and (not (action_process_image_path contains "\werfault.exe" and action_process_image_command_line contains " -u -p "))))
```

## [HIGH] Potentially Suspicious Event Viewer Child Process

Detects uncommon or suspicious child processes of "eventvwr.exe" which might indicate a UAC bypass attempt

author: Florian Roth (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_eventvwr_susp_child_process.yml` | id: `be344333-921d-4c4d-8bb8-e584cf584780` | tags: attack.privilege-escalation, attack.t1548.002

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (actor_process_image_path contains "\eventvwr.exe" and (not (action_process_image_path in ("*:\Windows\System32\mmc.exe", "*:\Windows\System32\WerFault.exe", "*:\Windows\SysWOW64\WerFault.exe")))))
```

## [HIGH] Potentially Suspicious Execution From Parent Process In Public Folder

Detects a potentially suspicious execution of a parent process located in the "\Users\Public" folder executing a child process containing references to shell or scripting binaries and commandlines.

author: Florian Roth (Nextron Systems), Nasreddine Bencherchali (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_susp_execution_from_public_folder_as_parent.yml` | id: `69bd9b97-2be2-41b6-9816-fb08757a4d1a` | tags: attack.execution, attack.stealth, attack.t1564, attack.t1059

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (actor_process_image_path contains ":\Users\Public\" and ((action_process_image_path in ("*\bitsadmin.exe", "*\certutil.exe", "*\cmd.exe", "*\cscript.exe", "*\mshta.exe", "*\powershell.exe", "*\pwsh.exe", "*\regsvr32.exe", "*\rundll32.exe", "*\wscript.exe")) or (action_process_image_command_line in ("*bitsadmin*", "*certutil*", "*cscript*", "*mshta*", "*powershell*", "*regsvr32*", "*rundll32*", "*wscript*")))))
```

## [HIGH] PowerShell Base64 Encoded FromBase64String Cmdlet

Detects usage of a base64 encoded "FromBase64String" cmdlet in a process command line

author: Florian Roth (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_powershell_base64_frombase64string.yml` | id: `fdb62a13-9a81-4e5c-a38f-ea93a16f6d7c` | tags: attack.stealth, attack.t1140, attack.execution, attack.t1059.001

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_process_image_command_line contains "OjpGcm9tQmFzZTY0U3RyaW5n" or action_process_image_command_line contains "o6RnJvbUJhc2U2NFN0cmluZ" or action_process_image_command_line contains "6OkZyb21CYXNlNjRTdHJpbm" or (action_process_image_command_line in ("*OgA6AEYAcgBvAG0AQgBhAHMAZQA2ADQAUwB0AHIAaQBuAGcA*", "*oAOgBGAHIAbwBtAEIAYQBzAGUANgA0AFMAdAByAGkAbgBnA*", "*6ADoARgByAG8AbQBCAGEAcwBlADYANABTAHQAcgBpAG4AZw*"))))
```

## [HIGH] PowerShell Base64 Encoded IEX Cmdlet

Detects usage of a base64 encoded "IEX" cmdlet in a process command line

author: Florian Roth (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_powershell_base64_iex.yml` | id: `88f680b8-070e-402c-ae11-d2914f2257f1` | tags: attack.execution, attack.t1059.001

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((action_process_image_command_line contains "SUVYIChb" or action_process_image_command_line contains "lFWCAoW" or action_process_image_command_line contains "JRVggKF" or action_process_image_command_line contains "aWV4IChb" or action_process_image_command_line contains "lleCAoW" or action_process_image_command_line contains "pZXggKF" or action_process_image_command_line contains "aWV4IChOZX" or action_process_image_command_line contains "lleCAoTmV3" or action_process_image_command_line contains "pZXggKE5ld" or action_process_image_command_line contains "SUVYIChOZX" or action_process_image_command_line contains "lFWCAoTmV3" or action_process_image_command_line contains "JRVggKE5ld" or action_process_image_command_line contains "SUVYKF" or action_process_image_command_line contains "lFWChb" or action_process_image_command_line contains "JRVgoW" or action_process_image_command_line contains "aWV4KF" or action_process_image_command_line contains "lleChb" or action_process_image_command_line contains "pZXgoW" or action_process_image_command_line contains "aWV4KE5ld" or action_process_image_command_line contains "lleChOZX" or action_process_image_command_line contains "pZXgoTmV3" or action_process_image_command_line contains "SUVYKE5ld" or action_process_image_command_line contains "lFWChOZX" or action_process_image_command_line contains "JRVgoTmV3" or action_process_image_command_line contains "SUVYKCgn" or action_process_image_command_line contains "lFWCgoJ" or action_process_image_command_line contains "JRVgoKC" or action_process_image_command_line contains "aWV4KCgn" or action_process_image_command_line contains "lleCgoJ" or action_process_image_command_line contains "pZXgoKC") or (action_process_image_command_line in ("*SQBFAFgAIAAoAFsA*", "*kARQBYACAAKABbA*", "*JAEUAWAAgACgAWw*", "*aQBlAHgAIAAoAFsA*", "*kAZQB4ACAAKABbA*", "*pAGUAeAAgACgAWw*", "*aQBlAHgAIAAoAE4AZQB3A*", "*kAZQB4ACAAKABOAGUAdw*", "*pAGUAeAAgACgATgBlAHcA*", "*SQBFAFgAIAAoAE4AZQB3A*", "*kARQBYACAAKABOAGUAdw*", "*JAEUAWAAgACgATgBlAHcA*"))))
```

## [HIGH] PowerShell Base64 Encoded Reflective Assembly Load

Detects base64 encoded .NET reflective loading of Assembly

author: Christian Burkard (Nextron Systems), pH-T (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_powershell_base64_reflection_assembly_load.yml` | id: `62b7ccc9-23b4-471e-aa15-6da3663c4d59` | tags: attack.execution, attack.stealth, attack.t1059.001, attack.t1027, attack.t1620

False positives: Unlikely

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_process_image_command_line in ("*WwBSAGUAZgBsAGUAYwB0AGkAbwBuAC4AQQBzAHMAZQBtAGIAbAB5AF0AOgA6AEwAbwBhAGQAKA*", "*sAUgBlAGYAbABlAGMAdABpAG8AbgAuAEEAcwBzAGUAbQBiAGwAeQBdADoAOgBMAG8AYQBkACgA*", "*bAFIAZQBmAGwAZQBjAHQAaQBvAG4ALgBBAHMAcwBlAG0AYgBsAHkAXQA6ADoATABvAGEAZAAoA*", "*AFsAcgBlAGYAbABlAGMAdABpAG8AbgAuAGEAcwBzAGUAbQBiAGwAeQBdADoAOgAoACIATABvAGEAZAAiAC*", "*BbAHIAZQBmAGwAZQBjAHQAaQBvAG4ALgBhAHMAcwBlAG0AYgBsAHkAXQA6ADoAKAAiAEwAbwBhAGQAIgAp*", "*AWwByAGUAZgBsAGUAYwB0AGkAbwBuAC4AYQBzAHMAZQBtAGIAbAB5AF0AOgA6ACgAIgBMAG8AYQBkACIAK*", "*WwBSAGUAZgBsAGUAYwB0AGkAbwBuAC4AQQBzAHMAZQBtAGIAbAB5AF0AOgA6ACgAIgBMAG8AYQBkACIAKQ*", "*sAUgBlAGYAbABlAGMAdABpAG8AbgAuAEEAcwBzAGUAbQBiAGwAeQBdADoAOgAoACIATABvAGEAZAAiACkA*", "*bAFIAZQBmAGwAZQBjAHQAaQBvAG4ALgBBAHMAcwBlAG0AYgBsAHkAXQA6ADoAKAAiAEwAbwBhAGQAIgApA*", "*WwByAGUAZgBsAGUAYwB0AGkAbwBuAC4AYQBzAHMAZQBtAGIAbAB5AF0AOgA6AEwAbwBhAGQAKA*", "*sAcgBlAGYAbABlAGMAdABpAG8AbgAuAGEAcwBzAGUAbQBiAGwAeQBdADoAOgBMAG8AYQBkACgA*", "*bAHIAZQBmAGwAZQBjAHQAaQBvAG4ALgBhAHMAcwBlAG0AYgBsAHkAXQA6ADoATABvAGEAZAAoA*")))
```

## [HIGH] PowerShell Download and Execution Cradles

Detects PowerShell download and execution cradles.

author: Florian Roth (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_powershell_download_iex.yml` | id: `85b0b087-eddf-4a2b-b033-d771fa2b9775` | tags: attack.execution, attack.t1059

False positives: Some PowerShell installers were seen using similar combinations. Apply filters accordingly

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((action_process_image_command_line in ("*.DownloadString(*", "*.DownloadFile(*", "*Invoke-WebRequest *", "*iwr *", "*Invoke-RestMethod *", "*irm *")) and (action_process_image_command_line in ("*;iex $*", "*| IEX*", "*|IEX *", "*I`E`X*", "*I`EX*", "*IE`X*", "*iex *", "*IEX (*", "*IEX(*", "*Invoke-Expression*"))))
```

## [HIGH] PowerShell Get-Process LSASS

Detects a "Get-Process" cmdlet and it's aliases on lsass process, which is in almost all cases a sign of malicious activity

author: Florian Roth (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_powershell_getprocess_lsass.yml` | id: `b2815d0d-7481-4bf0-9b6c-a4c48a94b349` | tags: attack.credential-access, attack.t1552.004

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_process_image_command_line in ("*Get-Process lsas*", "*ps lsas*", "*gps lsas*")))
```

## [HIGH] PowerShell SAM Copy

Detects suspicious PowerShell scripts accessing SAM hives

author: Florian Roth (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_powershell_sam_access.yml` | id: `1af57a4b-460a-4738-9034-db68b880c665` | tags: attack.credential-access, attack.t1003.002

False positives: Some rare backup scenarios; PowerShell scripts fixing HiveNightmare / SeriousSAM ACLs

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((action_process_image_command_line contains "\HarddiskVolumeShadowCopy" and action_process_image_command_line contains "System32\config\sam") and (action_process_image_command_line in ("*Copy-Item*", "*cp $_.*", "*cpi $_.*", "*copy $_.*", "*.File]::Copy(*"))))
```

## [HIGH] Powershell Base64 Encoded MpPreference Cmdlet

Detects base64 encoded "MpPreference" PowerShell cmdlet code that tries to modifies or tamper with Windows Defender AV

author: Florian Roth (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_powershell_base64_mppreference.yml` | id: `c6fb44c6-71f5-49e6-9462-1425d328aee3` | tags: attack.defense-impairment, attack.t1685

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((action_process_image_command_line contains "QWRkLU1wUHJlZmVyZW5jZS" or action_process_image_command_line contains "FkZC1NcFByZWZlcmVuY2Ug" or action_process_image_command_line contains "BZGQtTXBQcmVmZXJlbmNlI" or action_process_image_command_line contains "U2V0LU1wUHJlZmVyZW5jZS" or action_process_image_command_line contains "NldC1NcFByZWZlcmVuY2Ug" or action_process_image_command_line contains "TZXQtTXBQcmVmZXJlbmNlI" or action_process_image_command_line contains "YWRkLW1wcHJlZmVyZW5jZS" or action_process_image_command_line contains "FkZC1tcHByZWZlcmVuY2Ug" or action_process_image_command_line contains "hZGQtbXBwcmVmZXJlbmNlI" or action_process_image_command_line contains "c2V0LW1wcHJlZmVyZW5jZS" or action_process_image_command_line contains "NldC1tcHByZWZlcmVuY2Ug" or action_process_image_command_line contains "zZXQtbXBwcmVmZXJlbmNlI") or (action_process_image_command_line in ("*QQBkAGQALQBNAHAAUAByAGUAZgBlAHIAZQBuAGMAZQAgA*", "*EAZABkAC0ATQBwAFAAcgBlAGYAZQByAGUAbgBjAGUAIA*", "*BAGQAZAAtAE0AcABQAHIAZQBmAGUAcgBlAG4AYwBlACAA*", "*UwBlAHQALQBNAHAAUAByAGUAZgBlAHIAZQBuAGMAZQAgA*", "*MAZQB0AC0ATQBwAFAAcgBlAGYAZQByAGUAbgBjAGUAIA*", "*TAGUAdAAtAE0AcABQAHIAZQBmAGUAcgBlAG4AYwBlACAA*", "*YQBkAGQALQBtAHAAcAByAGUAZgBlAHIAZQBuAGMAZQAgA*", "*EAZABkAC0AbQBwAHAAcgBlAGYAZQByAGUAbgBjAGUAIA*", "*hAGQAZAAtAG0AcABwAHIAZQBmAGUAcgBlAG4AYwBlACAA*", "*cwBlAHQALQBtAHAAcAByAGUAZgBlAHIAZQBuAGMAZQAgA*", "*MAZQB0AC0AbQBwAHAAcgBlAGYAZQByAGUAbgBjAGUAIA*", "*zAGUAdAAtAG0AcABwAHIAZQBmAGUAcgBlAG4AYwBlACAA*"))))
```

## [HIGH] Powershell Defender Disable Scan Feature

Detects requests to disable Microsoft Defender features using PowerShell commands

author: Florian Roth (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_powershell_defender_disable_feature.yml` | id: `1ec65a5f-9473-4f12-97da-622044d6df21` | tags: attack.defense-impairment, attack.t1685

False positives: Possible administrative activity; Other Cmdlets that may use the same parameters

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (((action_process_image_command_line in ("*Add-MpPreference *", "*Set-MpPreference *")) and (action_process_image_command_line in ("*DisableArchiveScanning *", "*DisableRealtimeMonitoring *", "*DisableIOAVProtection *", "*DisableBehaviorMonitoring *", "*DisableBlockAtFirstSeen *", "*DisableCatchupFullScan *", "*DisableCatchupQuickScan *")) and (action_process_image_command_line in ("*$true*", "* 1 *"))) or ((action_process_image_command_line contains "ZGlzYWJsZWFyY2hpdmVzY2FubmluZy" or action_process_image_command_line contains "Rpc2FibGVhcmNoaXZlc2Nhbm5pbmcg" or action_process_image_command_line contains "kaXNhYmxlYXJjaGl2ZXNjYW5uaW5nI" or action_process_image_command_line contains "RGlzYWJsZUFyY2hpdmVTY2FubmluZy" or action_process_image_command_line contains "Rpc2FibGVBcmNoaXZlU2Nhbm5pbmcg" or action_process_image_command_line contains "EaXNhYmxlQXJjaGl2ZVNjYW5uaW5nI" or action_process_image_command_line contains "ZGlzYWJsZWJlaGF2aW9ybW9uaXRvcmluZy" or action_process_image_command_line contains "Rpc2FibGViZWhhdmlvcm1vbml0b3Jpbmcg" or action_process_image_command_line contains "kaXNhYmxlYmVoYXZpb3Jtb25pdG9yaW5nI" or action_process_image_command_line contains "RGlzYWJsZUJlaGF2aW9yTW9uaXRvcmluZy" or action_process_image_command_line contains "Rpc2FibGVCZWhhdmlvck1vbml0b3Jpbmcg" or action_process_image_command_line contains "EaXNhYmxlQmVoYXZpb3JNb25pdG9yaW5nI" or action_process_image_command_line contains "ZGlzYWJsZWJsb2NrYXRmaXJzdHNlZW4g" or action_process_image_command_line contains "Rpc2FibGVibG9ja2F0Zmlyc3RzZWVuI" or action_process_image_command_line contains "kaXNhYmxlYmxvY2thdGZpcnN0c2Vlbi" or action_process_image_command_line contains "RGlzYWJsZUJsb2NrQXRGaXJzdFNlZW4g" or action_process_image_command_line contains "Rpc2FibGVCbG9ja0F0Rmlyc3RTZWVuI" or action_process_image_command_line contains "EaXNhYmxlQmxvY2tBdEZpcnN0U2Vlbi" or action_process_image_command_line contains "ZGlzYWJsZWNhdGNodXBmdWxsc2Nhbi" or action_process_image_command_line contains "Rpc2FibGVjYXRjaHVwZnVsbHNjYW4g" or action_process_image_command_line contains "kaXNhYmxlY2F0Y2h1cGZ1bGxzY2FuI" or action_process_image_command_line contains "RGlzYWJsZUNhdGNodXBGdWxsU2Nhbi" or action_process_image_command_line contains "Rpc2FibGVDYXRjaHVwRnVsbFNjYW4g" or action_process_image_command_line contains "EaXNhYmxlQ2F0Y2h1cEZ1bGxTY2FuI" or action_process_image_command_line contains "ZGlzYWJsZWNhdGNodXBxdWlja3NjYW4g" or action_process_image_command_line contains "Rpc2FibGVjYXRjaHVwcXVpY2tzY2FuI" or action_process_image_command_line contains "kaXNhYmxlY2F0Y2h1cHF1aWNrc2Nhbi" or action_process_image_command_line contains "RGlzYWJsZUNhdGNodXBRdWlja1NjYW4g" or action_process_image_command_line contains "Rpc2FibGVDYXRjaHVwUXVpY2tTY2FuI" or action_process_image_command_line contains "EaXNhYmxlQ2F0Y2h1cFF1aWNrU2Nhbi" or action_process_image_command_line contains "ZGlzYWJsZWlvYXZwcm90ZWN0aW9uI" or action_process_image_command_line contains "Rpc2FibGVpb2F2cHJvdGVjdGlvbi" or action_process_image_command_line contains "kaXNhYmxlaW9hdnByb3RlY3Rpb24g" or action_process_image_command_line contains "RGlzYWJsZUlPQVZQcm90ZWN0aW9uI" or action_process_image_command_line contains "Rpc2FibGVJT0FWUHJvdGVjdGlvbi" or action_process_image_command_line contains "EaXNhYmxlSU9BVlByb3RlY3Rpb24g" or action_process_image_command_line contains "ZGlzYWJsZXJlYWx0aW1lbW9uaXRvcmluZy" or action_process_image_command_line contains "Rpc2FibGVyZWFsdGltZW1vbml0b3Jpbmcg" or action_process_image_command_line contains "kaXNhYmxlcmVhbHRpbWVtb25pdG9yaW5nI" or action_process_image_command_line contains "RGlzYWJsZVJlYWx0aW1lTW9uaXRvcmluZy" or action_process_image_command_line contains "Rpc2FibGVSZWFsdGltZU1vbml0b3Jpbmcg" or action_process_image_command_line contains "EaXNhYmxlUmVhbHRpbWVNb25pdG9yaW5nI") or (action_process_image_command_line in ("*RABpAHMAYQBiAGwAZQBSAGUAYQBsAHQAaQBtAGUATQBvAG4AaQB0AG8AcgBpAG4AZwAgA*", "*QAaQBzAGEAYgBsAGUAUgBlAGEAbAB0AGkAbQBlAE0AbwBuAGkAdABvAHIAaQBuAGcAIA*", "*EAGkAcwBhAGIAbABlAFIAZQBhAGwAdABpAG0AZQBNAG8AbgBpAHQAbwByAGkAbgBnACAA*", "*RABpAHMAYQBiAGwAZQBJAE8AQQBWAFAAcgBvAHQAZQBjAHQAaQBvAG4AIA*", "*QAaQBzAGEAYgBsAGUASQBPAEEAVgBQAHIAbwB0AGUAYwB0AGkAbwBuACAA*", "*EAGkAcwBhAGIAbABlAEkATwBBAFYAUAByAG8AdABlAGMAdABpAG8AbgAgA*", "*RABpAHMAYQBiAGwAZQBCAGUAaABhAHYAaQBvAHIATQBvAG4AaQB0AG8AcgBpAG4AZwAgA*", "*QAaQBzAGEAYgBsAGUAQgBlAGgAYQB2AGkAbwByAE0AbwBuAGkAdABvAHIAaQBuAGcAIA*", "*EAGkAcwBhAGIAbABlAEIAZQBoAGEAdgBpAG8AcgBNAG8AbgBpAHQAbwByAGkAbgBnACAA*", "*RABpAHMAYQBiAGwAZQBCAGwAbwBjAGsAQQB0AEYAaQByAHMAdABTAGUAZQBuACAA*", "*QAaQBzAGEAYgBsAGUAQgBsAG8AYwBrAEEAdABGAGkAcgBzAHQAUwBlAGUAbgAgA*", "*EAGkAcwBhAGIAbABlAEIAbABvAGMAawBBAHQARgBpAHIAcwB0AFMAZQBlAG4AIA*", "*ZABpAHMAYQBiAGwAZQByAGUAYQBsAHQAaQBtAGUAbQBvAG4AaQB0AG8AcgBpAG4AZwAgA*", "*QAaQBzAGEAYgBsAGUAcgBlAGEAbAB0AGkAbQBlAG0AbwBuAGkAdABvAHIAaQBuAGcAIA*", "*kAGkAcwBhAGIAbABlAHIAZQBhAGwAdABpAG0AZQBtAG8AbgBpAHQAbwByAGkAbgBnACAA*", "*ZABpAHMAYQBiAGwAZQBpAG8AYQB2AHAAcgBvAHQAZQBjAHQAaQBvAG4AIA*", "*QAaQBzAGEAYgBsAGUAaQBvAGEAdgBwAHIAbwB0AGUAYwB0AGkAbwBuACAA*", "*kAGkAcwBhAGIAbABlAGkAbwBhAHYAcAByAG8AdABlAGMAdABpAG8AbgAgA*", "*ZABpAHMAYQBiAGwAZQBiAGUAaABhAHYAaQBvAHIAbQBvAG4AaQB0AG8AcgBpAG4AZwAgA*", "*QAaQBzAGEAYgBsAGUAYgBlAGgAYQB2AGkAbwByAG0AbwBuAGkAdABvAHIAaQBuAGcAIA*", "*kAGkAcwBhAGIAbABlAGIAZQBoAGEAdgBpAG8AcgBtAG8AbgBpAHQAbwByAGkAbgBnACAA*", "*ZABpAHMAYQBiAGwAZQBiAGwAbwBjAGsAYQB0AGYAaQByAHMAdABzAGUAZQBuACAA*", "*QAaQBzAGEAYgBsAGUAYgBsAG8AYwBrAGEAdABmAGkAcgBzAHQAcwBlAGUAbgAgA*", "*kAGkAcwBhAGIAbABlAGIAbABvAGMAawBhAHQAZgBpAHIAcwB0AHMAZQBlAG4AIA*", "*RABpAHMAYQBiAGwAZQBDAGEAdABjAGgAdQBwAEYAdQBsAGwAUwBjAGEAbgA*", "*RABpAHMAYQBiAGwAZQBDAGEAdABjAGgAdQBwAFEAdQBpAGMAawBTAGMAYQBuAA*", "*RABpAHMAYQBiAGwAZQBBAHIAYwBoAGkAdgBlAFMAYwBhAG4AbgBpAG4AZwA*")))))
```

## [HIGH] Powershell Token Obfuscation - Process Creation

Detects TOKEN OBFUSCATION technique from Invoke-Obfuscation

author: frack113 | status: test | rule: `process_creation/proc_creation_win_powershell_token_obfuscation.yml` | id: `deb9b646-a508-44ee-b7c9-d8965921c6b6` | tags: attack.stealth, attack.t1027.009

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((action_process_image_command_line ~= "\w+`(?:\w+|-|.)`[\w+|\s]" or action_process_image_command_line ~= ""(?:\{\d\})+"\s*-f" or action_process_image_command_line ~= "(?i)\$\{`?e`?n`?v`?:`?p`?a`?t`?h`?\}") and (not action_process_image_command_line contains "${env:path}")))
```

## [HIGH] PrintBrm ZIP Creation of Extraction

Detects the execution of the LOLBIN PrintBrm.exe, which can be used to create or extract ZIP files. PrintBrm.exe should not be run on a normal workstation.

author: frack113 | status: test | rule: `process_creation/proc_creation_win_lolbin_printbrm.yml` | id: `cafeeba3-01da-4ab4-b6c4-a31b1d9730c7` | tags: attack.command-and-control, attack.stealth, attack.t1105, attack.t1564.004

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_process_image_path contains "\PrintBrm.exe" and (action_process_image_command_line contains " -f" and action_process_image_command_line contains ".zip")))
```

## [HIGH] Process Execution From A Potentially Suspicious Folder

Detects a potentially suspicious execution from an uncommon folder.

author: Florian Roth (Nextron Systems), Tim Shelton | status: test | rule: `process_creation/proc_creation_win_susp_execution_path.yml` | id: `3dfd06d2-eaf4-4532-9555-68aca59f57c4` | tags: attack.stealth, attack.t1036

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((action_process_image_path in ("*:\Perflogs\*", "*:\Users\All Users\*", "*:\Users\Default\*", "*:\Users\NetworkService\*", "*:\Windows\addins\*", "*:\Windows\debug\*", "*:\Windows\Fonts\*", "*:\Windows\Help\*", "*:\Windows\IME\*", "*:\Windows\Media\*", "*:\Windows\repair\*", "*:\Windows\security\*", "*:\Windows\System32\Tasks\*", "*:\Windows\Tasks\*", "*$Recycle.bin*", "*\config\systemprofile\*", "*\Intel\Logs\*", "*\RSA\MachineKeys\*")) and (not (action_process_image_path contains "C:\Users\Public\IBM\ClientSolutions\Start_Programs\" or (action_process_image_path contains "C:\Windows\SysWOW64\config\systemprofile\Citrix\UpdaterBinaries\" and action_process_image_path contains "\CitrixReceiverUpdater.exe")))))
```

## [HIGH] PsExec Service Child Process Execution as LOCAL SYSTEM

Detects suspicious launch of the PSEXESVC service on this system and a sub process run as LOCAL_SYSTEM (-s), which means that someone remotely started a command on this system running it with highest privileges and not only the privileges of the login user account (e.g. the administrator account)

author: Florian Roth (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_sysinternals_psexesvc_as_system.yml` | id: `7c0dcd3d-acf8-4f71-9570-f448b0034f94` | tags: attack.execution

False positives: Users that debug Microsoft Intune issues using the commands mentioned in the official documentation; see https://learn.microsoft.com/en-us/mem/intune/apps/intune-management-extension

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (actor_process_image_path = "C:\Windows\PSEXESVC.exe" and (action_process_username in ("*AUTHORI*", "*AUTORI*"))))
```

## [HIGH] PsExec/PAExec Escalation to LOCAL SYSTEM

Detects suspicious commandline flags used by PsExec and PAExec to escalate a command line to LOCAL_SYSTEM rights

author: Florian Roth (Nextron Systems), Nasreddine Bencherchali (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_sysinternals_psexec_paexec_escalate_system.yml` | id: `8834e2f7-6b4b-4f09-8906-d2276470ee23` | tags: attack.resource-development, attack.t1587.001

False positives: Admins that use PsExec or PAExec to escalate to the SYSTEM account for maintenance purposes (rare); Users that debug Microsoft Intune issues using the commands mentioned in the official documentation; see https://learn.microsoft.com/en-us/mem/intune/apps/intune-management-extension

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((action_process_image_command_line contains " -s cmd" or action_process_image_command_line contains " /s cmd" or action_process_image_command_line contains " –s cmd" or action_process_image_command_line contains " —s cmd" or action_process_image_command_line contains " ―s cmd" or action_process_image_command_line contains " -s -i cmd" or action_process_image_command_line contains " -s /i cmd" or action_process_image_command_line contains " -s –i cmd" or action_process_image_command_line contains " -s —i cmd" or action_process_image_command_line contains " -s ―i cmd" or action_process_image_command_line contains " /s -i cmd" or action_process_image_command_line contains " /s /i cmd" or action_process_image_command_line contains " /s –i cmd" or action_process_image_command_line contains " /s —i cmd" or action_process_image_command_line contains " /s ―i cmd" or action_process_image_command_line contains " –s -i cmd" or action_process_image_command_line contains " –s /i cmd" or action_process_image_command_line contains " –s –i cmd" or action_process_image_command_line contains " –s —i cmd" or action_process_image_command_line contains " –s ―i cmd" or action_process_image_command_line contains " —s -i cmd" or action_process_image_command_line contains " —s /i cmd" or action_process_image_command_line contains " —s –i cmd" or action_process_image_command_line contains " —s —i cmd" or action_process_image_command_line contains " —s ―i cmd" or action_process_image_command_line contains " ―s -i cmd" or action_process_image_command_line contains " ―s /i cmd" or action_process_image_command_line contains " ―s –i cmd" or action_process_image_command_line contains " ―s —i cmd" or action_process_image_command_line contains " ―s ―i cmd" or action_process_image_command_line contains " -i -s cmd" or action_process_image_command_line contains " -i /s cmd" or action_process_image_command_line contains " -i –s cmd" or action_process_image_command_line contains " -i —s cmd" or action_process_image_command_line contains " -i ―s cmd" or action_process_image_command_line contains " /i -s cmd" or action_process_image_command_line contains " /i /s cmd" or action_process_image_command_line contains " /i –s cmd" or action_process_image_command_line contains " /i —s cmd" or action_process_image_command_line contains " /i ―s cmd" or action_process_image_command_line contains " –i -s cmd" or action_process_image_command_line contains " –i /s cmd" or action_process_image_command_line contains " –i –s cmd" or action_process_image_command_line contains " –i —s cmd" or action_process_image_command_line contains " –i ―s cmd" or action_process_image_command_line contains " —i -s cmd" or action_process_image_command_line contains " —i /s cmd" or action_process_image_command_line contains " —i –s cmd" or action_process_image_command_line contains " —i —s cmd" or action_process_image_command_line contains " —i ―s cmd" or action_process_image_command_line contains " ―i -s cmd" or action_process_image_command_line contains " ―i /s cmd" or action_process_image_command_line contains " ―i –s cmd" or action_process_image_command_line contains " ―i —s cmd" or action_process_image_command_line contains " ―i ―s cmd" or action_process_image_command_line contains " -s pwsh" or action_process_image_command_line contains " /s pwsh" or action_process_image_command_line contains " –s pwsh" or action_process_image_command_line contains " —s pwsh" or action_process_image_command_line contains " ―s pwsh" or action_process_image_command_line contains " -s -i pwsh" or action_process_image_command_line contains " -s /i pwsh" or action_process_image_command_line contains " -s –i pwsh" or action_process_image_command_line contains " -s —i pwsh" or action_process_image_command_line contains " -s ―i pwsh" or action_process_image_command_line contains " /s -i pwsh" or action_process_image_command_line contains " /s /i pwsh" or action_process_image_command_line contains " /s –i pwsh" or action_process_image_command_line contains " /s —i pwsh" or action_process_image_command_line contains " /s ―i pwsh" or action_process_image_command_line contains " –s -i pwsh" or action_process_image_command_line contains " –s /i pwsh" or action_process_image_command_line contains " –s –i pwsh" or action_process_image_command_line contains " –s —i pwsh" or action_process_image_command_line contains " –s ―i pwsh" or action_process_image_command_line contains " —s -i pwsh" or action_process_image_command_line contains " —s /i pwsh" or action_process_image_command_line contains " —s –i pwsh" or action_process_image_command_line contains " —s —i pwsh" or action_process_image_command_line contains " —s ―i pwsh" or action_process_image_command_line contains " ―s -i pwsh" or action_process_image_command_line contains " ―s /i pwsh" or action_process_image_command_line contains " ―s –i pwsh" or action_process_image_command_line contains " ―s —i pwsh" or action_process_image_command_line contains " ―s ―i pwsh" or action_process_image_command_line contains " -i -s pwsh" or action_process_image_command_line contains " -i /s pwsh" or action_process_image_command_line contains " -i –s pwsh" or action_process_image_command_line contains " -i —s pwsh" or action_process_image_command_line contains " -i ―s pwsh" or action_process_image_command_line contains " /i -s pwsh" or action_process_image_command_line contains " /i /s pwsh" or action_process_image_command_line contains " /i –s pwsh" or action_process_image_command_line contains " /i —s pwsh" or action_process_image_command_line contains " /i ―s pwsh" or action_process_image_command_line contains " –i -s pwsh" or action_process_image_command_line contains " –i /s pwsh" or action_process_image_command_line contains " –i –s pwsh" or action_process_image_command_line contains " –i —s pwsh" or action_process_image_command_line contains " –i ―s pwsh" or action_process_image_command_line contains " —i -s pwsh" or action_process_image_command_line contains " —i /s pwsh" or action_process_image_command_line contains " —i –s pwsh" or action_process_image_command_line contains " —i —s pwsh" or action_process_image_command_line contains " —i ―s pwsh" or action_process_image_command_line contains " ―i -s pwsh" or action_process_image_command_line contains " ―i /s pwsh" or action_process_image_command_line contains " ―i –s pwsh" or action_process_image_command_line contains " ―i —s pwsh" or action_process_image_command_line contains " ―i ―s pwsh" or action_process_image_command_line contains " -s powershell" or action_process_image_command_line contains " /s powershell" or action_process_image_command_line contains " –s powershell" or action_process_image_command_line contains " —s powershell" or action_process_image_command_line contains " ―s powershell" or action_process_image_command_line contains " -s -i powershell" or action_process_image_command_line contains " -s /i powershell" or action_process_image_command_line contains " -s –i powershell" or action_process_image_command_line contains " -s —i powershell" or action_process_image_command_line contains " -s ―i powershell" or action_process_image_command_line contains " /s -i powershell" or action_process_image_command_line contains " /s /i powershell" or action_process_image_command_line contains " /s –i powershell" or action_process_image_command_line contains " /s —i powershell" or action_process_image_command_line contains " /s ―i powershell" or action_process_image_command_line contains " –s -i powershell" or action_process_image_command_line contains " –s /i powershell" or action_process_image_command_line contains " –s –i powershell" or action_process_image_command_line contains " –s —i powershell" or action_process_image_command_line contains " –s ―i powershell" or action_process_image_command_line contains " —s -i powershell" or action_process_image_command_line contains " —s /i powershell" or action_process_image_command_line contains " —s –i powershell" or action_process_image_command_line contains " —s —i powershell" or action_process_image_command_line contains " —s ―i powershell" or action_process_image_command_line contains " ―s -i powershell" or action_process_image_command_line contains " ―s /i powershell" or action_process_image_command_line contains " ―s –i powershell" or action_process_image_command_line contains " ―s —i powershell" or action_process_image_command_line contains " ―s ―i powershell" or action_process_image_command_line contains " -i -s powershell" or action_process_image_command_line contains " -i /s powershell" or action_process_image_command_line contains " -i –s powershell" or action_process_image_command_line contains " -i —s powershell" or action_process_image_command_line contains " -i ―s powershell" or action_process_image_command_line contains " /i -s powershell" or action_process_image_command_line contains " /i /s powershell" or action_process_image_command_line contains " /i –s powershell" or action_process_image_command_line contains " /i —s powershell" or action_process_image_command_line contains " /i ―s powershell" or action_process_image_command_line contains " –i -s powershell" or action_process_image_command_line contains " –i /s powershell" or action_process_image_command_line contains " –i –s powershell" or action_process_image_command_line contains " –i —s powershell" or action_process_image_command_line contains " –i ―s powershell" or action_process_image_command_line contains " —i -s powershell" or action_process_image_command_line contains " —i /s powershell" or action_process_image_command_line contains " —i –s powershell" or action_process_image_command_line contains " —i —s powershell" or action_process_image_command_line contains " —i ―s powershell" or action_process_image_command_line contains " ―i -s powershell" or action_process_image_command_line contains " ―i /s powershell" or action_process_image_command_line contains " ―i –s powershell" or action_process_image_command_line contains " ―i —s powershell" or action_process_image_command_line contains " ―i ―s powershell") and (action_process_image_command_line in ("*psexec*", "*paexec*", "*accepteula*"))))
```

## [HIGH] Python Function Execution Security Warning Disabled In Excel

Detects changes to the registry value "PythonFunctionWarnings" that would prevent any warnings or alerts from showing when Python functions are about to be executed.
Threat actors could run malicious code through the new Microsoft Excel feature that allows Python to run within the spreadsheet.

author: @Kostastsale | status: test | rule: `process_creation/proc_creation_win_registry_office_disable_python_security_warnings.yml` | id: `023c654f-8f16-44d9-bb2b-00ff36a62af9` | tags: attack.defense-impairment, attack.t1685

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((action_process_image_command_line contains "\Microsoft\Office\" and action_process_image_command_line contains "\Excel\Security" and action_process_image_command_line contains "PythonFunctionWarnings") and action_process_image_command_line contains " 0"))
```

## [HIGH] Python Spawning Pretty TTY on Windows

Detects python spawning a pretty tty

author: Nextron Systems | status: test | rule: `process_creation/proc_creation_win_python_pty_spawn.yml` | id: `480e7e51-e797-47e3-8d72-ebfce65b6d8d` | tags: attack.execution, attack.t1059

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((action_process_image_path in ("*python.exe", "*python3.exe", "*python2.exe")) and ((action_process_image_command_line contains "import pty" and action_process_image_command_line contains ".spawn(") or action_process_image_command_line contains "from pty import spawn")))
```

## [HIGH] Raccine Uninstall

Detects commands that indicate a Raccine removal from an end system. Raccine is a free ransomware protection tool.

author: Florian Roth (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_susp_disable_raccine.yml` | id: `a31eeaed-3fd5-478e-a8ba-e62c6b3f9ecc` | tags: attack.defense-impairment, attack.t1685

False positives: Legitimate deinstallation by administrative staff

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((action_process_image_command_line contains "taskkill " and action_process_image_command_line contains "RaccineSettings.exe") or (action_process_image_command_line contains "reg.exe" and action_process_image_command_line contains "delete" and action_process_image_command_line contains "Raccine Tray") or (action_process_image_command_line contains "schtasks" and action_process_image_command_line contains "/DELETE" and action_process_image_command_line contains "Raccine Rules Updater")))
```

## [HIGH] Rar Usage with Password and Compression Level

Detects the use of rar.exe, on the command line, to create an archive with password protection or with a specific compression level. This is pretty indicative of malicious actions.

author: @ROxPinTeddy | status: test | rule: `process_creation/proc_creation_win_rar_compression_with_password.yml` | id: `faa48cae-6b25-4f00-a094-08947fef582f` | tags: attack.collection, attack.t1560.001

False positives: Legitimate use of Winrar command line version; Other command line tools, that use these flags

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_process_image_command_line contains " -hp" and (action_process_image_command_line in ("* -m*", "* a *"))))
```

## [HIGH] Regedit as Trusted Installer

Detects a regedit started with TrustedInstaller privileges or by ProcessHacker.exe

author: Florian Roth (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_regedit_trustedinstaller.yml` | id: `883835a7-df45-43e4-bf1d-4268768afda4` | tags: attack.privilege-escalation, attack.t1548

False positives: Unlikely

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_process_image_path contains "\regedit.exe" and (actor_process_image_path in ("*\TrustedInstaller.exe", "*\ProcessHacker.exe"))))
```

## [HIGH] Remote Access Tool - AnyDesk Silent Installation

Detects AnyDesk Remote Desktop silent installation. Which can be used by attackers to gain remote access.

author: Ján Trenčanský | status: test | rule: `process_creation/proc_creation_win_remote_access_tools_anydesk_silent_install.yml` | id: `114e7f1c-f137-48c8-8f54-3088c24ce4b9` | tags: attack.command-and-control, attack.t1219.002

False positives: Legitimate deployment of AnyDesk

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_process_image_command_line contains "--install" and action_process_image_command_line contains "--start-with-win" and action_process_image_command_line contains "--silent"))
```

## [HIGH] Remote Access Tool - ScreenConnect Server Web Shell Execution

Detects potential web shell execution from the ScreenConnect server process.

author: Jason Rathbun (Blackpoint Cyber) | status: test | rule: `process_creation/proc_creation_win_remote_access_tools_screenconnect_webshell.yml` | id: `b19146a3-25d4-41b4-928b-1e2a92641b1b` | tags: attack.initial-access, attack.t1190

False positives: Unlikely

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (actor_process_image_path contains "\ScreenConnect.Service.exe" and (action_process_image_path in ("*\cmd.exe", "*\csc.exe"))))
```

## [HIGH] Remote XSL Execution Via Msxsl.EXE

Detects the execution of the "msxsl" binary with an "http" keyword in the command line. This might indicate a potential remote execution of XSL files.

author: Swachchhanda Shrawan Poudel | status: test | rule: `process_creation/proc_creation_win_msxsl_remote_execution.yml` | id: `75d0a94e-6252-448d-a7be-d953dff527bb` | tags: attack.stealth, attack.t1220

False positives: Msxsl is not installed by default and is deprecated, so unlikely on most systems.

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_process_image_path contains "\msxsl.exe" and action_process_image_command_line contains "http"))
```

## [HIGH] RemoteFXvGPUDisablement Abuse Via AtomicTestHarnesses

Detects calls to the AtomicTestHarnesses "Invoke-ATHRemoteFXvGPUDisablementCommand" which is designed to abuse the "RemoteFXvGPUDisablement.exe" binary to run custom PowerShell code via module load-order hijacking.

author: frack113 | status: test | rule: `process_creation/proc_creation_win_powershell_remotefxvgpudisablement_abuse.yml` | id: `a6fc3c46-23b8-4996-9ea2-573f4c4d88c5` | tags: attack.stealth, attack.t1218

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_process_image_command_line in ("*Invoke-ATHRemoteFXvGPUDisablementCommand*", "*Invoke-ATHRemoteFXvGPUDisableme*")))
```

## [HIGH] RestrictedAdminMode Registry Value Tampering - ProcCreation

Detects changes to the "DisableRestrictedAdmin" registry value in order to disable or enable RestrictedAdmin mode.
RestrictedAdmin mode prevents the transmission of reusable credentials to the remote system to which you connect using Remote Desktop.
This prevents your credentials from being harvested during the initial connection process if the remote server has been compromise

author: frack113 | status: test | rule: `process_creation/proc_creation_win_reg_lsa_disable_restricted_admin.yml` | id: `28ac00d6-22d9-4a3c-927f-bbd770104573` | tags: attack.persistence, attack.defense-impairment, attack.t1112

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_process_image_command_line contains "\System\CurrentControlSet\Control\Lsa" and action_process_image_command_line contains "DisableRestrictedAdmin"))
```

## [HIGH] Root Certificate Installed From Susp Locations

Adversaries may install a root certificate on a compromised system to avoid warnings when connecting to adversary controlled web servers.

author: Nasreddine Bencherchali (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_powershell_import_cert_susp_locations.yml` | id: `5f6a601c-2ecb-498b-9c33-660362323afa` | tags: attack.defense-impairment, attack.t1553.004

False positives: Unlikely

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((action_process_image_command_line contains "Import-Certificate" and action_process_image_command_line contains " -FilePath " and action_process_image_command_line contains "Cert:\LocalMachine\Root") and (action_process_image_command_line in ("*\AppData\Local\Temp\*", "*:\Windows\TEMP\*", "*\Desktop\*", "*\Downloads\*", "*\Perflogs\*", "*:\Users\Public\*"))))
```

## [HIGH] Run PowerShell Script from ADS

Detects PowerShell script execution from Alternate Data Stream (ADS)

author: Sergey Soldatov, Kaspersky Lab, oscd.community | status: test | rule: `process_creation/proc_creation_win_powershell_run_script_from_ads.yml` | id: `45a594aa-1fbd-4972-a809-ff5a99dd81b8` | tags: attack.stealth, attack.t1564.004

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((actor_process_image_path in ("*\powershell.exe", "*\pwsh.exe")) and (action_process_image_path in ("*\powershell.exe", "*\pwsh.exe")) and (action_process_image_command_line contains "Get-Content" and action_process_image_command_line contains "-Stream")))
```

## [HIGH] Run PowerShell Script from Redirected Input Stream

Detects PowerShell script execution via input stream redirect

author: Moriarty Meng (idea), Anton Kutepov (rule), oscd.community | status: test | rule: `process_creation/proc_creation_win_powershell_run_script_from_input_stream.yml` | id: `c83bf4b5-cdf0-437c-90fa-43d734f7c476` | tags: attack.execution, attack.t1059

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((action_process_image_path in ("*\powershell.exe", "*\pwsh.exe")) and action_process_image_command_line ~= "\s-\s*<"))
```

## [HIGH] RunDLL32 Spawning Explorer

Detects RunDLL32.exe spawning explorer.exe as child, which is very uncommon, often observes Gamarue spawning the explorer.exe process in an unusual way

author: elhoim, CD_ROM_ | status: test | rule: `process_creation/proc_creation_win_rundll32_spawn_explorer.yml` | id: `caa06de8-fdef-4c91-826a-7f9e163eef4b` | tags: attack.stealth, attack.t1218.011

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((actor_process_image_path contains "\rundll32.exe" and action_process_image_path contains "\explorer.exe") and (not actor_process_command_line contains "\shell32.dll,Control_RunDLL")))
```

## [HIGH] Rundll32 Execution Without CommandLine Parameters

Detects suspicious start of rundll32.exe without any parameters as found in CobaltStrike beacon activity

author: Florian Roth (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_rundll32_no_params.yml` | id: `1775e15e-b61b-4d14-a1a3-80981298085a` | tags: attack.stealth, attack.t1202

False positives: Possible but rare

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((action_process_image_command_line in ("*\rundll32.exe", "*\rundll32.exe"", "*\rundll32")) and (not (actor_process_image_path in ("*\AppData\Local\*", "*\Microsoft\Edge\*")))))
```

## [HIGH] Rundll32 Execution Without Parameters

Detects rundll32 execution without parameters as observed when running Metasploit windows/smb/psexec exploit module

author: Bartlomiej Czyz, Relativity | status: test | rule: `process_creation/proc_creation_win_rundll32_without_parameters.yml` | id: `5bb68627-3198-40ca-b458-49f973db8752` | tags: attack.lateral-movement, attack.t1021.002, attack.t1570, attack.execution, attack.t1569.002

False positives: False positives may occur if a user called rundll32 from CLI with no options

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_process_image_command_line in ("rundll32.exe", "rundll32")))
```

## [HIGH] SQLite Chromium Profile Data DB Access

Detect usage of the "sqlite" binary to query databases in Chromium-based browsers for potential data stealing.

author: TropChaud | status: test | rule: `process_creation/proc_creation_win_sqlite_chromium_profile_data.yml` | id: `24c77512-782b-448a-8950-eddb0785fc71` | tags: attack.credential-access, attack.t1539, attack.t1555.003, attack.collection, attack.t1005

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((action_process_signature_product = "SQLite" or (action_process_image_path in ("*\sqlite.exe", "*\sqlite3.exe"))) and (action_process_image_command_line in ("*\User Data\*", "*\Opera Software\*", "*\ChromiumViewer\*")) and (action_process_image_command_line in ("*Login Data*", "*Cookies*", "*Web Data*", "*History*", "*Bookmarks*"))))
```

## [HIGH] SQLite Firefox Profile Data DB Access

Detect usage of the "sqlite" binary to query databases in Firefox and other Gecko-based browsers for potential data stealing.

author: frack113 | status: test | rule: `process_creation/proc_creation_win_sqlite_firefox_gecko_profile_data.yml` | id: `4833155a-4053-4c9c-a997-777fcea0baa7` | tags: attack.credential-access, attack.t1539, attack.collection, attack.t1005

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((action_process_signature_product = "SQLite" or (action_process_image_path in ("*\sqlite.exe", "*\sqlite3.exe"))) and (action_process_image_command_line in ("*cookies.sqlite*", "*places.sqlite*"))))
```

## [HIGH] Schtasks Creation Or Modification With SYSTEM Privileges

Detects the creation or update of a scheduled task to run with "NT AUTHORITY\SYSTEM" privileges

author: Nasreddine Bencherchali (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_schtasks_system.yml` | id: `89ca78fd-b37c-4310-b3d3-81a023f83936` | tags: attack.privilege-escalation, attack.execution, attack.persistence, attack.t1053.005

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (((action_process_image_path contains "\schtasks.exe" and (action_process_image_command_line in ("* /change *", "* /create *"))) and action_process_image_command_line contains "/ru " and (action_process_image_command_line in ("*NT AUT*", "* SYSTEM *"))) and (not ((action_process_image_path contains "\schtasks.exe" and (action_process_image_command_line contains "/TN TVInstallRestore" and action_process_image_command_line contains "\TeamViewer_.exe")) or (action_process_image_command_line contains "Subscription Heartbeat" and action_process_image_command_line contains "\HeartbeatConfig.xml" and action_process_image_command_line contains "\Microsoft Shared\OFFICE") or (action_process_image_command_line in ("*/Create /F /RU System /SC WEEKLY /TN AviraSystemSpeedupVerify /TR *", "*:\Program Files (x86)\Avira\System Speedup\setup\avira_speedup_setup.exe*", "*/VERIFY /VERYSILENT /NOSTART /NODOTNET /NORESTART" /RL HIGHEST*"))))))
```

## [HIGH] Script Event Consumer Spawning Process

Detects a suspicious child process of Script Event Consumer (scrcons.exe).

author: Sittikorn S | status: test | rule: `process_creation/proc_creation_win_scrcons_susp_child_process.yml` | id: `f6d1dd2f-b8ce-40ca-bc23-062efb686b34` | tags: attack.execution, attack.t1047

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (actor_process_image_path contains "\scrcons.exe" and (action_process_image_path in ("*\svchost.exe", "*\dllhost.exe", "*\powershell.exe", "*\pwsh.exe", "*\wscript.exe", "*\cscript.exe", "*\schtasks.exe", "*\regsvr32.exe", "*\mshta.exe", "*\rundll32.exe", "*\msiexec.exe", "*\msbuild.exe"))))
```

## [HIGH] Sdiagnhost Calling Suspicious Child Process

Detects sdiagnhost.exe calling a suspicious child process (e.g. used in exploits for Follina / CVE-2022-30190)

author: Nextron Systems, @Kostastsale | status: test | rule: `process_creation/proc_creation_win_sdiagnhost_susp_child.yml` | id: `f3d39c45-de1a-4486-a687-ab126124f744` | tags: attack.stealth, attack.t1036, attack.t1218

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((actor_process_image_path contains "\sdiagnhost.exe" and (action_process_image_path in ("*\powershell.exe", "*\pwsh.exe", "*\cmd.exe", "*\mshta.exe", "*\cscript.exe", "*\wscript.exe", "*\taskkill.exe", "*\regsvr32.exe", "*\rundll32.exe", "*\calc.exe"))) and (not ((action_process_image_path contains "\cmd.exe" and action_process_image_command_line contains "bits") or (action_process_image_path contains "\powershell.exe" and (action_process_image_command_line in ("*-noprofile -", "*-noprofile")))))))
```

## [HIGH] Security Service Disabled Via Reg.EXE

Detects execution of "reg.exe" to disable security services such as Windows Defender.

author: Florian Roth (Nextron Systems), John Lambert (idea), elhoim | status: test | rule: `process_creation/proc_creation_win_reg_disable_sec_services.yml` | id: `5e95028c-5229-4214-afae-d653d573d0ec` | tags: attack.defense-impairment, attack.t1685

False positives: Unlikely

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((action_process_image_command_line contains "reg" and action_process_image_command_line contains "add") and ((action_process_image_command_line contains "d 4" and action_process_image_command_line contains "v Start") and (action_process_image_command_line in ("*\AppIDSvc*", "*\MsMpSvc*", "*\NisSrv*", "*\SecurityHealthService*", "*\Sense*", "*\UsoSvc*", "*\WdBoot*", "*\WdFilter*", "*\WdNisDrv*", "*\WdNisSvc*", "*\WinDefend*", "*\wscsvc*", "*\wuauserv*")))))
```

## [HIGH] Sensitive File Access Via Volume Shadow Copy Backup

Detects a command that accesses the VolumeShadowCopy in order to extract sensitive files such as the Security or SAM registry hives or the AD database (ntds.dit)

author: Max Altgelt (Nextron Systems), Tobias Michalski (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_susp_sensitive_file_access_shadowcopy.yml` | id: `f57f8d16-1f39-4dcb-a604-6c73d9b54b3d` | tags: attack.impact, attack.t1490

False positives: Unlikely

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_process_image_command_line contains "\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy" and (action_process_image_command_line in ("*\NTDS.dit*", "*\SYSTEM*", "*\SECURITY*"))))
```

## [HIGH] ShimCache Flush

Detects actions that clear the local ShimCache and remove forensic evidence

author: Florian Roth (Nextron Systems) | status: stable | rule: `process_creation/proc_creation_win_rundll32_susp_shimcache_flush.yml` | id: `b0524451-19af-4efa-a46f-562a977f792e` | tags: attack.persistence, attack.defense-impairment, attack.t1112

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (((action_process_image_command_line contains "rundll32" and action_process_image_command_line contains "apphelp.dll") and (action_process_image_command_line in ("*ShimFlushCache*", "*#250*"))) or ((action_process_image_command_line contains "rundll32" and action_process_image_command_line contains "kernel32.dll") and (action_process_image_command_line in ("*BaseFlushAppcompatCache*", "*#46*")))))
```

## [HIGH] Suspicious Binary In User Directory Spawned From Office Application

Detects an executable in the users directory started from one of the Microsoft Office suite applications (Word, Excel, PowerPoint, Publisher, Visio)

author: Jason Lynch | status: test | rule: `process_creation/proc_creation_win_office_spawn_exe_from_users_directory.yml` | id: `aa3a6f94-890e-4e22-b634-ffdfd54792cc` | tags: attack.execution, attack.t1204.002, attack.g0046

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (((actor_process_image_path in ("*\WINWORD.EXE", "*\EXCEL.EXE", "*\POWERPNT.exe", "*\MSPUB.exe", "*\VISIO.exe", "*\MSACCESS.exe", "*\EQNEDT32.exe")) and action_process_image_path contains "C:\users\" and action_process_image_path contains ".exe") and (not action_process_image_path contains "\Teams.exe")))
```

## [HIGH] Suspicious Calculator Usage

Detects suspicious use of 'calc.exe' with command line parameters or in a suspicious directory, which is likely caused by some PoC or detection evasion.

author: Florian Roth (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_calc_uncommon_exec.yml` | id: `737e618a-a410-49b5-bec3-9e55ff7fbc15` | tags: attack.stealth, attack.t1036

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_process_image_command_line contains "\calc.exe " or (action_process_image_path contains "\calc.exe" and (not (action_process_image_path in ("*:\Windows\System32\*", "*:\Windows\SysWOW64\*", "*:\Windows\WinSxS\*"))))))
```

## [HIGH] Suspicious Child Process Of BgInfo.EXE

Detects suspicious child processes of "BgInfo.exe" which could be a sign of potential abuse of the binary to proxy execution via external VBScript

author: Nasreddine Bencherchali (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_bginfo_suspicious_child_process.yml` | id: `811f459f-9231-45d4-959a-0266c6311987` | tags: attack.execution, attack.stealth, attack.t1059.005, attack.t1218, attack.t1202

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((actor_process_image_path in ("*\bginfo.exe", "*\bginfo64.exe")) and ((action_process_image_path in ("*\calc.exe", "*\cmd.exe", "*\cscript.exe", "*\mshta.exe", "*\notepad.exe", "*\powershell.exe", "*\pwsh.exe", "*\wscript.exe")) or (action_process_image_path in ("*\AppData\Local\*", "*\AppData\Roaming\*", "*:\Users\Public\*", "*:\Temp\*", "*:\Windows\Temp\*", "*:\PerfLogs\*")))))
```

## [HIGH] Suspicious Child Process Of Manage Engine ServiceDesk

Detects suspicious child processes of the "Manage Engine ServiceDesk Plus" Java web service

author: Florian Roth (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_java_manageengine_susp_child_process.yml` | id: `cea2b7ea-792b-405f-95a1-b903ea06458f` | tags: attack.command-and-control, attack.t1102

False positives: Legitimate sub processes started by Manage Engine ServiceDesk Pro

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (((actor_process_image_path contains "\ManageEngine\ServiceDesk\" and actor_process_image_path contains "\java.exe") and (action_process_image_path in ("*\AppVLP.exe", "*\bash.exe", "*\bitsadmin.exe", "*\calc.exe", "*\certutil.exe", "*\cscript.exe", "*\curl.exe", "*\forfiles.exe", "*\mftrace.exe", "*\mshta.exe", "*\net.exe", "*\net1.exe", "*\notepad.exe", "*\powershell.exe", "*\pwsh.exe", "*\query.exe", "*\reg.exe", "*\schtasks.exe", "*\scrcons.exe", "*\sh.exe", "*\systeminfo.exe", "*\whoami.exe", "*\wmic.exe", "*\wscript.exe"))) and (not ((action_process_image_path in ("*\net.exe", "*\net1.exe")) and action_process_image_command_line contains " stop"))))
```

## [HIGH] Suspicious Child Process Of SQL Server

Detects suspicious child processes of the SQLServer process. This could indicate potential RCE or SQL Injection.

author: FPT.EagleEye Team, wagga | status: test | rule: `process_creation/proc_creation_win_mssql_susp_child_process.yml` | id: `869b9ca7-9ea2-4a5a-8325-e80e62f75445` | tags: attack.t1505.003, attack.t1190, attack.initial-access, attack.persistence, attack.privilege-escalation

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((actor_process_image_path contains "\sqlservr.exe" and (action_process_image_path in ("*\bash.exe", "*\bitsadmin.exe", "*\cmd.exe", "*\netstat.exe", "*\nltest.exe", "*\ping.exe", "*\powershell.exe", "*\pwsh.exe", "*\regsvr32.exe", "*\rundll32.exe", "*\sh.exe", "*\systeminfo.exe", "*\tasklist.exe", "*\wsl.exe"))) and (not (actor_process_image_path contains "C:\Program Files\Microsoft SQL Server\" and actor_process_image_path contains "DATEV_DBENGINE\MSSQL\Binn\sqlservr.exe" and action_process_image_path = "C:\Windows\System32\cmd.exe" and action_process_image_command_line contains ""C:\Windows\system32\cmd.exe" "))))
```

## [HIGH] Suspicious Child Process Of Wermgr.EXE

Detects suspicious Windows Error Reporting manager (wermgr.exe) child process

author: Florian Roth (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_wermgr_susp_child_process.yml` | id: `396f6630-f3ac-44e3-bfc8-1b161bc00c4e` | tags: attack.privilege-escalation, attack.stealth, attack.t1055, attack.t1036

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((actor_process_image_path contains "\wermgr.exe" and (action_process_image_path in ("*\cmd.exe", "*\cscript.exe", "*\ipconfig.exe", "*\mshta.exe", "*\net.exe", "*\net1.exe", "*\netstat.exe", "*\nslookup.exe", "*\powershell_ise.exe", "*\powershell.exe", "*\pwsh.exe", "*\regsvr32.exe", "*\rundll32.exe", "*\systeminfo.exe", "*\whoami.exe", "*\wscript.exe"))) and (not (action_process_image_path contains "\rundll32.exe" and (action_process_image_command_line contains "C:\Windows\system32\WerConCpl.dll" and action_process_image_command_line contains "LaunchErcApp ") and (action_process_image_command_line in ("*-queuereporting*", "*-responsepester*"))))))
```

## [HIGH] Suspicious Child Process of AspNetCompiler

Detects potentially suspicious child processes of "aspnet_compiler.exe".

author: Nasreddine Bencherchali (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_aspnet_compiler_susp_child_process.yml` | id: `9ccba514-7cb6-4c5c-b377-700758f2f120` | tags: attack.execution, attack.stealth, attack.t1127

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (actor_process_image_path contains "\aspnet_compiler.exe" and ((action_process_image_path in ("*\calc.exe", "*\notepad.exe")) or (action_process_image_path in ("*\Users\Public\*", "*\AppData\Local\Temp\*", "*\AppData\Local\Roaming\*", "*:\Temp\*", "*:\Windows\Temp\*", "*:\Windows\System32\Tasks\*", "*:\Windows\Tasks\*")))))
```

## [HIGH] Suspicious Chromium Browser Instance Executed With Custom Extension

Detects a suspicious process spawning a Chromium based browser process with the 'load-extension' flag to start an instance with a custom extension

author: Aedan Russell, frack113, X__Junior (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_browsers_chromium_susp_load_extension.yml` | id: `27ba3207-dd30-4812-abbf-5d20c57d474e` | tags: attack.persistence, attack.t1176.001

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((actor_process_image_path in ("*\cmd.exe", "*\cscript.exe", "*\mshta.exe", "*\powershell.exe", "*\pwsh.exe", "*\regsvr32.exe", "*\rundll32.exe", "*\wscript.exe")) and (action_process_image_path in ("*\brave.exe", "*\chrome.exe", "*\msedge.exe", "*\opera.exe", "*\vivaldi.exe")) and action_process_image_command_line contains "--load-extension="))
```

## [HIGH] Suspicious Command Patterns In Scheduled Task Creation

Detects scheduled task creation using "schtasks" that contain potentially suspicious or uncommon commands

author: Florian Roth (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_schtasks_susp_pattern.yml` | id: `f2c64357-b1d2-41b7-849f-34d2682c0fad` | tags: attack.privilege-escalation, attack.persistence, attack.execution, attack.t1053.005

False positives: Software installers that run from temporary folders and also install scheduled tasks are expected to generate some false positives

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((action_process_image_path contains "\schtasks.exe" and action_process_image_command_line contains "/Create ") and (((action_process_image_command_line in ("*/sc minute *", "*/ru system *")) and (action_process_image_command_line in ("*cmd /c*", "*cmd /k*", "*cmd /r*", "*cmd.exe /c *", "*cmd.exe /k *", "*cmd.exe /r *"))) or (action_process_image_command_line in ("* -decode *", "* -enc *", "* -w hidden *", "* bypass *", "* IEX*", "*.DownloadData*", "*.DownloadFile*", "*.DownloadString*", "*/c start /min *", "*FromBase64String*", "*mshta http*", "*mshta.exe http*")) or ((action_process_image_command_line in ("*:\ProgramData\*", "*:\Temp\*", "*:\Tmp\*", "*:\Users\Public\*", "*:\Windows\Temp\*", "*\AppData\*", "*%AppData%*", "*%Temp%*", "*%tmp%*")) and (action_process_image_command_line in ("*cscript*", "*curl*", "*wscript*"))))))
```

## [HIGH] Suspicious Curl.EXE Download

Detects a suspicious curl process start on Windows and outputs the requested document to a local file

author: Florian Roth (Nextron Systems), Nasreddine Bencherchali (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_curl_susp_download.yml` | id: `e218595b-bbe7-4ee5-8a96-f32a24ad3468` | tags: attack.command-and-control, attack.t1105

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((action_process_image_path contains "\curl.exe" or action_process_signature_product = "The curl executable") and ((action_process_image_command_line in ("*%AppData%*", "*%Public%*", "*%Temp%*", "*%tmp%*", "*\AppData\*", "*\Desktop\*", "*\Temp\*", "*\Users\Public\*", "*C:\PerfLogs\*", "*C:\ProgramData\*", "*C:\Windows\Temp\*")) or (action_process_image_command_line in ("*.dll", "*.gif", "*.jpeg", "*.jpg", "*.png", "*.temp", "*.tmp", "*.txt", "*.vbe", "*.vbs"))) and (not (actor_process_image_path = "C:\Program Files\Git\usr\bin\sh.exe" and action_process_image_path = "C:\Program Files\Git\mingw64\bin\curl.exe" and (action_process_image_command_line contains "--silent --show-error --output " and action_process_image_command_line contains "gfw-httpget-" and action_process_image_command_line contains "AppData")))))
```

## [HIGH] Suspicious CustomShellHost Execution

Detects the execution of CustomShellHost.exe where the child isn't located in 'C:\Windows\explorer.exe'. CustomShellHost is a known LOLBin that can be abused by attackers for defense evasion techniques.

author: Nasreddine Bencherchali (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_customshellhost_susp_exec.yml` | id: `84b14121-9d14-416e-800b-f3b829c5a14d` | tags: attack.stealth, attack.t1216

False positives: False positives are unlikely, investigate matches carefully.

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (actor_process_image_path contains "\CustomShellHost.exe" and (not action_process_image_path = "C:\Windows\explorer.exe")))
```

## [HIGH] Suspicious Debugger Registration Cmdline

Detects the registration of a debugger for a program that is available in the logon screen (sticky key backdoor).

author: Florian Roth (Nextron Systems), oscd.community, Jonhnathan Ribeiro | status: test | rule: `process_creation/proc_creation_win_registry_install_reg_debugger_backdoor.yml` | id: `ae215552-081e-44c7-805f-be16f975c8a2` | tags: attack.persistence, attack.privilege-escalation, attack.t1546.008

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_process_image_command_line contains "\CurrentVersion\Image File Execution Options\" and (action_process_image_command_line in ("*sethc.exe*", "*utilman.exe*", "*osk.exe*", "*magnify.exe*", "*narrator.exe*", "*displayswitch.exe*", "*atbroker.exe*", "*HelpPane.exe*"))))
```

## [HIGH] Suspicious Desktopimgdownldr Command

Detects a suspicious Microsoft desktopimgdownldr execution with parameters used to download files from the Internet

author: Florian Roth (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_desktopimgdownldr_susp_execution.yml` | id: `bb58aa4a-b80b-415a-a2c0-2f65a4c81009` | tags: attack.command-and-control, attack.t1105

False positives: False positives depend on scripts and administrative tools used in the monitored environment

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((action_process_image_command_line contains " /lockscreenurl:" and (not (action_process_image_command_line in ("*.jpg*", "*.jpeg*", "*.png*")))) or (action_process_image_command_line contains "reg delete" and action_process_image_command_line contains "\PersonalizationCSP")))
```

## [HIGH] Suspicious Double Extension File Execution

Detects suspicious use of an .exe extension after a non-executable file extension like .pdf.exe, a set of spaces or underlines to cloak the executable file in spear phishing campaigns

author: Florian Roth (Nextron Systems), @blu3_team (idea), Nasreddine Bencherchali (Nextron Systems) | status: stable | rule: `process_creation/proc_creation_win_susp_double_extension.yml` | id: `1cdd9a09-06c9-4769-99ff-626e2b3991b8` | tags: attack.initial-access, attack.t1566.001

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((action_process_image_path in ("*      .exe", "*______.exe", "*.doc.exe", "*.doc.js", "*.docx.exe", "*.docx.js", "*.gif.exe", "*.jpeg.exe", "*.jpg.exe", "*.mkv.exe", "*.mov.exe", "*.mp3.exe", "*.mp4.exe", "*.pdf.exe", "*.pdf.js", "*.png.exe", "*.ppt.exe", "*.ppt.js", "*.pptx.exe", "*.pptx.js", "*.rtf.exe", "*.rtf.js", "*.svg.exe", "*.txt.exe", "*.txt.js", "*.xls.exe", "*.xls.js", "*.xlsx.exe", "*.xlsx.js", "*⠀⠀⠀⠀⠀⠀.exe")) and (action_process_image_command_line in ("*      .exe*", "*______.exe*", "*.doc.exe*", "*.doc.js*", "*.docx.exe*", "*.docx.js*", "*.gif.exe*", "*.jpeg.exe*", "*.jpg.exe*", "*.mkv.exe*", "*.mov.exe*", "*.mp3.exe*", "*.mp4.exe*", "*.pdf.exe*", "*.pdf.js*", "*.png.exe*", "*.ppt.exe*", "*.ppt.js*", "*.pptx.exe*", "*.pptx.js*", "*.rtf.exe*", "*.rtf.js*", "*.svg.exe*", "*.txt.exe*", "*.txt.js*", "*.xls.exe*", "*.xls.js*", "*.xlsx.exe*", "*.xlsx.js*", "*⠀⠀⠀⠀⠀⠀.exe*"))))
```

## [HIGH] Suspicious Download from Office Domain

Detects suspicious ways to download files from Microsoft domains that are used to store attachments in Emails or OneNote documents

author: Florian Roth (Nextron Systems), Nasreddine Bencherchali (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_susp_download_office_domain.yml` | id: `00d49ed5-4491-4271-a8db-650a4ef6f8c1` | tags: attack.command-and-control, attack.resource-development, attack.t1105, attack.t1608

False positives: Scripts or tools that download attachments from these domains (OneNote, Outlook 365)

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (((action_process_image_path in ("*\curl.exe", "*\wget.exe")) or (action_process_image_command_line in ("*Invoke-WebRequest*", "*iwr *", "*curl *", "*wget *", "*Start-BitsTransfer*", "*.DownloadFile(*", "*.DownloadString(*"))) and (action_process_image_command_line in ("*https://attachment.outlook.live.net/owa/*", "*https://onenoteonlinesync.onenote.com/onenoteonlinesync/*"))))
```

## [HIGH] Suspicious Encoded And Obfuscated Reflection Assembly Load Function Call

Detects suspicious base64 encoded and obfuscated "LOAD" keyword used in .NET "reflection.assembly"

author: pH-T (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_powershell_base64_reflection_assembly_load_obfusc.yml` | id: `9c0295ce-d60d-40bd-bd74-84673b7592b1` | tags: attack.execution, attack.stealth, attack.t1059.001, attack.t1027

False positives: Unlikely

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_process_image_command_line in ("*OgA6ACgAIgBMACIAKwAiAG8AYQBkACIAKQ*", "*oAOgAoACIATAAiACsAIgBvAGEAZAAiACkA*", "*6ADoAKAAiAEwAIgArACIAbwBhAGQAIgApA*", "*OgA6ACgAIgBMAG8AIgArACIAYQBkACIAKQ*", "*oAOgAoACIATABvACIAKwAiAGEAZAAiACkA*", "*6ADoAKAAiAEwAbwAiACsAIgBhAGQAIgApA*", "*OgA6ACgAIgBMAG8AYQAiACsAIgBkACIAKQ*", "*oAOgAoACIATABvAGEAIgArACIAZAAiACkA*", "*6ADoAKAAiAEwAbwBhACIAKwAiAGQAIgApA*", "*OgA6ACgAJwBMACcAKwAnAG8AYQBkACcAKQ*", "*oAOgAoACcATAAnACsAJwBvAGEAZAAnACkA*", "*6ADoAKAAnAEwAJwArACcAbwBhAGQAJwApA*", "*OgA6ACgAJwBMAG8AJwArACcAYQBkACcAKQ*", "*oAOgAoACcATABvACcAKwAnAGEAZAAnACkA*", "*6ADoAKAAnAEwAbwAnACsAJwBhAGQAJwApA*", "*OgA6ACgAJwBMAG8AYQAnACsAJwBkACcAKQ*", "*oAOgAoACcATABvAGEAJwArACcAZAAnACkA*", "*6ADoAKAAnAEwAbwBhACcAKwAnAGQAJwApA*")))
```

## [HIGH] Suspicious Execution From Outlook Temporary Folder

Detects a suspicious program execution in Outlook temp folder

author: Florian Roth (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_office_outlook_execution_from_temp.yml` | id: `a018fdc3-46a3-44e5-9afb-2cd4af1d4b39` | tags: attack.initial-access, attack.t1566.001

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and action_process_image_path contains "\Temporary Internet Files\Content.Outlook\")
```

## [HIGH] Suspicious Execution Location Of Wermgr.EXE

Detects suspicious Windows Error Reporting manager (wermgr.exe) execution location.

author: Florian Roth (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_wermgr_susp_exec_location.yml` | id: `5394fcc7-aeb2-43b5-9a09-cac9fc5edcd5` | tags: attack.execution

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_process_image_path contains "\wermgr.exe" and (not (action_process_image_path in ("C:\Windows\System32\*", "C:\Windows\SysWOW64\*", "C:\Windows\WinSxS\*")))))
```

## [HIGH] Suspicious GUP Usage

Detects execution of the Notepad++ updater in a suspicious directory, which is often used in DLL side-loading attacks

author: Florian Roth (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_gup_suspicious_execution.yml` | id: `0a4f6091-223b-41f6-8743-f322ec84930b` | tags: attack.privilege-escalation, attack.persistence, attack.execution, attack.stealth, attack.t1574.001

False positives: Execution of tools named GUP.exe and located in folders different than Notepad++\updater

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_process_image_path contains "\GUP.exe" and (not ((action_process_image_path in ("*\Program Files\Notepad++\updater\GUP.exe", "*\Program Files (x86)\Notepad++\updater\GUP.exe")) or (action_process_image_path contains "\Users\" and (action_process_image_path in ("*\AppData\Local\Notepad++\updater\GUP.exe", "*\AppData\Roaming\Notepad++\updater\GUP.exe")))))))
```

## [HIGH] Suspicious GrpConv Execution

Detects the suspicious execution of a utility to convert Windows 3.x .grp files or for persistence purposes by malicious software or actors

author: Florian Roth (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_lolbin_susp_grpconv.yml` | id: `f14e169e-9978-4c69-acb3-1cff8200bc36` | tags: attack.privilege-escalation, attack.persistence, attack.t1547

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_process_image_command_line in ("*grpconv.exe -o*", "*grpconv -o*")))
```

## [HIGH] Suspicious HWP Sub Processes

Detects suspicious Hangul Word Processor (Hanword) sub processes that could indicate an exploitation

author: Florian Roth (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_hwp_exploits.yml` | id: `023394c4-29d5-46ab-92b8-6a534c6f447b` | tags: attack.initial-access, attack.t1566.001, attack.execution, attack.t1203, attack.t1059.003, attack.g0032

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (actor_process_image_path contains "\Hwp.exe" and action_process_image_path contains "\gbb.exe"))
```

## [HIGH] Suspicious IIS Module Registration

Detects a suspicious IIS module registration as described in Microsoft threat report on IIS backdoors

author: Florian Roth (Nextron Systems), Microsoft (idea) | status: test | rule: `process_creation/proc_creation_win_iis_susp_module_registration.yml` | id: `043c4b8b-3a54-4780-9682-081cb6b8185c` | tags: attack.persistence, attack.t1505.004

False positives: Administrative activity

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (actor_process_image_path contains "\w3wp.exe" and (action_process_image_command_line contains "appcmd.exe add module" or (action_process_image_command_line contains " system.enterpriseservices.internal.publish" and action_process_image_path contains "\powershell.exe") or (action_process_image_command_line contains "gacutil" and action_process_image_command_line contains " /I"))))
```

## [HIGH] Suspicious Kernel Dump Using Dtrace

Detects suspicious way to dump the kernel on Windows systems using dtrace.exe, which is available on Windows systems since Windows 10 19H1

author: Florian Roth (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_dtrace_kernel_dump.yml` | id: `7124aebe-4cd7-4ccb-8df0-6d6b93c96795` | tags: attack.discovery, attack.t1082

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((action_process_image_path contains "\dtrace.exe" and action_process_image_command_line contains "lkd(0)") or (action_process_image_command_line contains "syscall:::return" and action_process_image_command_line contains "lkd(")))
```

## [HIGH] Suspicious Modification Of Scheduled Tasks

Detects when an attacker tries to modify an already existing scheduled tasks to run from a suspicious location
Attackers can create a simple looking task in order to avoid detection on creation as it's often the most focused on
Instead they modify the task after creation to include their malicious payload

author: Nasreddine Bencherchali (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_schtasks_change.yml` | id: `1c0e41cd-21bb-4433-9acc-4a2cd6367b9b` | tags: attack.privilege-escalation, attack.persistence, attack.execution, attack.t1053.005

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((action_process_image_path contains "\schtasks.exe" and (action_process_image_command_line contains " /Change " and action_process_image_command_line contains " /TN ")) and (action_process_image_command_line in ("*\AppData\Local\Temp*", "*\AppData\Roaming\*", "*\Users\Public\*", "*\WINDOWS\Temp\*", "*\Desktop\*", "*\Downloads\*", "*\Temporary Internet*", "*C:\ProgramData\*", "*C:\Perflogs\*", "*%ProgramData%*", "*%appdata%*", "*%comspec%*", "*%localappdata%*")) and (action_process_image_command_line in ("*regsvr32*", "*rundll32*", "*cmd /c *", "*cmd /k *", "*cmd /r *", "*cmd.exe /c *", "*cmd.exe /k *", "*cmd.exe /r *", "*powershell*", "*mshta*", "*wscript*", "*cscript*", "*certutil*", "*bitsadmin*", "*bash.exe*", "*bash *", "*scrcons*", "*wmic *", "*wmic.exe*", "*forfiles*", "*scriptrunner*", "*hh.exe*", "*hh *"))))
```

## [HIGH] Suspicious New Service Creation

Detects creation of a new service via "sc" command or the powershell "new-service" cmdlet with suspicious binary paths

author: Nasreddine Bencherchali (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_susp_service_creation.yml` | id: `17a1be64-8d88-40bf-b5ff-a4f7a50ebcc8` | tags: attack.persistence, attack.privilege-escalation, attack.t1543.003

False positives: Unlikely

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (((action_process_image_path contains "\sc.exe" and (action_process_image_command_line contains "create" and action_process_image_command_line contains "binPath=")) or (action_process_image_command_line contains "New-Service" and action_process_image_command_line contains "-BinaryPathName")) and (action_process_image_command_line in ("*powershell*", "*mshta*", "*wscript*", "*cscript*", "*svchost*", "*dllhost*", "*cmd *", "*cmd.exe /c*", "*cmd.exe /k*", "*cmd.exe /r*", "*rundll32*", "*C:\Users\Public*", "*\Downloads\*", "*\Desktop\*", "*\Microsoft\Windows\Start Menu\Programs\Startup\*", "*C:\Windows\TEMP\*", "*\AppData\Local\Temp*"))))
```

## [HIGH] Suspicious Obfuscated PowerShell Code

Detects suspicious UTF16 and base64 encoded and often obfuscated PowerShell code often used in command lines

author: Florian Roth (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_powershell_base64_encoded_obfusc.yml` | id: `8d01b53f-456f-48ee-90f6-bc28e67d4e35` | tags: attack.stealth

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_process_image_command_line in ("*IAAtAGIAeABvAHIAIAAwAHgA*", "*AALQBiAHgAbwByACAAMAB4A*", "*gAC0AYgB4AG8AcgAgADAAeA*", "*AC4ASQBuAHYAbwBrAGUAKAApACAAfAAg*", "*AuAEkAbgB2AG8AawBlACgAKQAgAHwAI*", "*ALgBJAG4AdgBvAGsAZQAoACkAIAB8AC*", "*AHsAMQB9AHsAMAB9ACIAIAAtAGYAI*", "*B7ADEAfQB7ADAAfQAiACAALQBmAC*", "*AewAxAH0AewAwAH0AIgAgAC0AZgAg*", "*AHsAMAB9AHsAMwB9ACIAIAAtAGYAI*", "*B7ADAAfQB7ADMAfQAiACAALQBmAC*", "*AewAwAH0AewAzAH0AIgAgAC0AZgAg*", "*AHsAMgB9AHsAMAB9ACIAIAAtAGYAI*", "*B7ADIAfQB7ADAAfQAiACAALQBmAC*", "*AewAyAH0AewAwAH0AIgAgAC0AZgAg*", "*AHsAMQB9AHsAMAB9ACcAIAAtAGYAI*", "*B7ADEAfQB7ADAAfQAnACAALQBmAC*", "*AewAxAH0AewAwAH0AJwAgAC0AZgAg*", "*AHsAMAB9AHsAMwB9ACcAIAAtAGYAI*", "*B7ADAAfQB7ADMAfQAnACAALQBmAC*", "*AewAwAH0AewAzAH0AJwAgAC0AZgAg*", "*AHsAMgB9AHsAMAB9ACcAIAAtAGYAI*", "*B7ADIAfQB7ADAAfQAnACAALQBmAC*", "*AewAyAH0AewAwAH0AJwAgAC0AZgAg*")))
```

## [HIGH] Suspicious Outlook Child Process

Detects a suspicious process spawning from an Outlook process.

author: Michael Haag, Florian Roth (Nextron Systems), Markus Neis, Elastic, FPT.EagleEye Team | status: test | rule: `process_creation/proc_creation_win_office_outlook_susp_child_processes.yml` | id: `208748f7-881d-47ac-a29c-07ea84bf691d` | tags: attack.execution, attack.t1204.002

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (actor_process_image_path contains "\OUTLOOK.EXE" and (action_process_image_path in ("*\AppVLP.exe", "*\bash.exe", "*\cmd.exe", "*\cscript.exe", "*\forfiles.exe", "*\hh.exe", "*\mftrace.exe", "*\msbuild.exe", "*\msdt.exe", "*\mshta.exe", "*\msiexec.exe", "*\powershell.exe", "*\pwsh.exe", "*\regsvr32.exe", "*\schtasks.exe", "*\scrcons.exe", "*\scriptrunner.exe", "*\sh.exe", "*\svchost.exe", "*\wmic.exe", "*\wscript.exe"))))
```

## [HIGH] Suspicious Parent Double Extension File Execution

Detect execution of suspicious double extension files in ParentCommandLine

author: frack113, Nasreddine Bencherchali (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_susp_double_extension_parent.yml` | id: `5e6a80c8-2d45-4633-9ef4-fa2671a39c5c` | tags: attack.stealth, attack.t1036.007

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((actor_process_image_path in ("*.doc.lnk", "*.docx.lnk", "*.xls.lnk", "*.xlsx.lnk", "*.ppt.lnk", "*.pptx.lnk", "*.rtf.lnk", "*.pdf.lnk", "*.txt.lnk", "*.doc.js", "*.docx.js", "*.xls.js", "*.xlsx.js", "*.ppt.js", "*.pptx.js", "*.rtf.js", "*.pdf.js", "*.txt.js")) or (actor_process_command_line in ("*.doc.lnk*", "*.docx.lnk*", "*.xls.lnk*", "*.xlsx.lnk*", "*.ppt.lnk*", "*.pptx.lnk*", "*.rtf.lnk*", "*.pdf.lnk*", "*.txt.lnk*", "*.doc.js*", "*.docx.js*", "*.xls.js*", "*.xlsx.js*", "*.ppt.js*", "*.pptx.js*", "*.rtf.js*", "*.pdf.js*", "*.txt.js*"))))
```

## [HIGH] Suspicious Ping/Del Command Combination

Detects a method often used by ransomware. Which combines the "ping" to wait a couple of seconds and then "del" to delete the file in question. Its used to hide the file responsible for the initial infection for example

author: Ilya Krestinichev | status: test | rule: `process_creation/proc_creation_win_cmd_ping_del_combined_execution.yml` | id: `54786ddc-5b8a-11ed-9b6a-0242ac120002` | tags: attack.stealth, attack.t1070.004

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((action_process_image_command_line contains " -n " or action_process_image_command_line contains " /n " or action_process_image_command_line contains " –n " or action_process_image_command_line contains " —n " or action_process_image_command_line contains " ―n ") and action_process_image_command_line contains "Nul" and (action_process_image_command_line contains " -f " or action_process_image_command_line contains " /f " or action_process_image_command_line contains " –f " or action_process_image_command_line contains " —f " or action_process_image_command_line contains " ―f " or action_process_image_command_line contains " -q " or action_process_image_command_line contains " /q " or action_process_image_command_line contains " –q " or action_process_image_command_line contains " —q " or action_process_image_command_line contains " ―q ") and (action_process_image_command_line contains "ping" and action_process_image_command_line contains "del ")))
```

## [HIGH] Suspicious PowerShell Download and Execute Pattern

Detects suspicious PowerShell download patterns that are often used in malicious scripts, stagers or downloaders (make sure that your backend applies the strings case-insensitive)

author: Florian Roth (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_powershell_susp_download_patterns.yml` | id: `e6c54d94-498c-4562-a37c-b469d8e9a275` | tags: attack.execution, attack.t1059.001

False positives: Software installers that pull packages from remote systems and execute them

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_process_image_command_line in ("*IEX ((New-Object Net.WebClient).DownloadString*", "*IEX (New-Object Net.WebClient).DownloadString*", "*IEX((New-Object Net.WebClient).DownloadString*", "*IEX(New-Object Net.WebClient).DownloadString*", "* -command (New-Object System.Net.WebClient).DownloadFile(*", "* -c (New-Object System.Net.WebClient).DownloadFile(*")))
```

## [HIGH] Suspicious PowerShell IEX Execution Patterns

Detects suspicious ways to run Invoke-Execution using IEX alias

author: Florian Roth (Nextron Systems), Nasreddine Bencherchali (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_powershell_iex_patterns.yml` | id: `09576804-7a05-458e-a817-eb718ca91f54` | tags: attack.execution, attack.t1059.001

False positives: Legitimate scripts that use IEX

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((((action_process_image_path in ("*\powershell.exe", "*\pwsh.exe")) and (action_process_image_command_line in ("* | iex;*", "* | iex *", "* | iex}*", "* | IEX ;*", "* | IEX -Error*", "* | IEX (new*", "*);IEX *"))) and (action_process_image_command_line in ("*::FromBase64String*", "*.GetString([System.Convert]::*"))) or (action_process_image_command_line in ("*)|iex;$*", "*);iex($*", "*);iex $*", "* | IEX | *", "* | iex\"*"))))
```

## [HIGH] Suspicious PowerShell Parameter Substring

Detects suspicious PowerShell invocation with a parameter substring

author: Florian Roth (Nextron Systems), Daniel Bohannon (idea), Roberto Rodriguez (Fix) | status: test | rule: `process_creation/proc_creation_win_powershell_susp_parameter_variation.yml` | id: `36210e0d-5b19-485d-a087-c096088885f0` | tags: attack.execution, attack.t1059.001

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((action_process_image_path in ("*\powershell.exe", "*\pwsh.exe")) and (action_process_image_command_line in ("* -windowstyle h *", "* -windowstyl h*", "* -windowsty h*", "* -windowst h*", "* -windows h*", "* -windo h*", "* -wind h*", "* -win h*", "* -wi h*", "* -win h *", "* -win hi *", "* -win hid *", "* -win hidd *", "* -win hidde *", "* -NoPr *", "* -NoPro *", "* -NoProf *", "* -NoProfi *", "* -NoProfil *", "* -nonin *", "* -nonint *", "* -noninte *", "* -noninter *", "* -nonintera *", "* -noninterac *", "* -noninteract *", "* -noninteracti *", "* -noninteractiv *", "* -ec *", "* -encodedComman *", "* -encodedComma *", "* -encodedComm *", "* -encodedCom *", "* -encodedCo *", "* -encodedC *", "* -encoded *", "* -encode *", "* -encod *", "* -enco *", "* -en *", "* -executionpolic *", "* -executionpoli *", "* -executionpol *", "* -executionpo *", "* -executionp *", "* -execution bypass*", "* -executio bypass*", "* -executi bypass*", "* -execut bypass*", "* -execu bypass*", "* -exec bypass*", "* -exe bypass*", "* -ex bypass*", "* -ep bypass*", "* /windowstyle h *", "* /windowstyl h*", "* /windowsty h*", "* /windowst h*", "* /windows h*", "* /windo h*", "* /wind h*", "* /win h*", "* /wi h*", "* /win h *", "* /win hi *", "* /win hid *", "* /win hidd *", "* /win hidde *", "* /NoPr *", "* /NoPro *", "* /NoProf *", "* /NoProfi *", "* /NoProfil *", "* /nonin *", "* /nonint *", "* /noninte *", "* /noninter *", "* /nonintera *", "* /noninterac *", "* /noninteract *", "* /noninteracti *", "* /noninteractiv *", "* /ec *", "* /encodedComman *", "* /encodedComma *", "* /encodedComm *", "* /encodedCom *", "* /encodedCo *", "* /encodedC *", "* /encoded *", "* /encode *", "* /encod *", "* /enco *", "* /en *", "* /executionpolic *", "* /executionpoli *", "* /executionpol *", "* /executionpo *", "* /executionp *", "* /execution bypass*", "* /executio bypass*", "* /executi bypass*", "* /execut bypass*", "* /execu bypass*", "* /exec bypass*", "* /exe bypass*", "* /ex bypass*", "* /ep bypass*"))))
```

## [HIGH] Suspicious Process By Web Server Process

Detects potentially suspicious processes being spawned by a web server process which could be the result of a successfully placed web shell or exploitation

author: Thomas Patzke, Florian Roth (Nextron Systems), Zach Stanford @svch0st, Tim Shelton, Nasreddine Bencherchali (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_webshell_susp_process_spawned_from_webserver.yml` | id: `8202070f-edeb-4d31-a010-a26c72ac5600` | tags: attack.persistence, attack.initial-access, attack.t1505.003, attack.t1190

False positives: Particular web applications may spawn a shell process legitimately

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (((actor_process_image_path in ("*\caddy.exe", "*\httpd.exe", "*\nginx.exe", "*\php-cgi.exe", "*\php.exe", "*\tomcat.exe", "*\UMWorkerProcess.exe", "*\w3wp.exe", "*\ws_TomcatService.exe")) or ((actor_process_image_path in ("*\java.exe", "*\javaw.exe")) and (actor_process_image_path in ("*-tomcat-*", "*\tomcat*"))) or ((actor_process_image_path in ("*\java.exe", "*\javaw.exe")) and (actor_process_command_line in ("*CATALINA_HOME*", "*catalina.home*", "*catalina.jar*")))) and (action_process_image_path in ("*\arp.exe", "*\at.exe", "*\bash.exe", "*\bitsadmin.exe", "*\certutil.exe", "*\cmd.exe", "*\cscript.exe", "*\dsget.exe", "*\hostname.exe", "*\nbtstat.exe", "*\net.exe", "*\net1.exe", "*\netdom.exe", "*\netsh.exe", "*\nltest.exe", "*\ntdsutil.exe", "*\powershell_ise.exe", "*\powershell.exe", "*\pwsh.exe", "*\qprocess.exe", "*\query.exe", "*\qwinsta.exe", "*\reg.exe", "*\rundll32.exe", "*\sc.exe", "*\sh.exe", "*\wmic.exe", "*\wscript.exe", "*\wusa.exe")) and (not ((actor_process_image_path contains "\java.exe" and action_process_image_command_line contains "Windows\system32\cmd.exe /c C:\ManageEngine\ADManager "Plus\ES\bin\elasticsearch.bat -Enode.name=RMP-NODE1 -pelasticsearch-pid.txt") or (actor_process_image_path contains "\java.exe" and (action_process_image_command_line contains "sc query" and action_process_image_command_line contains "ADManager Plus"))))))
```

## [HIGH] Suspicious Process Created Via Wmic.EXE

Detects WMIC executing "process call create" with suspicious calls to processes such as "rundll32", "regsrv32", etc.

author: Florian Roth (Nextron Systems), Nasreddine Bencherchali (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_wmic_susp_process_creation.yml` | id: `3c89a1e8-0fba-449e-8f1b-8409d6267ec8` | tags: attack.execution, attack.t1047

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((action_process_image_command_line contains "process " and action_process_image_command_line contains "call " and action_process_image_command_line contains "create ") and (action_process_image_command_line in ("*rundll32*", "*bitsadmin*", "*regsvr32*", "*cmd.exe /c *", "*cmd.exe /k *", "*cmd.exe /r *", "*cmd /c *", "*cmd /k *", "*cmd /r *", "*powershell*", "*pwsh*", "*certutil*", "*cscript*", "*wscript*", "*mshta*", "*\Users\Public\*", "*\Windows\Temp\*", "*\AppData\Local\*", "*%temp%*", "*%tmp%*", "*%ProgramData%*", "*%appdata%*", "*%comspec%*", "*%localappdata%*"))))
```

## [HIGH] Suspicious Process Execution From Fake Recycle.Bin Folder

Detects process execution from a fake recycle bin folder, often used to avoid security solution.

author: X__Junior (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_susp_recycle_bin_fake_execution.yml` | id: `5ce0f04e-3efc-42af-839d-5b3a543b76c0` | tags: attack.persistence, attack.stealth

False positives: Unlikely

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_process_image_path in ("*RECYCLERS.BIN\*", "*RECYCLER.BIN\*")))
```

## [HIGH] Suspicious Process Patterns NTDS.DIT Exfil

Detects suspicious process patterns used in NTDS.DIT exfiltration

author: Florian Roth (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_susp_ntds.yml` | id: `8bc64091-6875-4881-aaf9-7bd25b5dda08` | tags: attack.credential-access, attack.t1003.003

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((((action_process_image_path in ("*\NTDSDump.exe", "*\NTDSDumpEx.exe")) or (action_process_image_command_line contains "ntds.dit" and action_process_image_command_line contains "system.hiv") or action_process_image_command_line contains "NTDSgrab.ps1") or (action_process_image_command_line contains "ac i ntds" and action_process_image_command_line contains "create full") or (action_process_image_command_line contains "/c copy " and action_process_image_command_line contains "\windows\ntds\ntds.dit") or (action_process_image_command_line contains "activate instance ntds" and action_process_image_command_line contains "create full") or (action_process_image_command_line contains "powershell" and action_process_image_command_line contains "ntds.dit")) or (action_process_image_command_line contains "ntds.dit" and ((actor_process_image_path in ("*\apache*", "*\tomcat*", "*\AppData\*", "*\Temp\*", "*\Public\*", "*\PerfLogs\*")) or (action_process_image_path in ("*\apache*", "*\tomcat*", "*\AppData\*", "*\Temp\*", "*\Public\*", "*\PerfLogs\*"))))))
```

## [HIGH] Suspicious Processes Spawned by Java.EXE

Detects suspicious processes spawned from a Java host process which could indicate a sign of exploitation (e.g. log4j)

author: Andreas Hunkeler (@Karneades), Florian Roth | status: test | rule: `process_creation/proc_creation_win_java_susp_child_process.yml` | id: `0d34ed8b-1c12-4ff2-828c-16fc860b766d` | tags: attack.initial-access, attack.persistence, attack.privilege-escalation

False positives: Legitimate calls to system binaries; Company specific internal usage

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (actor_process_image_path contains "\java.exe" and (action_process_image_path in ("*\AppVLP.exe", "*\bitsadmin.exe", "*\certutil.exe", "*\cscript.exe", "*\curl.exe", "*\forfiles.exe", "*\hh.exe", "*\mftrace.exe", "*\mshta.exe", "*\net.exe", "*\net1.exe", "*\query.exe", "*\reg.exe", "*\regsvr32.exe", "*\rundll32.exe", "*\schtasks.exe", "*\scrcons.exe", "*\scriptrunner.exe", "*\sh.exe", "*\systeminfo.exe", "*\whoami.exe", "*\wmic.exe", "*\wscript.exe"))))
```

## [HIGH] Suspicious Processes Spawned by WinRM

Detects suspicious processes including shells spawnd from WinRM host process

author: Andreas Hunkeler (@Karneades), Markus Neis | status: test | rule: `process_creation/proc_creation_win_winrm_susp_child_process.yml` | id: `5cc2cda8-f261-4d88-a2de-e9e193c86716` | tags: attack.t1190, attack.initial-access, attack.persistence, attack.privilege-escalation

False positives: Legitimate WinRM usage

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (actor_process_image_path contains "\wsmprovhost.exe" and (action_process_image_path in ("*\cmd.exe", "*\sh.exe", "*\bash.exe", "*\powershell.exe", "*\pwsh.exe", "*\wsl.exe", "*\schtasks.exe", "*\certutil.exe", "*\whoami.exe", "*\bitsadmin.exe"))))
```

## [HIGH] Suspicious Program Names

Detects suspicious patterns in program names or folders that are often found in malicious samples or hacktools

author: Florian Roth (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_susp_progname.yml` | id: `efdd8dd5-cee8-4e59-9390-7d4d5e4dd6f6` | tags: attack.execution, attack.t1059

False positives: Legitimate tools that accidentally match on the searched patterns

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (((action_process_image_path in ("*\CVE-202*", "*\CVE202*")) or (action_process_image_path in ("*\poc.exe", "*\artifact.exe", "*\artifact64.exe", "*\artifact_protected.exe", "*\artifact32.exe", "*\artifact32big.exe", "*obfuscated.exe", "*obfusc.exe", "*\meterpreter"))) or (action_process_image_command_line in ("*inject.ps1*", "*Invoke-CVE*", "*pupy.ps1*", "*payload.ps1*", "*beacon.ps1*", "*PowerView.ps1*", "*bypass.ps1*", "*obfuscated.ps1*", "*obfusc.ps1*", "*obfus.ps1*", "*obfs.ps1*", "*evil.ps1*", "*MiniDogz.ps1*", "*_enc.ps1*", "*\shell.ps1*", "*\rshell.ps1*", "*revshell.ps1*", "*\av.ps1*", "*\av_test.ps1*", "*adrecon.ps1*", "*mimikatz.ps1*", "*\PowerUp_*", "*powerup.ps1*", "*\Temp\a.ps1*", "*\Temp\p.ps1*", "*\Temp\1.ps1*", "*Hound.ps1*", "*encode.ps1*", "*powercat.ps1*"))))
```

## [HIGH] Suspicious Provlaunch.EXE Child Process

Detects suspicious child processes of "provlaunch.exe" which might indicate potential abuse to proxy execution.

author: Nasreddine Bencherchali (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_provlaunch_susp_child_process.yml` | id: `f9999590-1f94-4a34-a91e-951e47bedefd` | tags: attack.stealth, attack.t1218

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (actor_process_image_path contains "\provlaunch.exe" and ((action_process_image_path in ("*\calc.exe", "*\cmd.exe", "*\cscript.exe", "*\mshta.exe", "*\notepad.exe", "*\powershell.exe", "*\pwsh.exe", "*\regsvr32.exe", "*\rundll32.exe", "*\wscript.exe")) or (action_process_image_path in ("*:\PerfLogs\*", "*:\Temp\*", "*:\Users\Public\*", "*\AppData\Temp\*", "*\Windows\System32\Tasks\*", "*\Windows\Tasks\*", "*\Windows\Temp\*")))))
```

## [HIGH] Suspicious RDP Redirect Using TSCON

Detects a suspicious RDP session redirect using tscon.exe

author: Florian Roth (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_tscon_rdp_redirect.yml` | id: `f72aa3e8-49f9-4c7d-bd74-f8ab84ff9bbb` | tags: attack.lateral-movement, attack.t1563.002, attack.t1021.001

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and action_process_image_command_line contains " /dest:rdp-tcp#")
```

## [HIGH] Suspicious Reconnaissance Activity Via GatherNetworkInfo.VBS

Detects execution of the built-in script located in "C:\Windows\System32\gatherNetworkInfo.vbs". Which can be used to gather information about the target machine

author: Nasreddine Bencherchali (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_susp_gather_network_info_execution.yml` | id: `07aa184a-870d-413d-893a-157f317f6f58` | tags: attack.discovery, attack.execution, attack.t1615, attack.t1059.005

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_process_image_command_line contains "gatherNetworkInfo.vbs" and (not (action_process_image_path in ("*\cscript.exe", "*\wscript.exe")))))
```

## [HIGH] Suspicious Redirection to Local Admin Share

Detects a suspicious output redirection to the local admins share, this technique is often found in malicious scripts or hacktool stagers

author: Florian Roth (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_susp_redirect_local_admin_share.yml` | id: `ab9e3b40-0c85-4ba1-aede-455d226fd124` | tags: attack.exfiltration, attack.t1048

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_process_image_command_line contains ">" and (action_process_image_command_line in ("*\\127.0.0.1\admin$\*", "*\\localhost\admin$\*"))))
```

## [HIGH] Suspicious Reg Add BitLocker

Detects suspicious addition to BitLocker related registry keys via the reg.exe utility

author: frack113 | status: test | rule: `process_creation/proc_creation_win_reg_bitlocker.yml` | id: `0e0255bf-2548-47b8-9582-c0955c9283f5` | tags: attack.impact, attack.t1486

False positives: Unlikely

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((action_process_image_command_line contains "REG" and action_process_image_command_line contains "ADD" and action_process_image_command_line contains "\SOFTWARE\Policies\Microsoft\FVE" and action_process_image_command_line contains "/v" and action_process_image_command_line contains "/f") and (action_process_image_command_line in ("*EnableBDEWithNoTPM*", "*UseAdvancedStartup*", "*UseTPM*", "*UseTPMKey*", "*UseTPMKeyPIN*", "*RecoveryKeyMessageSource*", "*UseTPMPIN*", "*RecoveryKeyMessage*"))))
```

## [HIGH] Suspicious Remote Child Process From Outlook

Detects a suspicious child process spawning from Outlook where the image is located in a remote location (SMB/WebDav shares).

author: Markus Neis, Nasreddine Bencherchali (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_office_outlook_susp_child_processes_remote.yml` | id: `e212d415-0e93-435f-9e1a-f29005bb4723` | tags: attack.execution, attack.stealth, attack.t1059, attack.t1202

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (actor_process_image_path contains "\outlook.exe" and action_process_image_path contains "\\"))
```

## [HIGH] Suspicious Rundll32 Activity Invoking Sys File

Detects suspicious process related to rundll32 based on command line that includes a *.sys file as seen being used by UNC2452

author: Florian Roth (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_rundll32_sys.yml` | id: `731231b9-0b5d-4219-94dd-abb6959aa7ea` | tags: attack.stealth, attack.t1218.011

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_process_image_command_line contains "rundll32.exe" and (action_process_image_command_line in ("*.sys,*", "*.sys *"))))
```

## [HIGH] Suspicious Rundll32 Invoking Inline VBScript

Detects suspicious process related to rundll32 based on command line that invokes inline VBScript as seen being used by UNC2452

author: Florian Roth (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_rundll32_inline_vbs.yml` | id: `1cc50f3f-1fc8-4acf-b2e9-6f172e1fdebd` | tags: attack.privilege-escalation, attack.stealth, attack.t1055

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_process_image_command_line contains "rundll32.exe" and action_process_image_command_line contains "Execute" and action_process_image_command_line contains "RegRead" and action_process_image_command_line contains "window.close"))
```

## [HIGH] Suspicious Scheduled Task Creation Involving Temp Folder

Detects the creation of scheduled tasks that involves a temporary folder and runs only once

author: Florian Roth (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_schtasks_creation_temp_folder.yml` | id: `39019a4e-317f-4ce3-ae63-309a8c6b53c5` | tags: attack.privilege-escalation, attack.execution, attack.persistence, attack.t1053.005

False positives: Administrative activity; Software installation

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_process_image_path contains "\schtasks.exe" and (action_process_image_command_line contains " /create " and action_process_image_command_line contains " /sc once " and action_process_image_command_line contains "\Temp\")))
```

## [HIGH] Suspicious Schtasks Execution AppData Folder

Detects the creation of a schtask that executes a file from C:\Users\<USER>\AppData\Local

author: pH-T (Nextron Systems), Nasreddine Bencherchali (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_schtasks_appdata_local_system.yml` | id: `c5c00f49-b3f9-45a6-997e-cfdecc6e1967` | tags: attack.privilege-escalation, attack.execution, attack.persistence, attack.t1053.005, attack.t1059.001

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((action_process_image_path contains "\schtasks.exe" and (action_process_image_command_line contains "/Create" and action_process_image_command_line contains "/RU" and action_process_image_command_line contains "/TR" and action_process_image_command_line contains "C:\Users\" and action_process_image_command_line contains "\AppData\Local\") and (action_process_image_command_line in ("*NT AUT*", "* SYSTEM *"))) and (not ((actor_process_image_path contains "\AppData\Local\Temp\" and actor_process_image_path contains "TeamViewer_.exe") and action_process_image_path contains "\schtasks.exe" and action_process_image_command_line contains "/TN TVInstallRestore"))))
```

## [HIGH] Suspicious Serv-U Process Pattern

Detects a suspicious process pattern which could be a sign of an exploited Serv-U service

author: Florian Roth (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_servu_susp_child_process.yml` | id: `58f4ea09-0fc2-4520-ba18-b85c540b0eaf` | tags: attack.credential-access, attack.t1555

False positives: Legitimate uses in which users or programs use the SSH service of Serv-U for remote command execution

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (actor_process_image_path contains "\Serv-U.exe" and (action_process_image_path in ("*\cmd.exe", "*\powershell.exe", "*\pwsh.exe", "*\wscript.exe", "*\cscript.exe", "*\sh.exe", "*\bash.exe", "*\schtasks.exe", "*\regsvr32.exe", "*\wmic.exe", "*\mshta.exe", "*\rundll32.exe", "*\msiexec.exe", "*\forfiles.exe", "*\scriptrunner.exe"))))
```

## [HIGH] Suspicious Service Binary Directory

Detects a service binary running in a suspicious directory

author: Florian Roth (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_susp_service_dir.yml` | id: `883faa95-175a-4e22-8181-e5761aeb373c` | tags: attack.stealth, attack.t1202

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((action_process_image_path in ("*\Users\Public\*", "*\$Recycle.bin*", "*\Users\All Users\*", "*\Users\Default\*", "*\Users\Contacts\*", "*\Users\Searches\*", "*C:\Perflogs\*", "*\config\systemprofile\*", "*\Windows\Fonts\*", "*\Windows\IME\*", "*\Windows\addins\*")) and (actor_process_image_path in ("*\services.exe", "*\svchost.exe"))))
```

## [HIGH] Suspicious Service Path Modification

Detects service path modification via the "sc" binary to a suspicious command or path

author: Victor Sergeev, oscd.community, Nasreddine Bencherchali (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_sc_service_path_modification.yml` | id: `138d3531-8793-4f50-a2cd-f291b2863d78` | tags: attack.persistence, attack.privilege-escalation, attack.t1543.003

False positives: Unlikely

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_process_image_path contains "\sc.exe" and (action_process_image_command_line contains "config" and action_process_image_command_line contains "binPath") and (action_process_image_command_line in ("*powershell*", "*cmd *", "*mshta*", "*wscript*", "*cscript*", "*rundll32*", "*svchost*", "*dllhost*", "*cmd.exe /c*", "*cmd.exe /k*", "*cmd.exe /r*", "*cmd /c*", "*cmd /k*", "*cmd /r*", "*C:\Users\Public*", "*\Downloads\*", "*\Desktop\*", "*\Microsoft\Windows\Start Menu\Programs\Startup\*", "*C:\Windows\TEMP\*", "*\AppData\Local\Temp*"))))
```

## [HIGH] Suspicious ShellExec_RunDLL Call Via Ordinal

Detects suspicious call to the "ShellExec_RunDLL" exported function of SHELL32.DLL through the ordinal number to launch other commands.
Adversary might only use the ordinal number in order to bypass existing detection that alert on usage of ShellExec_RunDLL on CommandLine.

author: Swachchhanda Shrawan Poudel | status: test | rule: `process_creation/proc_creation_win_rundll32_susp_shellexec_ordinal_execution.yml` | id: `8823e85d-31d8-473e-b7f4-92da070f0fc6` | tags: attack.stealth, attack.t1218.011

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((actor_process_command_line contains "SHELL32.DLL" and (actor_process_command_line in ("*#568*", "*#570*", "*#572*", "*#576*"))) and (((actor_process_command_line in ("*comspec*", "*iex*", "*Invoke-*", "*msiexec*", "*odbcconf*", "*regsvr32*")) or (actor_process_command_line in ("*\Desktop\*", "*\ProgramData\*", "*\Temp\*", "*\Users\Public\*"))) or (action_process_image_path in ("*\bash.exe", "*\bitsadmin.exe", "*\cmd.exe", "*\cscript.exe", "*\curl.exe", "*\mshta.exe", "*\msiexec.exe", "*\msxsl.exe", "*\odbcconf.exe", "*\powershell.exe", "*\pwsh.exe", "*\regsvr32.exe", "*\schtasks.exe", "*\wmic.exe", "*\wscript.exe")))))
```

## [HIGH] Suspicious Shells Spawn by Java Utility Keytool

Detects suspicious shell spawn from Java utility keytool process (e.g. adselfservice plus exploitation)

author: Andreas Hunkeler (@Karneades) | status: test | rule: `process_creation/proc_creation_win_java_keytool_susp_child_process.yml` | id: `90fb5e62-ca1f-4e22-b42e-cc521874c938` | tags: attack.initial-access, attack.persistence, attack.privilege-escalation

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (actor_process_image_path contains "\keytool.exe" and (action_process_image_path in ("*\cmd.exe", "*\sh.exe", "*\bash.exe", "*\powershell.exe", "*\pwsh.exe", "*\schtasks.exe", "*\certutil.exe", "*\whoami.exe", "*\bitsadmin.exe", "*\wscript.exe", "*\cscript.exe", "*\scrcons.exe", "*\regsvr32.exe", "*\hh.exe", "*\wmic.exe", "*\mshta.exe", "*\rundll32.exe", "*\forfiles.exe", "*\scriptrunner.exe", "*\mftrace.exe", "*\AppVLP.exe", "*\systeminfo.exe", "*\reg.exe", "*\query.exe"))))
```

## [HIGH] Suspicious Splwow64 Without Params

Detects suspicious Splwow64.exe process without any command line parameters

author: Florian Roth (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_splwow64_cli_anomaly.yml` | id: `1f1a8509-2cbb-44f5-8751-8e1571518ce2` | tags: attack.stealth, attack.t1202

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_process_image_path contains "\splwow64.exe" and action_process_image_command_line contains "splwow64.exe"))
```

## [HIGH] Suspicious TSCON Start as SYSTEM

Detects a tscon.exe start as LOCAL SYSTEM

author: Florian Roth (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_tscon_localsystem.yml` | id: `9847f263-4a81-424f-970c-875dab15b79b` | tags: attack.command-and-control, attack.t1219.002

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((action_process_username in ("*AUTHORI*", "*AUTORI*")) and action_process_image_path contains "\tscon.exe"))
```

## [HIGH] Suspicious UltraVNC Execution

Detects suspicious UltraVNC command line flag combination that indicate a auto reconnect upon execution, e.g. startup (as seen being used by Gamaredon threat group)

author: Bhabesh Raj | status: test | rule: `process_creation/proc_creation_win_ultravnc_susp_execution.yml` | id: `871b9555-69ca-4993-99d3-35a59f9f3599` | tags: attack.lateral-movement, attack.g0047, attack.t1021.005

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_process_image_command_line contains "-autoreconnect " and action_process_image_command_line contains "-connect " and action_process_image_command_line contains "-id:"))
```

## [HIGH] Suspicious Usage Of ShellExec_RunDLL

Detects suspicious usage of the ShellExec_RunDLL function to launch other commands as seen in the the raspberry-robin attack

author: Nasreddine Bencherchali (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_rundll32_susp_shellexec_execution.yml` | id: `d87bd452-6da1-456e-8155-7dc988157b7d` | tags: attack.stealth

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_process_image_command_line contains "ShellExec_RunDLL" and (action_process_image_command_line in ("*\Desktop\*", "*\Temp\*", "*\Users\Public\*", "*comspec*", "*iex*", "*Invoke-*", "*msiexec*", "*odbcconf*", "*regsvr32*"))))
```

## [HIGH] Suspicious WebDav Client Execution Via Rundll32.EXE

Detects "svchost.exe" spawning "rundll32.exe" with command arguments like C:\windows\system32\davclnt.dll,DavSetCookie. This could be an indicator of exfiltration or use of WebDav to launch code (hosted on WebDav Server) or potentially a sign of exploitation of CVE-2023-23397

author: Nasreddine Bencherchali (Nextron Systems), Florian Roth (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_rundll32_webdav_client_susp_execution.yml` | id: `982e9f2d-1a85-4d5b-aea4-31f5e97c6555` | tags: attack.exfiltration, attack.t1048.003

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((actor_process_image_path contains "\svchost.exe" and actor_process_command_line contains "-s WebClient" and action_process_image_path contains "\rundll32.exe" and action_process_image_command_line contains "C:\windows\system32\davclnt.dll,DavSetCookie" and action_process_image_command_line ~= "://\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}") and (not (action_process_image_command_line in ("*://10.*", "*://192.168.*", "*://172.16.*", "*://172.17.*", "*://172.18.*", "*://172.19.*", "*://172.20.*", "*://172.21.*", "*://172.22.*", "*://172.23.*", "*://172.24.*", "*://172.25.*", "*://172.26.*", "*://172.27.*", "*://172.28.*", "*://172.29.*", "*://172.30.*", "*://172.31.*", "*://127.*", "*://169.254.*")))))
```

## [HIGH] Suspicious WmiPrvSE Child Process

Detects suspicious and uncommon child processes of WmiPrvSE

author: Vadim Khrykov (ThreatIntel), Cyb3rEng, Florian Roth (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_wmiprvse_susp_child_processes.yml` | id: `8a582fe2-0882-4b89-a82a-da6b2dc32937` | tags: attack.execution, attack.stealth, attack.t1047, attack.t1204.002, attack.t1218.010

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (actor_process_image_path contains "\wbem\WmiPrvSE.exe" and ((action_process_image_path in ("*\certutil.exe", "*\cscript.exe", "*\mshta.exe", "*\msiexec.exe", "*\regsvr32.exe", "*\rundll32.exe", "*\verclsid.exe", "*\wscript.exe")) or (action_process_image_path contains "\cmd.exe" and (action_process_image_command_line in ("*cscript*", "*mshta*", "*powershell*", "*pwsh*", "*regsvr32*", "*rundll32*", "*wscript*")))) and (not (action_process_image_path contains "\WerFault.exe" or action_process_image_path contains "\WmiPrvSE.exe" or (action_process_image_path contains "\msiexec.exe" and action_process_image_command_line contains "/i ")))))
```

## [HIGH] System File Execution Location Anomaly

Detects the execution of a Windows system binary that is usually located in the system folder from an uncommon location.

author: Florian Roth (Nextron Systems), Patrick Bareiss, Anton Kutepov, oscd.community, Nasreddine Bencherchali (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_susp_system_exe_anomaly.yml` | id: `e4a6b256-3e47-40fc-89d2-7a477edd6915` | tags: attack.stealth, attack.t1036

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((action_process_image_path in ("*\atbroker.exe", "*\audiodg.exe", "*\bcdedit.exe", "*\bitsadmin.exe", "*\certreq.exe", "*\certutil.exe", "*\cmstp.exe", "*\conhost.exe", "*\consent.exe", "*\cscript.exe", "*\csrss.exe", "*\dashost.exe", "*\defrag.exe", "*\dfrgui.exe", "*\dism.exe", "*\dllhost.exe", "*\dllhst3g.exe", "*\dwm.exe", "*\eventvwr.exe", "*\fsquirt.exe", "*\finger.exe", "*\logonui.exe", "*\LsaIso.exe", "*\lsass.exe", "*\lsm.exe", "*\msiexec.exe", "*\ntoskrnl.exe", "*\powershell_ise.exe", "*\powershell.exe", "*\pwsh.exe", "*\regsvr32.exe", "*\rundll32.exe", "*\runonce.exe", "*\RuntimeBroker.exe", "*\schtasks.exe", "*\services.exe", "*\sihost.exe", "*\smartscreen.exe", "*\smss.exe", "*\spoolsv.exe", "*\svchost.exe", "*\taskhost.exe", "*\taskhostw.exe", "*\Taskmgr.exe", "*\userinit.exe", "*\werfault.exe", "*\werfaultsecure.exe", "*\wininit.exe", "*\winlogon.exe", "*\winver.exe", "*\wlanext.exe", "*\wmic.exe", "*\wscript.exe", "*\wsl.exe", "*\wsmprovhost.exe")) and (not ((action_process_image_path in ("C:\$WINDOWS.~BT\*", "C:\$WinREAgent\*", "C:\Windows\SoftwareDistribution\*", "C:\Windows\System32\*", "C:\Windows\SystemTemp\*", "C:\Windows\SysWOW64\*", "C:\Windows\uus\*", "C:\Windows\WinSxS\*")) or ((action_process_image_path in ("*C:\Program Files\PowerShell\7\*", "*C:\Program Files\PowerShell\7-preview\*", "*C:\Program Files\WindowsApps\Microsoft.PowerShellPreview*", "*\AppData\Local\Microsoft\WindowsApps\Microsoft.PowerShellPreview*")) and action_process_image_path contains "\pwsh.exe") or ((action_process_image_path in ("C:\Program Files\WindowsApps\MicrosoftCorporationII.WindowsSubsystemForLinux*", "C:\Program Files\WSL\*")) and action_process_image_path contains "\wsl.exe") or (action_process_image_path contains "C:\Users\'" and action_process_image_path contains "\AppData\Local\Microsoft\WindowsApps\" and action_process_image_path contains "\wsl.exe"))) and (not action_process_image_path contains "\SystemRoot\System32\")))
```

## [HIGH] Tamper Windows Defender Remove-MpPreference

Detects attempts to remove Windows Defender configurations using the 'MpPreference' cmdlet

author: Nasreddine Bencherchali (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_powershell_remove_mppreference.yml` | id: `07e3cb2c-0608-410d-be4b-1511cb1a0448` | tags: attack.defense-impairment, attack.t1685

False positives: Legitimate PowerShell scripts

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_process_image_command_line contains "Remove-MpPreference" and (action_process_image_command_line in ("*-ControlledFolderAccessProtectedFolders *", "*-AttackSurfaceReductionRules_Ids *", "*-AttackSurfaceReductionRules_Actions *", "*-CheckForSignaturesBeforeRunningScan *"))))
```

## [HIGH] Taskkill Symantec Endpoint Protection

Detects one of the possible scenarios for disabling Symantec Endpoint Protection.
Symantec Endpoint Protection antivirus software services incorrectly implement the protected service mechanism.
As a result, the NT AUTHORITY/SYSTEM user can execute the taskkill /im command several times ccSvcHst.exe /f, thereby killing the process belonging to the service, and thus shutting down the service.

author: Ilya Krestinichev, Florian Roth (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_taskkill_sep.yml` | id: `4a6713f6-3331-11ed-a261-0242ac120002` | tags: attack.defense-impairment, attack.t1685

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_process_image_command_line contains "taskkill" and action_process_image_command_line contains " /F " and action_process_image_command_line contains " /IM " and action_process_image_command_line contains "ccSvcHst.exe"))
```

## [HIGH] Taskmgr as LOCAL_SYSTEM

Detects the creation of taskmgr.exe process in context of LOCAL_SYSTEM

author: Florian Roth (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_taskmgr_localsystem.yml` | id: `9fff585c-c33e-4a86-b3cd-39312079a65f` | tags: attack.stealth, attack.t1036

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((action_process_username in ("*AUTHORI*", "*AUTORI*")) and action_process_image_path contains "\taskmgr.exe"))
```

## [HIGH] Tasks Folder Evasion

The Tasks folder in system32 and syswow64 are globally writable paths.
Adversaries can take advantage of this and load or influence any script hosts or ANY .NET Application
in Tasks to load and execute a custom assembly into cscript, wscript, regsvr32, mshta, eventvwr

author: Sreeman | status: test | rule: `process_creation/proc_creation_win_susp_task_folder_evasion.yml` | id: `cc4e02ba-9c06-48e2-b09e-2500cace9ae0` | tags: attack.privilege-escalation, attack.persistence, attack.execution, attack.stealth, attack.t1574.001

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((action_process_image_command_line in ("*echo *", "*copy *", "*type *", "*file createnew*")) and (action_process_image_command_line in ("* C:\Windows\System32\Tasks\*", "* C:\Windows\SysWow64\Tasks\*"))))
```

## [HIGH] Time Travel Debugging Utility Usage

Detects usage of Time Travel Debugging Utility. Adversaries can execute malicious processes and dump processes, such as lsass.exe, via tttracer.exe.

author: Ensar Şamil, @sblmsrsn, @oscd_initiative | status: test | rule: `process_creation/proc_creation_win_lolbin_tttracer_mod_load.yml` | id: `0b4ae027-2a2d-4b93-8c7e-962caaba5b2a` | tags: attack.credential-access, attack.stealth, attack.t1218, attack.t1003.001

False positives: Legitimate usage by software developers/testers

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and actor_process_image_path contains "\tttracer.exe")
```

## [HIGH] UAC Bypass Using Event Viewer RecentViews

Detects the pattern of UAC Bypass using Event Viewer RecentViews

author: Nasreddine Bencherchali (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_uac_bypass_eventvwr_recentviews.yml` | id: `30fc8de7-d833-40c4-96b6-28319fbc4f6c` | tags: attack.privilege-escalation, attack.stealth

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((action_process_image_command_line in ("*\Event Viewer\RecentViews*", "*\EventV~1\RecentViews*")) and action_process_image_command_line contains ">"))
```

## [HIGH] UEFI Persistence Via Wpbbin - ProcessCreation

Detects execution of the binary "wpbbin" which is used as part of the UEFI based persistence method described in the reference section

author: Nasreddine Bencherchali (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_wpbbin_potential_persistence.yml` | id: `4abc0ec4-db5a-412f-9632-26659cddf145` | tags: attack.persistence, attack.stealth, attack.t1542.001

False positives: Legitimate usage of the file by hardware manufacturer such as lenovo (Thanks @0gtweet for the tip)

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and action_process_image_path = "C:\Windows\System32\wpbbin.exe")
```

## [HIGH] Uncommon Child Process Of Setres.EXE

Detects uncommon child process of Setres.EXE.
Setres.EXE is a Windows server only process and tool that can be used to set the screen resolution.
It can potentially be abused in order to launch any arbitrary file with a name containing the word "choice" from the current execution path.

author: @gott_cyber, Nasreddine Bencherchali (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_setres_uncommon_child_process.yml` | id: `835e75bf-4bfd-47a4-b8a6-b766cac8bcb7` | tags: attack.stealth, attack.t1218, attack.t1202

False positives: Unlikely

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((actor_process_image_path contains "\setres.exe" and action_process_image_path contains "\choice") and (not (action_process_image_path in ("*C:\Windows\System32\choice.exe", "*C:\Windows\SysWOW64\choice.exe")))))
```

## [HIGH] Uncommon FileSystem Load Attempt By Format.com

Detects the execution of format.com with an uncommon filesystem selection that could indicate a defense evasion activity in which "format.com" is used to load malicious DLL files or other programs.

author: Florian Roth (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_format_uncommon_filesystem_load.yml` | id: `9fb6b26e-7f9e-4517-a48b-8cac4a1b6c60` | tags: attack.stealth

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((action_process_image_path contains "\format.com" and action_process_image_command_line contains "/fs:") and (not (action_process_image_command_line in ("*/fs:exFAT*", "*/fs:FAT*", "*/fs:NTFS*", "*/fs:ReFS*", "*/fs:UDF*")))))
```

## [HIGH] Uninstall Crowdstrike Falcon Sensor

Adversaries may disable security tools to avoid possible detection of their tools and activities by uninstalling Crowdstrike Falcon

author: frack113 | status: test | rule: `process_creation/proc_creation_win_uninstall_crowdstrike_falcon.yml` | id: `f0f7be61-9cf5-43be-9836-99d6ef448a18` | tags: attack.defense-impairment, attack.t1685

False positives: Administrator might leverage the same command line for debugging or other purposes. However this action must be always investigated

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_process_image_command_line contains "\WindowsSensor.exe" and action_process_image_command_line contains " /uninstall" and action_process_image_command_line contains " /quiet"))
```

## [HIGH] Unusual Child Process of dns.exe

Detects an unexpected process spawning from dns.exe which may indicate activity related to remote code execution or other forms of exploitation as seen in CVE-2020-1350 (SigRed)

author: Tim Rauch, Elastic (idea) | status: test | rule: `process_creation/proc_creation_win_dns_susp_child_process.yml` | id: `a4e3d776-f12e-42c2-8510-9e6ed1f43ec3` | tags: attack.persistence, attack.initial-access, attack.t1133

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (actor_process_image_path contains "\dns.exe" and (not action_process_image_path contains "\conhost.exe")))
```

## [HIGH] User Added To Highly Privileged Group

Detects addition of users to highly privileged groups via "Net" or "Add-LocalGroupMember".

author: Nasreddine Bencherchali (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_susp_add_user_privileged_group.yml` | id: `10fb649c-3600-4d37-b1e6-56ea90bb7e09` | tags: attack.privilege-escalation, attack.persistence, attack.t1098

False positives: Administrative activity that must be investigated

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (((action_process_image_command_line contains "localgroup " and action_process_image_command_line contains " /add") or (action_process_image_command_line contains "Add-LocalGroupMember " and action_process_image_command_line contains " -Group ")) and (action_process_image_command_line in ("*Group Policy Creator Owners*", "*Schema Admins*"))))
```

## [HIGH] User Added to Remote Desktop Users Group

Detects addition of users to the local Remote Desktop Users group via "Net" or "Add-LocalGroupMember".

author: Florian Roth (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_susp_add_user_remote_desktop_group.yml` | id: `ffa28e60-bdb1-46e0-9f82-05f7a61cc06e` | tags: attack.initial-access, attack.persistence, attack.lateral-movement, attack.t1133, attack.t1136.001, attack.t1021.001

False positives: Administrative activity

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (((action_process_image_command_line contains "localgroup " and action_process_image_command_line contains " /add") or (action_process_image_command_line contains "Add-LocalGroupMember " and action_process_image_command_line contains " -Group ")) and (action_process_image_command_line in ("*Remote Desktop Users*", "*Utilisateurs du Bureau à distance*", "*Usuarios de escritorio remoto*"))))
```

## [HIGH] Using SettingSyncHost.exe as LOLBin

Detects using SettingSyncHost.exe to run hijacked binary

author: Anton Kutepov, oscd.community | status: test | rule: `process_creation/proc_creation_win_lolbin_settingsynchost.yml` | id: `b2ddd389-f676-4ac4-845a-e00781a48e5f` | tags: attack.privilege-escalation, attack.persistence, attack.execution, attack.stealth, attack.t1574.008

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((not (action_process_image_path in ("C:\Windows\System32\*", "C:\Windows\SysWOW64\*"))) and (actor_process_command_line contains "cmd.exe /c" and actor_process_command_line contains "RoamDiag.cmd" and actor_process_command_line contains "-outputpath")))
```

## [HIGH] VeeamBackup Database Credentials Dump Via Sqlcmd.EXE

Detects dump of credentials in VeeamBackup dbo

author: frack113 | status: test | rule: `process_creation/proc_creation_win_sqlcmd_veeam_dump.yml` | id: `b57ba453-b384-4ab9-9f40-1038086b4e53` | tags: attack.collection, attack.t1005

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_process_image_path contains "\sqlcmd.exe" and (action_process_image_command_line contains "SELECT" and action_process_image_command_line contains "TOP" and action_process_image_command_line contains "[VeeamBackup].[dbo].[Credentials]")))
```

## [HIGH] Visual Basic Command Line Compiler Usage

Detects successful code compilation via Visual Basic Command Line Compiler that utilizes Windows Resource to Object Converter.

author: Ensar Şamil, @sblmsrsn, @oscd_initiative | status: test | rule: `process_creation/proc_creation_win_lolbin_visual_basic_compiler.yml` | id: `7b10f171-7f04-47c7-9fa2-5be43c76e535` | tags: attack.stealth, attack.t1027.004

False positives: Utilization of this tool should not be seen in enterprise environment

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (actor_process_image_path contains "\vbc.exe" and action_process_image_path contains "\cvtres.exe"))
```

## [HIGH] VolumeShadowCopy Symlink Creation Via Mklink

Shadow Copies storage symbolic link creation using operating systems utilities

author: Teymur Kheirkhabarov, oscd.community | status: stable | rule: `process_creation/proc_creation_win_cmd_mklink_shadow_copies_access_symlink.yml` | id: `40b19fa6-d835-400c-b301-41f3a2baacaf` | tags: attack.credential-access, attack.t1003.002, attack.t1003.003

False positives: Legitimate administrator working with shadow copies, access for backup purposes

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_process_image_command_line contains "mklink" and action_process_image_command_line contains "HarddiskVolumeShadowCopy"))
```

## [HIGH] Wab Execution From Non Default Location

Detects execution of wab.exe (Windows Contacts) and Wabmig.exe (Microsoft Address Book Import Tool) from non default locations as seen with bumblebee activity

author: Nasreddine Bencherchali (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_wab_execution_from_non_default_location.yml` | id: `395907ee-96e5-4666-af2e-2ca91688e151` | tags: attack.execution, attack.stealth

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((action_process_image_path in ("*\wab.exe", "*\wabmig.exe")) and (not (action_process_image_path in ("C:\Windows\WinSxS\*", "C:\Program Files\Windows Mail\*", "C:\Program Files (x86)\Windows Mail\*")))))
```

## [HIGH] Wab/Wabmig Unusual Parent Or Child Processes

Detects unusual parent or children of the wab.exe (Windows Contacts) and Wabmig.exe (Microsoft Address Book Import Tool) processes as seen being used with bumblebee activity

author: Nasreddine Bencherchali (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_wab_unusual_parents.yml` | id: `63d1ccc0-2a43-4f4b-9289-361b308991ff` | tags: attack.execution, attack.stealth

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (((actor_process_image_path in ("*\WmiPrvSE.exe", "*\svchost.exe", "*\dllhost.exe")) and (action_process_image_path in ("*\wab.exe", "*\wabmig.exe"))) or (actor_process_image_path in ("*\wab.exe", "*\wabmig.exe"))))
```

## [HIGH] Webshell Hacking Activity Patterns

Detects certain parent child patterns found in cases in which a web shell is used to perform certain credential dumping or exfiltration activities on a compromised system

author: Florian Roth (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_webshell_hacking.yml` | id: `4ebc877f-4612-45cb-b3a5-8e3834db36c9` | tags: attack.persistence, attack.discovery, attack.t1505.003, attack.t1018, attack.t1033, attack.t1087

False positives: Unlikely

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (((actor_process_image_path in ("*\caddy.exe", "*\httpd.exe", "*\nginx.exe", "*\php-cgi.exe", "*\w3wp.exe", "*\ws_tomcatservice.exe")) or ((actor_process_image_path in ("*\java.exe", "*\javaw.exe")) and (actor_process_image_path in ("*-tomcat-*", "*\tomcat*"))) or ((actor_process_image_path in ("*\java.exe", "*\javaw.exe")) and (action_process_image_command_line in ("*catalina.jar*", "*CATALINA_HOME*")))) and ((action_process_image_command_line contains "rundll32" and action_process_image_command_line contains "comsvcs") or (action_process_image_command_line contains " -hp" and action_process_image_command_line contains " a " and action_process_image_command_line contains " -m") or (action_process_image_command_line contains "net" and action_process_image_command_line contains " user " and action_process_image_command_line contains " /add") or (action_process_image_command_line contains "net" and action_process_image_command_line contains " localgroup " and action_process_image_command_line contains " administrators " and action_process_image_command_line contains "/add") or (action_process_image_path in ("*\ntdsutil.exe", "*\ldifde.exe", "*\adfind.exe", "*\procdump.exe", "*\Nanodump.exe", "*\vssadmin.exe", "*\fsutil.exe")) or (action_process_image_command_line in ("* -decode *", "* -NoP *", "* -W Hidden *", "* /decode *", "* /ticket:*", "* sekurlsa*", "*.dmp full*", "*.downloadfile(*", "*.downloadstring(*", "*FromBase64String*", "*process call create*", "*reg save *", "*whoami /priv*")))))
```

## [HIGH] Webshell Tool Reconnaissance Activity

Detects processes spawned from web servers (PHP, Tomcat, IIS, etc.) that perform reconnaissance looking for the existence of popular scripting tools (perl, python, wget) on the system via the help commands

author: Cian Heasley, Florian Roth (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_webshell_tool_recon.yml` | id: `f64e5c19-879c-4bae-b471-6d84c8339677` | tags: attack.persistence, attack.t1505.003

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (((actor_process_image_path in ("*\caddy.exe", "*\httpd.exe", "*\nginx.exe", "*\php-cgi.exe", "*\w3wp.exe", "*\ws_tomcatservice.exe")) or ((actor_process_image_path in ("*\java.exe", "*\javaw.exe")) and (actor_process_image_path in ("*-tomcat-*", "*\tomcat*"))) or ((actor_process_image_path in ("*\java.exe", "*\javaw.exe")) and (action_process_image_command_line in ("*CATALINA_HOME*", "*catalina.jar*")))) and (action_process_image_command_line in ("*perl --help*", "*perl -h*", "*python --help*", "*python -h*", "*python3 --help*", "*python3 -h*", "*wget --help*"))))
```

## [HIGH] WhoAmI as Parameter

Detects a suspicious process command line that uses whoami as first parameter (as e.g. used by EfsPotato)

author: Florian Roth (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_susp_whoami_as_param.yml` | id: `e9142d84-fbe0-401d-ac50-3e519fb00c89` | tags: attack.discovery, attack.t1033

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and action_process_image_command_line contains ".exe whoami")
```

## [HIGH] Windows Shell/Scripting Processes Spawning Suspicious Programs

Detects suspicious child processes of a Windows shell and scripting processes such as wscript, rundll32, powershell, mshta...etc.

author: Florian Roth (Nextron Systems), Tim Shelton | status: test | rule: `process_creation/proc_creation_win_susp_shell_spawn_susp_program.yml` | id: `3a6586ad-127a-4d3b-a677-1e6eacdf8fde` | tags: attack.execution, attack.stealth, attack.t1059.005, attack.t1059.001, attack.t1218

False positives: Administrative scripts; Microsoft SCCM

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (((actor_process_image_path in ("*\mshta.exe", "*\powershell.exe", "*\pwsh.exe", "*\rundll32.exe", "*\cscript.exe", "*\wscript.exe", "*\wmiprvse.exe", "*\regsvr32.exe")) and (action_process_image_path in ("*\schtasks.exe", "*\nslookup.exe", "*\certutil.exe", "*\bitsadmin.exe", "*\mshta.exe"))) and (not (action_process_cwd contains "\ccmcache\" or (actor_process_command_line in ("*\Program Files\Amazon\WorkSpacesConfig\Scripts\setup-scheduledtask.ps1*", "*\Program Files\Amazon\WorkSpacesConfig\Scripts\set-selfhealing.ps1*", "*\Program Files\Amazon\WorkSpacesConfig\Scripts\check-workspacehealth.ps1*", "*\nessus_*")) or action_process_image_command_line contains "\nessus_" or (actor_process_image_path contains "\mshta.exe" and action_process_image_path contains "\mshta.exe" and (actor_process_command_line contains "C:\MEM_Configmgr_" and actor_process_command_line contains "\splash.hta" and actor_process_command_line contains "{1E460BD7-F1C3-4B2E-88BF-4E770A288AF5}") and (action_process_image_command_line contains "C:\MEM_Configmgr_" and action_process_image_command_line contains "\SMSSETUP\BIN\" and action_process_image_command_line contains "\autorun.hta" and action_process_image_command_line contains "{1E460BD7-F1C3-4B2E-88BF-4E770A288AF5}"))))))
```

## [HIGH] Wusa.EXE Executed By Parent Process Located In Suspicious Location

Detects execution of the "wusa.exe" (Windows Update Standalone Installer) utility by a parent process that is located in a suspicious location.
Attackers could instantiate an instance of "wusa.exe" in order to bypass User Account Control (UAC). They can duplicate the access token from "wusa.exe" to gain elevated privileges.

author: X__Junior (Nextron Systems) | status: test | rule: `process_creation/proc_creation_win_wusa_susp_parent_execution.yml` | id: `ef64fc9c-a45e-43cc-8fd8-7d75d73b4c99` | tags: attack.execution

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_process_image_path contains "\wusa.exe" and ((actor_process_image_path in ("*:\Perflogs\*", "*:\Users\Public\*", "*:\Windows\Temp\*", "*\Appdata\Local\Temp\*", "*\Temporary Internet*")) or ((actor_process_image_path contains ":\Users\" and actor_process_image_path contains "\Favorites\") or (actor_process_image_path contains ":\Users\" and actor_process_image_path contains "\Favourites\") or (actor_process_image_path contains ":\Users\" and actor_process_image_path contains "\Contacts\") or (actor_process_image_path contains ":\Users\" and actor_process_image_path contains "\Pictures\"))) and (not action_process_image_command_line contains ".msu")))
```
