# Sigma hunts for Cortex XDR: windows-triage: registry_event

15 hunts, highest level first. Back to [index](README.md).

## [CRITICAL] Potential Credential Dumping Via LSASS SilentProcessExit Technique

Detects changes to the Registry in which a monitor program gets registered to dump the memory of the lsass.exe process

author: Florian Roth (Nextron Systems) | status: test | rule: `registry/registry_event/registry_event_silentprocessexit_lsass.yml` | id: `55e29995-75e7-451a-bef0-6225e2f13597` | tags: attack.credential-access, attack.t1003.001

False positives: Unlikely

```sql
config case_sensitive = false | preset=xdr_registry | filter event_type = ENUM.REGISTRY and (agent_os_type = ENUM.AGENT_OS_WINDOWS and action_registry_key_name contains "Microsoft\Windows NT\CurrentVersion\SilentProcessExit\lsass.exe")
```

## [CRITICAL] Sticky Key Like Backdoor Usage - Registry

Detects the usage and installation of a backdoor that uses an option to register a malicious debugger for built-in tools that are accessible in the login screen

author: Florian Roth (Nextron Systems), @twjackomo, Jonhnathan Ribeiro, oscd.community | status: test | rule: `registry/registry_event/registry_event_stickykey_like_backdoor.yml` | id: `baca5663-583c-45f9-b5dc-ea96a22ce542` | tags: attack.privilege-escalation, attack.persistence, attack.t1546.008

False positives: Unlikely

```sql
config case_sensitive = false | preset=xdr_registry | filter event_type = ENUM.REGISTRY and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_registry_key_name in ("*\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\sethc.exe\Debugger", "*\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\utilman.exe\Debugger", "*\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\osk.exe\Debugger", "*\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\Magnify.exe\Debugger", "*\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\Narrator.exe\Debugger", "*\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\DisplaySwitch.exe\Debugger", "*\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\atbroker.exe\Debugger", "*\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\HelpPane.exe\Debugger")))
```

## [CRITICAL] Windows Credential Editor Registry

Detects the use of Windows Credential Editor (WCE)

author: Florian Roth (Nextron Systems) | status: test | rule: `registry/registry_event/registry_event_hack_wce_reg.yml` | id: `a6b33c02-8305-488f-8585-03cb2a7763f2` | tags: attack.credential-access, attack.t1003.001, attack.s0005

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_registry | filter event_type = ENUM.REGISTRY and (agent_os_type = ENUM.AGENT_OS_WINDOWS and action_registry_key_name contains "Services\WCESERVICE\Start")
```

## [HIGH] CMSTP Execution Registry Event

Detects various indicators of Microsoft Connection Manager Profile Installer execution

author: Nik Seetharaman | status: stable | rule: `registry/registry_event/registry_event_cmstp_execution_by_registry.yml` | id: `b6d235fc-1d38-4b12-adbe-325f06728f37` | tags: attack.execution, attack.stealth, attack.t1218.003, attack.g0069

False positives: Legitimate CMSTP use (unlikely in modern enterprise environments)

```sql
config case_sensitive = false | preset=xdr_registry | filter event_type = ENUM.REGISTRY and (agent_os_type = ENUM.AGENT_OS_WINDOWS and action_registry_key_name contains "\cmmgr32.exe")
```

## [HIGH] Creation of a Local Hidden User Account by Registry

Sysmon registry detection of a local hidden user account.

author: Christian Burkard (Nextron Systems) | status: test | rule: `registry/registry_event/registry_event_add_local_hidden_user.yml` | id: `460479f3-80b7-42da-9c43-2cc1d54dbccd` | tags: attack.persistence, attack.t1136.001

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_registry | filter event_type = ENUM.REGISTRY and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_registry_key_name contains "\SAM\SAM\Domains\Account\Users\Names\" and action_registry_key_name contains "$\(Default)" and actor_process_image_path contains "\lsass.exe"))
```

## [HIGH] DLL Load via LSASS

Detects a method to load DLL via LSASS process using an undocumented Registry key

author: Florian Roth (Nextron Systems) | status: test | rule: `registry/registry_event/registry_event_susp_lsass_dll_load.yml` | id: `b3503044-60ce-4bf4-bbcb-e3db98788823` | tags: attack.privilege-escalation, attack.execution, attack.persistence, attack.t1547.008

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_registry | filter event_type = ENUM.REGISTRY and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((action_registry_key_name in ("*\CurrentControlSet\Services\NTDS\DirectoryServiceExtPt*", "*\CurrentControlSet\Services\NTDS\LsaDbExtPt*")) and (not (actor_process_image_path = "C:\Windows\system32\lsass.exe" and ((action_registry_value_name in ("%%systemroot%%\system32\ntdsa.dll", "%%systemroot%%\system32\lsadb.dll")) or (action_registry_data in ("%%systemroot%%\system32\ntdsa.dll", "%%systemroot%%\system32\lsadb.dll")))))))
```

## [HIGH] Esentutl Volume Shadow Copy Service Keys

Detects the volume shadow copy service initialization and processing via esentutl. Registry keys such as HKLM\\System\\CurrentControlSet\\Services\\VSS\\Diag\\VolSnap\\Volume are captured.

author: Roberto Rodriguez (Cyb3rWard0g), OTR (Open Threat Research) | status: test | rule: `registry/registry_event/registry_event_esentutl_volume_shadow_copy_service_keys.yml` | id: `5aad0995-46ab-41bd-a9ff-724f41114971` | tags: attack.credential-access, attack.t1003.002

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_registry | filter event_type = ENUM.REGISTRY and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((action_registry_key_name contains "System\CurrentControlSet\Services\VSS" and actor_process_image_path contains "esentutl.exe") and (not action_registry_key_name contains "System\CurrentControlSet\Services\VSS\Start")))
```

## [HIGH] NetNTLM Downgrade Attack - Registry

Detects NetNTLM downgrade attack

author: Florian Roth (Nextron Systems), wagga, Nasreddine Bencherchali (Splunk STRT) | status: test | rule: `registry/registry_event/registry_event_net_ntlm_downgrade.yml` | id: `d67572a0-e2ec-45d6-b8db-c100d14b8ef2` | tags: attack.persistence, attack.defense-impairment, attack.t1685, attack.t1112

False positives: Services or tools that set the values to more restrictive values

```sql
config case_sensitive = false | preset=xdr_registry | filter event_type = ENUM.REGISTRY and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((action_registry_key_name contains "SYSTEM\" and action_registry_key_name contains "ControlSet" and action_registry_key_name contains "\Control\Lsa") and ((action_registry_key_name contains "\lmcompatibilitylevel" and ((action_registry_value_name in ("DWORD (0x00000000)", "DWORD (0x00000001)", "DWORD (0x00000002)")) or (action_registry_data in ("DWORD (0x00000000)", "DWORD (0x00000001)", "DWORD (0x00000002)")))) or (action_registry_key_name contains "\NtlmMinClientSec" and ((action_registry_value_name in ("DWORD (0x00000000)", "DWORD (0x00000010)", "DWORD (0x00000020)", "DWORD (0x00000030)")) or (action_registry_data in ("DWORD (0x00000000)", "DWORD (0x00000010)", "DWORD (0x00000020)", "DWORD (0x00000030)")))) or action_registry_key_name contains "\RestrictSendingNTLMTraffic")))
```

## [HIGH] Potential Qakbot Registry Activity

Detects a registry key used by IceID in a campaign that distributes malicious OneNote files

author: Hieu Tran | status: test | rule: `registry/registry_event/registry_event_malware_qakbot_registry.yml` | id: `1c8e96cd-2bed-487d-9de0-b46c90cade56` | tags: attack.persistence, attack.defense-impairment, attack.t1112

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_registry | filter event_type = ENUM.REGISTRY and (agent_os_type = ENUM.AGENT_OS_WINDOWS and action_registry_key_name contains "\Software\firm\soft\Name")
```

## [HIGH] RedMimicry Winnti Playbook Registry Manipulation

Detects actions caused by the RedMimicry Winnti playbook

author: Alexander Rausch | status: test | rule: `registry/registry_event/registry_event_redmimicry_winnti_reg.yml` | id: `5b175490-b652-4b02-b1de-5b5b4083c5f8` | tags: attack.persistence, attack.defense-impairment, attack.t1112

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_registry | filter event_type = ENUM.REGISTRY and (agent_os_type = ENUM.AGENT_OS_WINDOWS and action_registry_key_name contains "HKLM\SOFTWARE\Microsoft\HTMLHelp\data")
```

## [HIGH] Suspicious Camera and Microphone Access

Detects Processes accessing the camera and microphone from suspicious folder

author: Den Iuzvyk | status: test | rule: `registry/registry_event/registry_event_susp_mic_cam_access.yml` | id: `62120148-6b7a-42be-8b91-271c04e281a3` | tags: attack.collection, attack.t1125, attack.t1123

False positives: Unlikely, there could be conferencing software running from a Temp folder accessing the devices

```sql
config case_sensitive = false | preset=xdr_registry | filter event_type = ENUM.REGISTRY and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((action_registry_key_name contains "\Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\" and action_registry_key_name contains "\NonPackaged") and (action_registry_key_name in ("*microphone*", "*webcam*")) and (action_registry_key_name in ("*:#Windows#Temp#*", "*:#$Recycle.bin#*", "*:#Temp#*", "*:#Users#Public#*", "*:#Users#Default#*", "*:#Users#Desktop#*"))))
```

## [HIGH] Suspicious Run Key from Download

Detects the suspicious RUN keys created by software located in Download or temporary Outlook/Internet Explorer directories

author: Florian Roth (Nextron Systems), Swachchhanda Shrawan Poude (Nextron Systems) | status: test | rule: `registry/registry_event/registry_event_susp_download_run_key.yml` | id: `9c5037d1-c568-49b3-88c7-9846a5bdc2be` | tags: attack.privilege-escalation, attack.persistence, attack.t1547.001

False positives: Software installers downloaded and used by users

```sql
config case_sensitive = false | preset=xdr_registry | filter event_type = ENUM.REGISTRY and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((actor_process_image_path in ("*\AppData\Local\Packages\Microsoft.Outlook_*", "*\AppData\Local\Microsoft\Olk\Attachments\*", "*\Downloads\*", "*\Temporary Internet Files\Content.Outlook\*", "*\Local Settings\Temporary Internet Files\*")) and (action_registry_key_name in ("*\Software\Microsoft\Windows\CurrentVersion\Run*", "*\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run*", "*\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run*"))))
```

## [HIGH] UAC Bypass Via Wsreset

Unfixed method for UAC bypass from Windows 10. WSReset.exe file associated with the Windows Store. It will run a binary file contained in a low-privilege registry.

author: oscd.community, Dmitry Uchakin | status: test | rule: `registry/registry_event/registry_event_bypass_via_wsreset.yml` | id: `6ea3bf32-9680-422d-9f50-e90716b12a66` | tags: attack.privilege-escalation, attack.t1548.002

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_registry | filter event_type = ENUM.REGISTRY and (agent_os_type = ENUM.AGENT_OS_WINDOWS and action_registry_key_name contains "\AppX82a6gwre4fdg3bt635tn5ctqjf8msdd2\Shell\open\command")
```

## [HIGH] WINEKEY Registry Modification

Detects potential malicious modification of run keys by winekey or team9 backdoor

author: omkar72 | status: test | rule: `registry/registry_event/registry_event_runkey_winekey.yml` | id: `b98968aa-dbc0-4a9c-ac35-108363cbf8d5` | tags: attack.privilege-escalation, attack.persistence, attack.t1547

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_registry | filter event_type = ENUM.REGISTRY and (agent_os_type = ENUM.AGENT_OS_WINDOWS and action_registry_key_name contains "Software\Microsoft\Windows\CurrentVersion\Run\Backup Mgr")
```

## [HIGH] Wdigest CredGuard Registry Modification

Detects potential malicious modification of the property value of IsCredGuardEnabled from
HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest to disable Cred Guard on a system.
This is usually used with UseLogonCredential to manipulate the caching credentials.

author: Roberto Rodriguez (Cyb3rWard0g), OTR (Open Threat Research) | status: test | rule: `registry/registry_event/registry_event_disable_wdigest_credential_guard.yml` | id: `1a2d6c47-75b0-45bd-b133-2c0be75349fd` | tags: attack.persistence, attack.defense-impairment, attack.t1112

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_registry | filter event_type = ENUM.REGISTRY and (agent_os_type = ENUM.AGENT_OS_WINDOWS and action_registry_key_name contains "\IsCredGuardEnabled")
```
