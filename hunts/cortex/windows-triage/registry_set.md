# Sigma hunts for Cortex XDR: windows-triage: registry_set

96 hunts, highest level first. Back to [index](README.md).

## [HIGH] Add Debugger Entry To Hangs Key For Persistence

Detects when an attacker adds a new "Debugger" value to the "Hangs" key in order to achieve persistence which will get invoked when an application crashes

author: Nasreddine Bencherchali (Nextron Systems) | status: test | rule: `registry/registry_set/registry_set_hangs_debugger_persistence.yml` | id: `833ef470-fa01-4631-a79b-6f291c9ac498` | tags: attack.persistence

False positives: This value is not set by default but could be rarly used by administrators

```sql
config case_sensitive = false | preset=xdr_registry | filter (event_type = ENUM.REGISTRY and event_sub_type = ENUM.REGISTRY_SET_VALUE) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and action_registry_key_name contains "\SOFTWARE\Microsoft\Windows\Windows Error Reporting\Hangs\Debugger")
```

## [HIGH] Antivirus Filter Driver Disallowed On Dev Drive - Registry

Detects activity that indicates a user disabling the ability for Antivirus mini filter to inspect a "Dev Drive".

author: @kostastsale, Nasreddine Bencherchali (Nextron Systems) | status: test | rule: `registry/registry_set/registry_set_devdrv_disallow_antivirus_filter.yml` | id: `31e124fb-5dc4-42a0-83b3-44a69c77b271` | tags: attack.defense-impairment, attack.t1685

False positives: Unlikely

```sql
config case_sensitive = false | preset=xdr_registry | filter (event_type = ENUM.REGISTRY and event_sub_type = ENUM.REGISTRY_SET_VALUE) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_registry_key_name contains "\FilterManager\FltmgrDevDriveAllowAntivirusFilter" and (action_registry_value_name = "DWORD (0x00000000)" or action_registry_data = "DWORD (0x00000000)")))
```

## [HIGH] Bypass UAC Using DelegateExecute

Bypasses User Account Control using a fileless method

author: frack113 | status: test | rule: `registry/registry_set/registry_set_bypass_uac_using_delegateexecute.yml` | id: `46dd5308-4572-4d12-aa43-8938f0184d4f` | tags: attack.privilege-escalation, attack.t1548.002

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_registry | filter (event_type = ENUM.REGISTRY and event_sub_type = ENUM.REGISTRY_SET_VALUE) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_registry_key_name contains "\open\command\DelegateExecute" and (action_registry_value_name = "(Empty)" or action_registry_data = "(Empty)")))
```

## [HIGH] Bypass UAC Using Event Viewer

Bypasses User Account Control using Event Viewer and a relevant Windows Registry modification

author: frack113 | status: test | rule: `registry/registry_set/registry_set_bypass_uac_using_eventviewer.yml` | id: `674202d0-b22a-4af4-ae5f-2eda1f3da1af` | tags: attack.privilege-escalation, attack.persistence, attack.t1547.010

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_registry | filter (event_type = ENUM.REGISTRY and event_sub_type = ENUM.REGISTRY_SET_VALUE) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_registry_key_name contains "_Classes\mscfile\shell\open\command\(Default)" and (not (action_registry_value_name contains "%SystemRoot%\system32\mmc.exe "%1" %" or action_registry_data contains "%SystemRoot%\system32\mmc.exe "%1" %"))))
```

## [HIGH] Bypass UAC Using SilentCleanup Task

Detects the setting of the environement variable "windir" to a non default value.
Attackers often abuse this variable in order to trigger a UAC bypass via the "SilentCleanup" task.
The SilentCleanup task located in %windir%\system32\cleanmgr.exe is an auto-elevated task that can be abused to elevate any file with administrator privileges without prompting UAC.

author: frack113, Nextron Systems | status: test | rule: `registry/registry_set/registry_set_bypass_uac_using_silentcleanup_task.yml` | id: `724ea201-6514-4f38-9739-e5973c34f49a` | tags: attack.privilege-escalation, attack.t1548.002

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_registry | filter (event_type = ENUM.REGISTRY and event_sub_type = ENUM.REGISTRY_SET_VALUE) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_registry_key_name contains "\Environment\windir" and (not (action_registry_value_name = "%SystemRoot%" or action_registry_data = "%SystemRoot%"))))
```

## [HIGH] COM Hijack via Sdclt

Detects changes to 'HKCU\Software\Classes\Folder\shell\open\command\DelegateExecute'

author: Omkar Gudhate | status: test | rule: `registry/registry_set/registry_set_comhijack_sdclt.yml` | id: `07743f65-7ec9-404a-a519-913db7118a8d` | tags: attack.persistence, attack.privilege-escalation, attack.t1546, attack.t1548

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_registry | filter (event_type = ENUM.REGISTRY and event_sub_type = ENUM.REGISTRY_SET_VALUE) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and action_registry_key_name contains "\Software\Classes\Folder\shell\open\command\DelegateExecute")
```

## [HIGH] Change User Account Associated with the FAX Service

Detect change of the user account associated with the FAX service to avoid the escalation problem.

author: frack113 | status: test | rule: `registry/registry_set/registry_set_fax_change_service_user.yml` | id: `e3fdf743-f05b-4051-990a-b66919be1743` | tags: attack.persistence, attack.defense-impairment, attack.t1112

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_registry | filter (event_type = ENUM.REGISTRY and event_sub_type = ENUM.REGISTRY_SET_VALUE) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_registry_key_name = "HKLM\System\CurrentControlSet\Services\Fax\ObjectName" and (not (action_registry_value_name contains "NetworkService" or action_registry_data contains "NetworkService"))))
```

## [HIGH] Change Winevt Channel Access Permission Via Registry

Detects tampering with the "ChannelAccess" registry key in order to change access to Windows event channel.

author: frack113 | status: test | rule: `registry/registry_set/registry_set_change_winevt_channelaccess.yml` | id: `7d9263bd-dc47-4a58-bc92-5474abab390c` | tags: attack.defense-impairment, attack.t1685.001

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_registry | filter (event_type = ENUM.REGISTRY and event_sub_type = ENUM.REGISTRY_SET_VALUE) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((action_registry_key_name contains "\Microsoft\Windows\CurrentVersion\WINEVT\Channels\" and action_registry_key_name contains "\ChannelAccess" and ((action_registry_value_name in ("*(A;;0x1;;;LA)*", "*(A;;0x1;;;SY)*", "*(A;;0x5;;;BA)*")) or (action_registry_data in ("*(A;;0x1;;;LA)*", "*(A;;0x1;;;SY)*", "*(A;;0x5;;;BA)*")))) and (not (actor_process_image_path = "C:\Windows\servicing\TrustedInstaller.exe" or (actor_process_image_path contains "C:\Windows\WinSxS\" and actor_process_image_path contains "\TiWorker.exe")))))
```

## [HIGH] Change the Fax Dll

Detect possible persistence using Fax DLL load when service restart

author: frack113 | status: test | rule: `registry/registry_set/registry_set_fax_dll_persistance.yml` | id: `9e3357ba-09d4-4fbd-a7c5-ad6386314513` | tags: attack.persistence, attack.defense-impairment, attack.t1112

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_registry | filter (event_type = ENUM.REGISTRY and event_sub_type = ENUM.REGISTRY_SET_VALUE) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((action_registry_key_name contains "\Software\Microsoft\Fax\Device Providers\" and action_registry_key_name contains "\ImageName") and (not (action_registry_value_name = "%systemroot%\system32\fxst30.dll" or action_registry_data = "%systemroot%\system32\fxst30.dll"))))
```

## [HIGH] Custom File Open Handler Executes PowerShell

Detects the abuse of custom file open handler, executing powershell

author: CD_R0M_ | status: test | rule: `registry/registry_set/registry_set_custom_file_open_handler_powershell_execution.yml` | id: `7530b96f-ad8e-431d-a04d-ac85cc461fdc` | tags: attack.stealth, attack.t1202

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_registry | filter (event_type = ENUM.REGISTRY and event_sub_type = ENUM.REGISTRY_SET_VALUE) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_registry_key_name contains "shell\open\command\" and ((action_registry_value_name contains "powershell" and action_registry_value_name contains "-command") or (action_registry_data contains "powershell" and action_registry_data contains "-command"))))
```

## [HIGH] DHCP Callout DLL Installation

Detects the installation of a Callout DLL via CalloutDlls and CalloutEnabled parameter in Registry, which can be used to execute code in context of the DHCP server (restart required)

author: Dimitrios Slamaris | status: test | rule: `registry/registry_set/registry_set_dhcp_calloutdll.yml` | id: `9d3436ef-9476-4c43-acca-90ce06bdf33a` | tags: attack.privilege-escalation, attack.persistence, attack.execution, attack.stealth, attack.defense-impairment, attack.t1574.001, attack.t1112

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_registry | filter (event_type = ENUM.REGISTRY and event_sub_type = ENUM.REGISTRY_SET_VALUE) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_registry_key_name in ("*\Services\DHCPServer\Parameters\CalloutDlls", "*\Services\DHCPServer\Parameters\CalloutEnabled")))
```

## [HIGH] Default RDP Port Changed to Non Standard Port

Detects changes to the default RDP port.
Remote desktop is a common feature in operating systems. It allows a user to log into a remote system using an interactive session with a graphical user interface.
Microsoft refers to its implementation of the Remote Desktop Protocol (RDP) as Remote Desktop Services (RDS).

author: frack113 | status: test | rule: `registry/registry_set/registry_set_change_rdp_port.yml` | id: `509e84b9-a71a-40e0-834f-05470369bd1e` | tags: attack.privilege-escalation, attack.persistence, attack.t1547.010

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_registry | filter (event_type = ENUM.REGISTRY and event_sub_type = ENUM.REGISTRY_SET_VALUE) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_registry_key_name contains "\Control\Terminal Server\WinStations\RDP-Tcp\PortNumber" and (not (action_registry_value_name = "DWORD (0x00000d3d)" or action_registry_data = "DWORD (0x00000d3d)"))))
```

## [HIGH] Directory Service Restore Mode(DSRM) Registry Value Tampering

Detects changes to "DsrmAdminLogonBehavior" registry value.
During a Domain Controller (DC) promotion, administrators create a Directory Services Restore Mode (DSRM) local administrator account with a password that rarely changes. The DSRM account is an “Administrator” account that logs in with the DSRM mode when the server is booting up to restore AD backups or recover the server from a failure.
Attackers could abuse DSRM account to maintain their persistence and access to the organization's Active Directory.
If the "DsrmAdminLogonBehavior" value is set to "0", the administrator account can only be used if the DC starts in DSRM.
If the "DsrmAdminLogonBehavior" value is set to "1", the administrator account can only be used if the local AD DS service is stopped.
If the "DsrmAdminLogonBehavior" value is set to "2", the administrator account can always be used.

author: Nischal Khadgi | status: test | rule: `registry/registry_set/registry_set_dsrm_tampering.yml` | id: `b61e87c0-50db-4b2e-8986-6a2be94b33b0` | tags: attack.credential-access, attack.persistence, attack.defense-impairment, attack.t1556

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_registry | filter (event_type = ENUM.REGISTRY and event_sub_type = ENUM.REGISTRY_SET_VALUE) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_registry_key_name contains "\Control\Lsa\DsrmAdminLogonBehavior" and (not (action_registry_value_name = "DWORD (0x00000000)" or action_registry_data = "DWORD (0x00000000)"))))
```

## [HIGH] Disable Macro Runtime Scan Scope

Detects tampering with the MacroRuntimeScanScope registry key to disable runtime scanning of enabled macros

author: Nasreddine Bencherchali (Nextron Systems) | status: test | rule: `registry/registry_set/registry_set_disable_macroruntimescanscope.yml` | id: `ab871450-37dc-4a3a-997f-6662aa8ae0f1` | tags: attack.defense-impairment

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_registry | filter (event_type = ENUM.REGISTRY and event_sub_type = ENUM.REGISTRY_SET_VALUE) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((action_registry_key_name contains "\SOFTWARE\" and action_registry_key_name contains "\Microsoft\Office\" and action_registry_key_name contains "\Common\Security") and action_registry_key_name contains "\MacroRuntimeScanScope" and (action_registry_value_name = "DWORD (0x00000000)" or action_registry_data = "DWORD (0x00000000)")))
```

## [HIGH] Disable PUA Protection on Windows Defender

Detects disabling Windows Defender PUA protection

author: Austin Songer @austinsonger | status: test | rule: `registry/registry_set/registry_set_disabled_pua_protection_on_microsoft_defender.yml` | id: `8ffc5407-52e3-478f-9596-0a7371eafe13` | tags: attack.defense-impairment, attack.t1685

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_registry | filter (event_type = ENUM.REGISTRY and event_sub_type = ENUM.REGISTRY_SET_VALUE) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_registry_key_name contains "\Policies\Microsoft\Windows Defender\PUAProtection" and (action_registry_value_name = "DWORD (0x00000000)" or action_registry_data = "DWORD (0x00000000)")))
```

## [HIGH] Disable Windows Defender Functionalities Via Registry Keys

Detects when attackers or tools disable Windows Defender functionalities via the Windows registry

author: AlertIQ, Ján Trenčanský, frack113, Nasreddine Bencherchali, Swachchhanda Shrawan Poudel | status: test | rule: `registry/registry_set/registry_set_windows_defender_tamper.yml` | id: `0eb46774-f1ab-4a74-8238-1155855f2263` | tags: attack.defense-impairment, attack.t1685

False positives: Administrator actions via the Windows Defender interface; Third party Antivirus

```sql
config case_sensitive = false | preset=xdr_registry | filter (event_type = ENUM.REGISTRY and event_sub_type = ENUM.REGISTRY_SET_VALUE) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((action_registry_key_name in ("*\SOFTWARE\Microsoft\Windows Defender\*", "*\SOFTWARE\Policies\Microsoft\Windows Defender Security Center\*", "*\SOFTWARE\Policies\Microsoft\Windows Defender\*")) and (((action_registry_key_name in ("*\DisableAntiSpyware", "*\DisableAntiVirus", "*\DisableBehaviorMonitoring", "*\DisableBlockAtFirstSeen", "*\DisableEnhancedNotifications", "*\DisableIntrusionPreventionSystem", "*\DisableIOAVProtection", "*\DisableOnAccessProtection", "*\DisableRealtimeMonitoring", "*\DisableScanOnRealtimeEnable", "*\DisableScriptScanning")) and (action_registry_value_name = "DWORD (0x00000001)" or action_registry_data = "DWORD (0x00000001)")) or ((action_registry_key_name in ("*\DisallowExploitProtectionOverride", "*\Features\TamperProtection", "*\MpEngine\MpEnablePus", "*\PUAProtection", "*\Signature Update\ForceUpdateFromMU", "*\SpyNet\SpynetReporting", "*\SpyNet\SubmitSamplesConsent", "*\Windows Defender Exploit Guard\Controlled Folder Access\EnableControlledFolderAccess")) and (action_registry_value_name = "DWORD (0x00000000)" or action_registry_data = "DWORD (0x00000000)"))) and (not (actor_process_image_path contains "C:\Program Files\Symantec\Symantec Endpoint Protection\" and actor_process_image_path contains "\sepWscSvc64.exe"))))
```

## [HIGH] Disabled Windows Defender Eventlog

Detects the disabling of the Windows Defender eventlog as seen in relation to Lockbit 3.0 infections

author: Florian Roth (Nextron Systems) | status: test | rule: `registry/registry_set/registry_set_disabled_microsoft_defender_eventlog.yml` | id: `fcddca7c-b9c0-4ddf-98da-e1e2d18b0157` | tags: attack.defense-impairment, attack.t1685

False positives: Other Antivirus software installations could cause Windows to disable that eventlog (unknown)

```sql
config case_sensitive = false | preset=xdr_registry | filter (event_type = ENUM.REGISTRY and event_sub_type = ENUM.REGISTRY_SET_VALUE) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_registry_key_name contains "\Microsoft\Windows\CurrentVersion\WINEVT\Channels\Microsoft-Windows-Windows Defender/Operational\Enabled" and (action_registry_value_name = "DWORD (0x00000000)" or action_registry_data = "DWORD (0x00000000)")))
```

## [HIGH] Driver Added To Disallowed Images In HVCI - Registry

Detects changes to the "HVCIDisallowedImages" registry value to potentially add a driver to the list, in order to prevent it from loading.

author: Nasreddine Bencherchali (Nextron Systems), Omar Khaled (@beacon_exe) | status: test | rule: `registry/registry_set/registry_set_hvci_disallowed_images.yml` | id: `555155a2-03bf-4fe7-af74-d176b3fdbe16` | tags: attack.stealth

False positives: Legitimate usage of this key would also trigger this. Investigate the driver being added and make sure its intended

```sql
config case_sensitive = false | preset=xdr_registry | filter (event_type = ENUM.REGISTRY and event_sub_type = ENUM.REGISTRY_SET_VALUE) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_registry_key_name contains "\Control\CI\" and action_registry_key_name contains "\HVCIDisallowedImages"))
```

## [HIGH] ETW Logging Disabled In .NET Processes - Sysmon Registry

Potential adversaries stopping ETW providers recording loaded .NET assemblies.

author: Roberto Rodriguez (Cyb3rWard0g), OTR (Open Threat Research) | status: test | rule: `registry/registry_set/registry_set_dot_net_etw_tamper.yml` | id: `bf4fc428-dcc3-4bbd-99fe-2422aeee2544` | tags: attack.persistence, attack.defense-impairment, attack.t1112, attack.t1685

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_registry | filter (event_type = ENUM.REGISTRY and event_sub_type = ENUM.REGISTRY_SET_VALUE) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((action_registry_key_name contains "SOFTWARE\Microsoft\.NETFramework\ETWEnabled" and (action_registry_value_name = "DWORD (0x00000000)" or action_registry_data = "DWORD (0x00000000)")) or ((action_registry_key_name in ("*\COMPlus_ETWEnabled", "*\COMPlus_ETWFlags")) and ((action_registry_value_name in (0, "DWORD (0x00000000)")) or (action_registry_data in (0, "DWORD (0x00000000)"))))))
```

## [HIGH] Enable LM Hash Storage

Detects changes to the "NoLMHash" registry value in order to allow Windows to store LM Hashes.
By setting this registry value to "0" (DWORD), Windows will be allowed to store a LAN manager hash of your password in Active Directory and local SAM databases.

author: Nasreddine Bencherchali (Nextron Systems) | status: test | rule: `registry/registry_set/registry_set_system_lsa_nolmhash.yml` | id: `c420410f-c2d8-4010-856b-dffe21866437` | tags: attack.persistence, attack.defense-impairment, attack.t1112

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_registry | filter (event_type = ENUM.REGISTRY and event_sub_type = ENUM.REGISTRY_SET_VALUE) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_registry_key_name contains "System\CurrentControlSet\Control\Lsa\NoLMHash" and (action_registry_value_name = "DWORD (0x00000000)" or action_registry_data = "DWORD (0x00000000)")))
```

## [HIGH] Execution DLL of Choice Using WAB.EXE

This rule detects that the path to the DLL written in the registry is different from the default one. Launched WAB.exe tries to load the DLL from Registry.

author: oscd.community, Natalia Shornikova | status: test | rule: `registry/registry_set/registry_set_wab_dllpath_reg_change.yml` | id: `fc014922-5def-4da9-a0fc-28c973f41bfb` | tags: attack.stealth, attack.t1218

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_registry | filter (event_type = ENUM.REGISTRY and event_sub_type = ENUM.REGISTRY_SET_VALUE) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_registry_key_name contains "\Software\Microsoft\WAB\DLLPath" and (not (action_registry_value_name = "%CommonProgramFiles%\System\wab32.dll" or action_registry_data = "%CommonProgramFiles%\System\wab32.dll"))))
```

## [HIGH] Hide Schedule Task Via Index Value Tamper

Detects when the "index" value of a scheduled task is modified from the registry
Which effectively hides it from any tooling such as "schtasks /query" (Read the referenced link for more information about the effects of this technique)

author: Nasreddine Bencherchali (Nextron Systems) | status: test | rule: `registry/registry_set/registry_set_hide_scheduled_task_via_index_tamper.yml` | id: `5b16df71-8615-4f7f-ac9b-6c43c0509e61` | tags: attack.defense-impairment, attack.t1685

False positives: Unlikely

```sql
config case_sensitive = false | preset=xdr_registry | filter (event_type = ENUM.REGISTRY and event_sub_type = ENUM.REGISTRY_SET_VALUE) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((action_registry_key_name contains "\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree\" and action_registry_key_name contains "Index") and (action_registry_value_name = "DWORD (0x00000000)" or action_registry_data = "DWORD (0x00000000)")))
```

## [HIGH] Hiding User Account Via SpecialAccounts Registry Key

Detects modifications to the registry key "HKLM\Software\Microsoft\Windows NT\CurrentVersion\Winlogon\SpecialAccounts\Userlist" where the value is set to "0" in order to hide user account from being listed on the logon screen.

author: Nasreddine Bencherchali (Nextron Systems), frack113 | status: test | rule: `registry/registry_set/registry_set_special_accounts.yml` | id: `f8aebc67-a56d-4ec9-9fbe-7b0e8b7b4efd` | tags: attack.stealth, attack.t1564.002

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_registry | filter (event_type = ENUM.REGISTRY and event_sub_type = ENUM.REGISTRY_SET_VALUE) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_registry_key_name contains "\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\SpecialAccounts\UserList" and (action_registry_value_name = "DWORD (0x00000000)" or action_registry_data = "DWORD (0x00000000)")))
```

## [HIGH] Hypervisor Enforced Paging Translation Disabled

Detects changes to the "DisableHypervisorEnforcedPagingTranslation" registry value. Where the it is set to "1" in order to disable the Hypervisor Enforced Paging Translation feature.

author: Nasreddine Bencherchali (Nextron Systems) | status: test | rule: `registry/registry_set/registry_set_deviceguard_hypervisorenforcedpagingtranslation_disabled.yml` | id: `7f2954d2-99c2-4d42-a065-ca36740f187b` | tags: attack.defense-impairment, attack.t1685

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_registry | filter (event_type = ENUM.REGISTRY and event_sub_type = ENUM.REGISTRY_SET_VALUE) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_registry_key_name contains "\DisableHypervisorEnforcedPagingTranslation" and (action_registry_value_name = "DWORD (0x00000001)" or action_registry_data = "DWORD (0x00000001)")))
```

## [HIGH] IE ZoneMap Setting Downgraded To MyComputer Zone For HTTP Protocols

Detects changes to Internet Explorer's (IE / Windows Internet properties) ZoneMap configuration of the "HTTP" and "HTTPS" protocols to point to the "My Computer" zone. This allows downloaded files from the Internet to be granted the same level of trust as files stored locally.

author: Nasreddine Bencherchali (Nextron Systems), Michael Haag (idea) | status: test | rule: `registry/registry_set/registry_set_ie_security_zone_protocol_defaults_downgrade.yml` | id: `3fd4c8d7-8362-4557-a8e6-83b29cc0d724` | tags: attack.stealth

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_registry | filter (event_type = ENUM.REGISTRY and event_sub_type = ENUM.REGISTRY_SET_VALUE) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_registry_key_name contains "\Microsoft\Windows\CurrentVersion\Internet Settings\ZoneMap\ProtocolDefaults" and (action_registry_key_name in ("*\http", "*\https")) and (action_registry_value_name contains "DWORD (0x00000000)" or action_registry_data contains "DWORD (0x00000000)")))
```

## [HIGH] Lolbas OneDriveStandaloneUpdater.exe Proxy Download

Detects setting a custom URL for OneDriveStandaloneUpdater.exe to download a file from the Internet without executing any
anomalous executables with suspicious arguments. The downloaded file will be in C:\Users\redacted\AppData\Local\Microsoft\OneDrive\StandaloneUpdaterreSignInSettingsConfig.json

author: frack113 | status: test | rule: `registry/registry_set/registry_set_lolbin_onedrivestandaloneupdater.yml` | id: `3aff0be0-7802-4a7e-a4fa-c60c74bc5e1d` | tags: attack.command-and-control, attack.t1105

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_registry | filter (event_type = ENUM.REGISTRY and event_sub_type = ENUM.REGISTRY_SET_VALUE) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and action_registry_key_name contains "\SOFTWARE\Microsoft\OneDrive\UpdateOfficeConfig\UpdateRingSettingURLFromOC")
```

## [HIGH] Lsass Full Dump Request Via DumpType Registry Settings

Detects the setting of the "DumpType" registry value to "2" which stands for a "Full Dump". Technique such as LSASS Shtinkering requires this value to be "2" in order to dump LSASS.

author: @pbssubhash | status: test | rule: `registry/registry_set/registry_set_lsass_usermode_dumping.yml` | id: `33efc23c-6ea2-4503-8cfe-bdf82ce8f719` | tags: attack.credential-access, attack.t1003.001

False positives: Legitimate application that needs to do a full dump of their process

```sql
config case_sensitive = false | preset=xdr_registry | filter (event_type = ENUM.REGISTRY and event_sub_type = ENUM.REGISTRY_SET_VALUE) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((action_registry_key_name in ("*\SOFTWARE\Microsoft\Windows\Windows Error Reporting\LocalDumps\DumpType*", "*\SOFTWARE\Microsoft\Windows\Windows Error Reporting\LocalDumps\lsass.exe\DumpType*")) and (action_registry_value_name = "DWORD (0x00000002)" or action_registry_data = "DWORD (0x00000002)")))
```

## [HIGH] Macro Enabled In A Potentially Suspicious Document

Detects registry changes to Office trust records where the path is located in a potentially suspicious location

author: Nasreddine Bencherchali (Nextron Systems) | status: test | rule: `registry/registry_set/registry_set_office_trust_record_susp_location.yml` | id: `a166f74e-bf44-409d-b9ba-ea4b2dd8b3cd` | tags: attack.persistence, attack.defense-impairment, attack.t1112

False positives: Unlikely

```sql
config case_sensitive = false | preset=xdr_registry | filter (event_type = ENUM.REGISTRY and event_sub_type = ENUM.REGISTRY_SET_VALUE) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_registry_key_name contains "\Security\Trusted Documents\TrustRecords" and (action_registry_key_name in ("*/AppData/Local/Microsoft/Windows/INetCache/*", "*/AppData/Local/Temp/*", "*/PerfLogs/*", "*C:/Users/Public/*", "*file:///D:/*", "*file:///E:/*"))))
```

## [HIGH] Microsoft Office Protected View Disabled

Detects changes to Microsoft Office protected view registry keys with which the attacker disables this feature.

author: frack113, Nasreddine Bencherchali (Nextron Systems) | status: test | rule: `registry/registry_set/registry_set_office_disable_protected_view_features.yml` | id: `a5c7a43f-6009-4a8c-80c5-32abf1c53ecc` | tags: attack.defense-impairment, attack.t1685

False positives: Unlikely

```sql
config case_sensitive = false | preset=xdr_registry | filter (event_type = ENUM.REGISTRY and event_sub_type = ENUM.REGISTRY_SET_VALUE) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((action_registry_key_name contains "\SOFTWARE\Microsoft\Office\" and action_registry_key_name contains "\Security\ProtectedView\") and (((action_registry_value_name = "DWORD (0x00000001)" or action_registry_data = "DWORD (0x00000001)") and (action_registry_key_name in ("*\DisableAttachementsInPV", "*\DisableInternetFilesInPV", "*\DisableIntranetCheck", "*\DisableUnsafeLocationsInPV"))) or ((action_registry_value_name = "DWORD (0x00000000)" or action_registry_data = "DWORD (0x00000000)") and (action_registry_key_name in ("*\enabledatabasefileprotectedview", "*\enableforeigntextfileprotectedview"))))))
```

## [HIGH] NET NGenAssemblyUsageLog Registry Key Tamper

Detects changes to the NGenAssemblyUsageLog registry key.
.NET Usage Log output location can be controlled by setting the NGenAssemblyUsageLog CLR configuration knob in the Registry or by configuring an environment variable (as described in the next section).
By simplify specifying an arbitrary value (e.g. fake output location or junk data) for the expected value, a Usage Log file for the .NET execution context will not be created.

author: frack113 | status: test | rule: `registry/registry_set/registry_set_net_cli_ngenassemblyusagelog.yml` | id: `28036918-04d3-423d-91c0-55ecf99fb892` | tags: attack.persistence, attack.defense-impairment, attack.t1112

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_registry | filter (event_type = ENUM.REGISTRY and event_sub_type = ENUM.REGISTRY_SET_VALUE) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and action_registry_key_name contains "SOFTWARE\Microsoft\.NETFramework\NGenAssemblyUsageLog")
```

## [HIGH] New DNS ServerLevelPluginDll Installed

Detects the installation of a DNS plugin DLL via ServerLevelPluginDll parameter in registry, which can be used to execute code in context of the DNS server (restart required)

author: Florian Roth (Nextron Systems) | status: test | rule: `registry/registry_set/registry_set_dns_server_level_plugin_dll.yml` | id: `e61e8a88-59a9-451c-874e-70fcc9740d67` | tags: attack.privilege-escalation, attack.persistence, attack.execution, attack.stealth, attack.defense-impairment, attack.t1574.001, attack.t1112

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_registry | filter (event_type = ENUM.REGISTRY and event_sub_type = ENUM.REGISTRY_SET_VALUE) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and action_registry_key_name contains "\services\DNS\Parameters\ServerLevelPluginDll")
```

## [HIGH] New File Association Using Exefile

Detects the abuse of the exefile handler in new file association. Used for bypass of security products.

author: Andreas Hunkeler (@Karneades) | status: test | rule: `registry/registry_set/registry_set_file_association_exefile.yml` | id: `44a22d59-b175-4f13-8c16-cbaef5b581ff` | tags: attack.stealth

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_registry | filter (event_type = ENUM.REGISTRY and event_sub_type = ENUM.REGISTRY_SET_VALUE) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_registry_key_name contains "Classes\." and (action_registry_value_name = "exefile" or action_registry_data = "exefile")))
```

## [HIGH] New Netsh Helper DLL Registered From A Suspicious Location

Detects changes to the Netsh registry key to add a new DLL value that is located on a suspicious location. This change might be an indication of a potential persistence attempt by adding a malicious Netsh helper

author: Nasreddine Bencherchali (Nextron Systems) | status: test | rule: `registry/registry_set/registry_set_netsh_help_dll_persistence_susp_location.yml` | id: `e7b18879-676e-4a0e-ae18-27039185a8e7` | tags: attack.privilege-escalation, attack.persistence, attack.t1546.007

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_registry | filter (event_type = ENUM.REGISTRY and event_sub_type = ENUM.REGISTRY_SET_VALUE) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_registry_key_name contains "\SOFTWARE\Microsoft\NetSh" and (((action_registry_value_name in ("*:\Perflogs\*", "*:\Users\Public\*", "*:\Windows\Temp\*", "*\AppData\Local\Temp\*", "*\Temporary Internet*")) or (action_registry_data in ("*:\Perflogs\*", "*:\Users\Public\*", "*:\Windows\Temp\*", "*\AppData\Local\Temp\*", "*\Temporary Internet*"))) or (((action_registry_value_name contains ":\Users\" and action_registry_value_name contains "\Favorites\") or (action_registry_data contains ":\Users\" and action_registry_data contains "\Favorites\")) or ((action_registry_value_name contains ":\Users\" and action_registry_value_name contains "\Favourites\") or (action_registry_data contains ":\Users\" and action_registry_data contains "\Favourites\")) or ((action_registry_value_name contains ":\Users\" and action_registry_value_name contains "\Contacts\") or (action_registry_data contains ":\Users\" and action_registry_data contains "\Contacts\")) or ((action_registry_value_name contains ":\Users\" and action_registry_value_name contains "\Pictures\") or (action_registry_data contains ":\Users\" and action_registry_data contains "\Pictures\"))))))
```

## [HIGH] New TimeProviders Registered With Uncommon DLL Name

Detects processes setting a new DLL in DllName in under HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\W32Time\TimeProvider.
Adversaries may abuse time providers to execute DLLs when the system boots.
The Windows Time service (W32Time) enables time synchronization across and within domains.

author: frack113 | status: test | rule: `registry/registry_set/registry_set_timeproviders_dllname.yml` | id: `e88a6ddc-74f7-463b-9b26-f69fc0d2ce85` | tags: attack.persistence, attack.privilege-escalation, attack.t1547.003

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_registry | filter (event_type = ENUM.REGISTRY and event_sub_type = ENUM.REGISTRY_SET_VALUE) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((action_registry_key_name contains "\Services\W32Time\TimeProviders" and action_registry_key_name contains "\DllName") and (not ((action_registry_value_name in ("%SystemRoot%\System32\vmictimeprovider.dll", "%systemroot%\system32\w32time.dll", "C:\Windows\SYSTEM32\w32time.DLL")) or (action_registry_data in ("%SystemRoot%\System32\vmictimeprovider.dll", "%systemroot%\system32\w32time.dll", "C:\Windows\SYSTEM32\w32time.DLL"))))))
```

## [HIGH] Office Macros Warning Disabled

Detects registry changes to Microsoft Office "VBAWarning" to a value of "1" which enables the execution of all macros, whether signed or unsigned.

author: Trent Liffick (@tliffick), Nasreddine Bencherchali (Nextron Systems) | status: test | rule: `registry/registry_set/registry_set_office_vba_warnings_tamper.yml` | id: `91239011-fe3c-4b54-9f24-15c86bb65913` | tags: attack.persistence, attack.defense-impairment, attack.t1112

False positives: Unlikely

```sql
config case_sensitive = false | preset=xdr_registry | filter (event_type = ENUM.REGISTRY and event_sub_type = ENUM.REGISTRY_SET_VALUE) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_registry_key_name contains "\Security\VBAWarnings" and (action_registry_value_name = "DWORD (0x00000001)" or action_registry_data = "DWORD (0x00000001)")))
```

## [HIGH] Outlook EnableUnsafeClientMailRules Setting Enabled - Registry

Detects an attacker trying to enable the outlook security setting "EnableUnsafeClientMailRules" which allows outlook to run applications or execute macros

author: Nasreddine Bencherchali (Nextron Systems) | status: test | rule: `registry/registry_set/registry_set_office_outlook_enable_unsafe_client_mail_rules.yml` | id: `6763c6c8-bd01-4687-bc8d-4fa52cf8ba08` | tags: attack.persistence, attack.defense-impairment, attack.t1112

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_registry | filter (event_type = ENUM.REGISTRY and event_sub_type = ENUM.REGISTRY_SET_VALUE) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_registry_key_name contains "\Outlook\Security\EnableUnsafeClientMailRules" and (action_registry_value_name = "DWORD (0x00000001)" or action_registry_data = "DWORD (0x00000001)")))
```

## [HIGH] Outlook Macro Execution Without Warning Setting Enabled

Detects the modification of Outlook security setting to allow unprompted execution of macros.

author: @ScoubiMtl | status: test | rule: `registry/registry_set/registry_set_office_outlook_enable_macro_execution.yml` | id: `e3b50fa5-3c3f-444e-937b-0a99d33731cd` | tags: attack.privilege-escalation, attack.persistence, attack.command-and-control, attack.t1137, attack.t1008, attack.t1546

False positives: Unlikely

```sql
config case_sensitive = false | preset=xdr_registry | filter (event_type = ENUM.REGISTRY and event_sub_type = ENUM.REGISTRY_SET_VALUE) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_registry_key_name contains "\Outlook\Security\Level" and (action_registry_value_name contains "0x00000001" or action_registry_data contains "0x00000001")))
```

## [HIGH] Persistence Via Hhctrl.ocx

Detects when an attacker modifies the registry value of the "hhctrl" to point to a custom binary

author: Nasreddine Bencherchali (Nextron Systems) | status: test | rule: `registry/registry_set/registry_set_hhctrl_persistence.yml` | id: `f10ed525-97fe-4fed-be7c-2feecca941b1` | tags: attack.persistence

False positives: Unlikely

```sql
config case_sensitive = false | preset=xdr_registry | filter (event_type = ENUM.REGISTRY and event_sub_type = ENUM.REGISTRY_SET_VALUE) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_registry_key_name contains "\CLSID\{52A2AAAE-085D-4187-97EA-8C30DB990436}\InprocServer32\(Default)" and (not (action_registry_value_name = "C:\Windows\System32\hhctrl.ocx" or action_registry_data = "C:\Windows\System32\hhctrl.ocx"))))
```

## [HIGH] Potential AMSI COM Server Hijacking

Detects changes to the AMSI come server registry key in order disable AMSI scanning functionalities. When AMSI attempts to starts its COM component, it will query its registered CLSID and return a non-existent COM server. This causes a load failure and prevents any scanning methods from being accessed, ultimately rendering AMSI useless

author: Nasreddine Bencherchali (Nextron Systems) | status: test | rule: `registry/registry_set/registry_set_amsi_com_hijack.yml` | id: `160d2780-31f7-4922-8b3a-efce30e63e96` | tags: attack.defense-impairment, attack.t1685

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_registry | filter (event_type = ENUM.REGISTRY and event_sub_type = ENUM.REGISTRY_SET_VALUE) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_registry_key_name contains "\CLSID\{fdb00e52-a214-4aa1-8fba-4357bb0072ec}\InProcServer32\(Default)" and (not (action_registry_value_name = "%windir%\system32\amsi.dll" or action_registry_data = "%windir%\system32\amsi.dll"))))
```

## [HIGH] Potential Attachment Manager Settings Associations Tamper

Detects tampering with attachment manager settings policies associations to lower the default file type risks (See reference for more information)

author: Nasreddine Bencherchali (Nextron Systems) | status: test | rule: `registry/registry_set/registry_set_policies_associations_tamper.yml` | id: `a9b6c011-ab69-4ddb-bc0a-c4f21c80ec47` | tags: attack.defense-impairment

False positives: Unlikely

```sql
config case_sensitive = false | preset=xdr_registry | filter (event_type = ENUM.REGISTRY and event_sub_type = ENUM.REGISTRY_SET_VALUE) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_registry_key_name contains "\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Associations\" and ((action_registry_key_name contains "\DefaultFileTypeRisk" and (action_registry_value_name = "DWORD (0x00006152)" or action_registry_data = "DWORD (0x00006152)")) or (action_registry_key_name contains "\LowRiskFileTypes" and ((action_registry_value_name in ("*.zip;*", "*.rar;*", "*.exe;*", "*.bat;*", "*.com;*", "*.cmd;*", "*.reg;*", "*.msi;*", "*.htm;*", "*.html;*")) or (action_registry_data in ("*.zip;*", "*.rar;*", "*.exe;*", "*.bat;*", "*.com;*", "*.cmd;*", "*.reg;*", "*.msi;*", "*.htm;*", "*.html;*")))))))
```

## [HIGH] Potential Attachment Manager Settings Attachments Tamper

Detects tampering with attachment manager settings policies attachments (See reference for more information)

author: Nasreddine Bencherchali (Nextron Systems) | status: test | rule: `registry/registry_set/registry_set_policies_attachments_tamper.yml` | id: `ee77a5db-b0f3-4be2-bfd4-b58be1c6b15a` | tags: attack.defense-impairment

False positives: Unlikely

```sql
config case_sensitive = false | preset=xdr_registry | filter (event_type = ENUM.REGISTRY and event_sub_type = ENUM.REGISTRY_SET_VALUE) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_registry_key_name contains "\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Attachments\" and ((action_registry_key_name contains "\HideZoneInfoOnProperties" and (action_registry_value_name = "DWORD (0x00000001)" or action_registry_data = "DWORD (0x00000001)")) or (action_registry_key_name contains "\SaveZoneInformation" and (action_registry_value_name = "DWORD (0x00000002)" or action_registry_data = "DWORD (0x00000002)")) or (action_registry_key_name contains "\ScanWithAntiVirus" and (action_registry_value_name = "DWORD (0x00000001)" or action_registry_data = "DWORD (0x00000001)")))))
```

## [HIGH] Potential AutoLogger Sessions Tampering

Detects tampering with autologger trace sessions which is a technique used by attackers to disable logging.
The AutoLogger event tracing session records events up that occur early in the operating system boot process.
Applications and device drivers can use the AutoLogger session to capture traces before the user logs in, and also used by security solutions as telemetry source.
Adversaries may disable these sessions to evade detection and prevent security monitoring of early boot activities and system events.

author: Nasreddine Bencherchali (Nextron Systems) | status: test | rule: `registry/registry_set/registry_set_disable_autologger_sessions.yml` | id: `f37b4bce-49d0-4087-9f5b-58bffda77316` | tags: attack.defense-impairment, attack.t1685.001

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_registry | filter (event_type = ENUM.REGISTRY and event_sub_type = ENUM.REGISTRY_SET_VALUE) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((action_registry_key_name contains "\Control\WMI\Autologger\" and ((action_registry_key_name in ("*\EventLog-*", "*\Defender*")) and (action_registry_key_name in ("*\Enabled", "*\Start")) and (action_registry_value_name = "DWORD (0x00000000)" or action_registry_data = "DWORD (0x00000000)"))) and (not (actor_process_image_path = "C:\Windows\system32\wevtutil.exe" or ((actor_process_image_path in ("C:\ProgramData\Microsoft\Windows Defender\Platform\*", "C:\Program Files\Windows Defender\*", "C:\Program Files (x86)\Windows Defender\*")) and actor_process_image_path contains "\MsMpEng.exe" and (action_registry_key_name in ("*\DefenderApiLogger\*", "*\DefenderAuditLogger\*")))))))
```

## [HIGH] Potential CobaltStrike Service Installations - Registry

Detects known malicious service installs that appear in cases in which a Cobalt Strike beacon elevates privileges or lateral movement.

author: Wojciech Lesicki | status: test | rule: `registry/registry_set/registry_set_cobaltstrike_service_installs.yml` | id: `61a7697c-cb79-42a8-a2ff-5f0cdfae0130` | tags: attack.persistence, attack.execution, attack.privilege-escalation, attack.lateral-movement, attack.t1021.002, attack.t1543.003, attack.t1569.002

False positives: Unlikely

```sql
config case_sensitive = false | preset=xdr_registry | filter (event_type = ENUM.REGISTRY and event_sub_type = ENUM.REGISTRY_SET_VALUE) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((action_registry_key_name contains "\System\CurrentControlSet\Services" or (action_registry_key_name contains "\System\ControlSet" and action_registry_key_name contains "\Services")) and (((action_registry_value_name contains "ADMIN$" and action_registry_value_name contains ".exe") or (action_registry_data contains "ADMIN$" and action_registry_data contains ".exe")) or ((action_registry_value_name contains "%COMSPEC%" and action_registry_value_name contains "start" and action_registry_value_name contains "powershell") or (action_registry_data contains "%COMSPEC%" and action_registry_data contains "start" and action_registry_data contains "powershell")))))
```

## [HIGH] Potential EventLog File Location Tampering

Detects tampering with EventLog service "file" key. In order to change the default location of an Evtx file. This technique is used to tamper with log collection and alerting

author: D3F7A5105 | status: test | rule: `registry/registry_set/registry_set_evtx_file_key_tamper.yml` | id: `0cb8d736-995d-4ce7-a31e-1e8d452a1459` | tags: attack.defense-impairment, attack.t1685.001

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_registry | filter (event_type = ENUM.REGISTRY and event_sub_type = ENUM.REGISTRY_SET_VALUE) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((action_registry_key_name contains "\SYSTEM\CurrentControlSet\Services\EventLog\" and action_registry_key_name contains "\File") and (not (action_registry_value_name contains "\System32\Winevt\Logs\" or action_registry_data contains "\System32\Winevt\Logs\"))))
```

## [HIGH] Potential PSFactoryBuffer COM Hijacking

Detects changes to the PSFactory COM InProcServer32 registry. This technique was used by RomCom to create persistence storing a malicious DLL.

author: BlackBerry Threat Research and Intelligence Team - @Joseliyo_Jstnk | status: test | rule: `registry/registry_set/registry_set_persistence_comhijack_psfactorybuffer.yml` | id: `243380fa-11eb-4141-af92-e14925e77c1b` | tags: attack.privilege-escalation, attack.persistence, attack.t1546.015

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_registry | filter (event_type = ENUM.REGISTRY and event_sub_type = ENUM.REGISTRY_SET_VALUE) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_registry_key_name contains "\CLSID\{c90250f3-4d7d-4991-9b69-a5c5bc1c2ae6}\InProcServer32\(Default)" and (not ((action_registry_value_name in ("%windir%\System32\ActXPrxy.dll", "C:\Windows\System32\ActXPrxy.dll")) or (action_registry_data in ("%windir%\System32\ActXPrxy.dll", "C:\Windows\System32\ActXPrxy.dll"))))))
```

## [HIGH] Potential Persistence Via App Paths Default Property

Detects changes to the "Default" property for keys located in the \Software\Microsoft\Windows\CurrentVersion\App Paths\ registry. Which might be used as a method of persistence
The entries found under App Paths are used primarily for the following purposes.
First, to map an application's executable file name to that file's fully qualified path.
Second, to prepend information to the PATH environment variable on a per-application, per-process basis.

author: Nasreddine Bencherchali (Nextron Systems) | status: test | rule: `registry/registry_set/registry_set_persistence_app_paths.yml` | id: `707e097c-e20f-4f67-8807-1f72ff4500d6` | tags: attack.privilege-escalation, attack.persistence, attack.t1546.012

False positives: Legitimate applications registering their binary from on of the suspicious locations mentioned above (tune it)

```sql
config case_sensitive = false | preset=xdr_registry | filter (event_type = ENUM.REGISTRY and event_sub_type = ENUM.REGISTRY_SET_VALUE) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_registry_key_name contains "\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths" and (action_registry_key_name in ("*(Default)", "*Path")) and ((action_registry_value_name in ("*\Users\Public*", "*\AppData\Local\Temp\*", "*\Windows\Temp\*", "*\Desktop\*", "*\Downloads\*", "*%temp%*", "*%tmp%*", "*iex*", "*Invoke-*", "*rundll32*", "*regsvr32*", "*mshta*", "*cscript*", "*wscript*", "*.bat*", "*.hta*", "*.dll*", "*.ps1*")) or (action_registry_data in ("*\Users\Public*", "*\AppData\Local\Temp\*", "*\Windows\Temp\*", "*\Desktop\*", "*\Downloads\*", "*%temp%*", "*%tmp%*", "*iex*", "*Invoke-*", "*rundll32*", "*regsvr32*", "*mshta*", "*cscript*", "*wscript*", "*.bat*", "*.hta*", "*.dll*", "*.ps1*")))))
```

## [HIGH] Potential Persistence Via AutodialDLL

Detects change the the "AutodialDLL" key which could be used as a persistence method to load custom DLL via the "ws2_32" library

author: Nasreddine Bencherchali (Nextron Systems) | status: test | rule: `registry/registry_set/registry_set_persistence_autodial_dll.yml` | id: `e6fe26ee-d063-4f5b-b007-39e90aaf50e3` | tags: attack.persistence

False positives: Unlikely

```sql
config case_sensitive = false | preset=xdr_registry | filter (event_type = ENUM.REGISTRY and event_sub_type = ENUM.REGISTRY_SET_VALUE) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and action_registry_key_name contains "\Services\WinSock2\Parameters\AutodialDLL")
```

## [HIGH] Potential Persistence Via CHM Helper DLL

Detects when an attacker modifies the registry key "HtmlHelp Author" to achieve persistence

author: Nasreddine Bencherchali (Nextron Systems) | status: test | rule: `registry/registry_set/registry_set_persistence_chm.yml` | id: `976dd1f2-a484-45ec-aa1d-0e87e882262b` | tags: attack.persistence

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_registry | filter (event_type = ENUM.REGISTRY and event_sub_type = ENUM.REGISTRY_SET_VALUE) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_registry_key_name in ("*\Software\Microsoft\HtmlHelp Author\Location*", "*\Software\WOW6432Node\Microsoft\HtmlHelp Author\Location*")))
```

## [HIGH] Potential Persistence Via DLLPathOverride

Detects when an attacker adds a new "DLLPathOverride" value to the "Natural Language" key in order to achieve persistence which will get invoked by "SearchIndexer.exe" process

author: Nasreddine Bencherchali (Nextron Systems) | status: test | rule: `registry/registry_set/registry_set_persistence_natural_language.yml` | id: `a1b1fd53-9c4a-444c-bae0-34a330fc7aa8` | tags: attack.persistence

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_registry | filter (event_type = ENUM.REGISTRY and event_sub_type = ENUM.REGISTRY_SET_VALUE) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_registry_key_name contains "\SYSTEM\CurrentControlSet\Control\ContentIndex\Language\" and (action_registry_key_name in ("*\StemmerDLLPathOverride*", "*\WBDLLPathOverride*", "*\StemmerClass*", "*\WBreakerClass*"))))
```

## [HIGH] Potential Persistence Via Excel Add-in - Registry

Detect potential persistence via the creation of an excel add-in (XLL) file to make it run automatically when Excel is started.

author: frack113 | status: test | rule: `registry/registry_set/registry_set_persistence_xll.yml` | id: `961e33d1-4f86-4fcf-80ab-930a708b2f82` | tags: attack.persistence, attack.t1137.006

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_registry | filter (event_type = ENUM.REGISTRY and event_sub_type = ENUM.REGISTRY_SET_VALUE) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_registry_key_name contains "Software\Microsoft\Office\" and action_registry_key_name contains "\Excel\Options" and (action_registry_value_name contains "/R " or action_registry_data contains "/R ") and (action_registry_value_name contains ".xll" or action_registry_data contains ".xll")))
```

## [HIGH] Potential Persistence Via GlobalFlags

Detects registry persistence technique using the GlobalFlags and SilentProcessExit keys

author: Karneades, Jonhnathan Ribeiro, Florian Roth | status: test | rule: `registry/registry_set/registry_set_persistence_globalflags.yml` | id: `36803969-5421-41ec-b92f-8500f79c23b0` | tags: attack.privilege-escalation, attack.persistence, attack.t1546.012

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_registry | filter (event_type = ENUM.REGISTRY and event_sub_type = ENUM.REGISTRY_SET_VALUE) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((action_registry_key_name contains "\Microsoft\Windows NT\CurrentVersion\" and action_registry_key_name contains "\Image File Execution Options\" and action_registry_key_name contains "\GlobalFlag") or ((action_registry_key_name contains "\Microsoft\Windows NT\CurrentVersion\" and action_registry_key_name contains "\SilentProcessExit\") and (action_registry_key_name in ("*\ReportingMode*", "*\MonitorProcess*")))))
```

## [HIGH] Potential Persistence Via LSA Extensions

Detects when an attacker modifies the "REG_MULTI_SZ" value named "Extensions" to include a custom DLL to achieve persistence via lsass.
The "Extensions" list contains filenames of DLLs being automatically loaded by lsass.exe. Each DLL has its InitializeLsaExtension() method called after loading.

author: Nasreddine Bencherchali (Nextron Systems) | status: test | rule: `registry/registry_set/registry_set_persistence_lsa_extension.yml` | id: `41f6531d-af6e-4c6e-918f-b946f2b85a36` | tags: attack.persistence

False positives: Unlikely

```sql
config case_sensitive = false | preset=xdr_registry | filter (event_type = ENUM.REGISTRY and event_sub_type = ENUM.REGISTRY_SET_VALUE) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and action_registry_key_name contains "\SYSTEM\CurrentControlSet\Control\LsaExtensionConfig\LsaSrv\Extensions")
```

## [HIGH] Potential Persistence Via Mpnotify

Detects when an attacker register a new SIP provider for persistence and defense evasion

author: Nasreddine Bencherchali (Nextron Systems) | status: test | rule: `registry/registry_set/registry_set_persistence_mpnotify.yml` | id: `92772523-d9c1-4c93-9547-b0ca500baba3` | tags: attack.persistence

False positives: Might trigger if a legitimate new SIP provider is registered. But this is not a common occurrence in an environment and should be investigated either way

```sql
config case_sensitive = false | preset=xdr_registry | filter (event_type = ENUM.REGISTRY and event_sub_type = ENUM.REGISTRY_SET_VALUE) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and action_registry_key_name contains "\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\mpnotify")
```

## [HIGH] Potential Persistence Via MyComputer Registry Keys

Detects modification to the "Default" value of the "MyComputer" key and subkeys to point to a custom binary that will be launched whenever the associated action is executed (see reference section for example)

author: Nasreddine Bencherchali (Nextron Systems) | status: test | rule: `registry/registry_set/registry_set_persistence_mycomputer.yml` | id: `8fbe98a8-8f9d-44f8-aa71-8c572e29ef06` | tags: attack.persistence

False positives: Unlikely but if you experience FPs add specific processes and locations you would like to monitor for

```sql
config case_sensitive = false | preset=xdr_registry | filter (event_type = ENUM.REGISTRY and event_sub_type = ENUM.REGISTRY_SET_VALUE) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_registry_key_name contains "\Microsoft\Windows\CurrentVersion\Explorer\MyComputer" and action_registry_key_name contains "(Default)"))
```

## [HIGH] Potential Persistence Via Outlook Home Page

Detects potential persistence activity via outlook home page.
An attacker can set a home page to achieve code execution and persistence by editing the WebView registry keys.

author: Tobias Michalski (Nextron Systems), David Bertho (@dbertho) & Eirik Sveen (@0xSV1), Storebrand | status: test | rule: `registry/registry_set/registry_set_persistence_outlook_homepage.yml` | id: `ddd171b5-2cc6-4975-9e78-f0eccd08cc76` | tags: attack.persistence, attack.defense-impairment, attack.t1112

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_registry | filter (event_type = ENUM.REGISTRY and event_sub_type = ENUM.REGISTRY_SET_VALUE) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((action_registry_key_name contains "\Software\Microsoft\Office\" and action_registry_key_name contains "\Outlook\WebView\") and action_registry_key_name contains "\URL"))
```

## [HIGH] Potential Persistence Via Outlook LoadMacroProviderOnBoot Setting

Detects the modification of Outlook setting "LoadMacroProviderOnBoot" which if enabled allows the automatic loading of any configured VBA project/module

author: Nasreddine Bencherchali (Nextron Systems) | status: test | rule: `registry/registry_set/registry_set_office_outlook_enable_load_macro_provider_on_boot.yml` | id: `396ae3eb-4174-4b9b-880e-dc0364d78a19` | tags: attack.privilege-escalation, attack.persistence, attack.command-and-control, attack.t1137, attack.t1008, attack.t1546

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_registry | filter (event_type = ENUM.REGISTRY and event_sub_type = ENUM.REGISTRY_SET_VALUE) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_registry_key_name contains "\Outlook\LoadMacroProviderOnBoot" and (action_registry_value_name contains "0x00000001" or action_registry_data contains "0x00000001")))
```

## [HIGH] Potential Persistence Via Outlook Today Page

Detects potential persistence activity via outlook today page.
An attacker can set a custom page to execute arbitrary code and link to it via the registry values "URL" and "UserDefinedUrl".

author: Tobias Michalski (Nextron Systems), David Bertho (@dbertho) & Eirik Sveen (@0xSV1), Storebrand | status: test | rule: `registry/registry_set/registry_set_persistence_outlook_todaypage.yml` | id: `487bb375-12ef-41f6-baae-c6a1572b4dd1` | tags: attack.persistence, attack.defense-impairment, attack.t1112

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_registry | filter (event_type = ENUM.REGISTRY and event_sub_type = ENUM.REGISTRY_SET_VALUE) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((action_registry_key_name contains "Software\Microsoft\Office\" and action_registry_key_name contains "\Outlook\Today\") and ((action_registry_key_name contains "\Stamp" and (action_registry_value_name = "DWORD (0x00000001)" or action_registry_data = "DWORD (0x00000001)")) or (action_registry_key_name in ("*\URL", "*\UserDefinedUrl"))) and (not ((actor_process_image_path in ("C:\Program Files\Common Files\Microsoft Shared\ClickToRun\*", "C:\Program Files\Common Files\Microsoft Shared\ClickToRun\Updates\*")) and actor_process_image_path contains "\OfficeClickToRun.exe"))))
```

## [HIGH] Potential Persistence Via Shim Database In Uncommon Location

Detects the installation of a new shim database where the file is located in a non-default location

author: Nasreddine Bencherchali (Nextron Systems) | status: test | rule: `registry/registry_set/registry_set_persistence_shim_database_uncommon_location.yml` | id: `6b6976a3-b0e6-4723-ac24-ae38a737af41` | tags: attack.privilege-escalation, attack.persistence, attack.t1546.011

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_registry | filter (event_type = ENUM.REGISTRY and event_sub_type = ENUM.REGISTRY_SET_VALUE) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((action_registry_key_name contains "\SOFTWARE\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\InstalledSDB\" and action_registry_key_name contains "\DatabasePath") and (not (action_registry_value_name contains ":\Windows\AppPatch\Custom" or action_registry_data contains ":\Windows\AppPatch\Custom"))))
```

## [HIGH] Potential Persistence Via TypedPaths

Detects modification addition to the 'TypedPaths' key in the user or admin registry from a non standard application. Which might indicate persistence attempt

author: Nasreddine Bencherchali (Nextron Systems) | status: test | rule: `registry/registry_set/registry_set_persistence_typed_paths.yml` | id: `086ae989-9ca6-4fe7-895a-759c5544f247` | tags: attack.persistence

False positives: Unlikely

```sql
config case_sensitive = false | preset=xdr_registry | filter (event_type = ENUM.REGISTRY and event_sub_type = ENUM.REGISTRY_SET_VALUE) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_registry_key_name contains "\Software\Microsoft\Windows\CurrentVersion\Explorer\TypedPaths\" and (not (actor_process_image_path in ("C:\Windows\explorer.exe", "C:\Windows\SysWOW64\explorer.exe")))))
```

## [HIGH] Potential Provisioning Registry Key Abuse For Binary Proxy Execution - REG

Detects potential abuse of the provisioning registry key for indirect command execution through "Provlaunch.exe".

author: Swachchhanda Shrawan Poudel | status: test | rule: `registry/registry_set/registry_set_provisioning_command_abuse.yml` | id: `7021255e-5db3-4946-a8b9-0ba7a4644a69` | tags: attack.stealth, attack.t1218

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_registry | filter (event_type = ENUM.REGISTRY and event_sub_type = ENUM.REGISTRY_SET_VALUE) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and action_registry_key_name contains "\SOFTWARE\Microsoft\Provisioning\Commands\")
```

## [HIGH] Potential Ransomware Activity Using LegalNotice Message

Detect changes to the "LegalNoticeCaption" or "LegalNoticeText" registry values where the message set contains keywords often used in ransomware ransom messages

author: frack113 | status: test | rule: `registry/registry_set/registry_set_legalnotice_susp_message.yml` | id: `8b9606c9-28be-4a38-b146-0e313cc232c1` | tags: attack.impact, attack.t1491.001

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_registry | filter (event_type = ENUM.REGISTRY and event_sub_type = ENUM.REGISTRY_SET_VALUE) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((action_registry_key_name in ("*\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\LegalNoticeCaption*", "*\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\LegalNoticeText*")) and ((action_registry_value_name in ("*encrypted*", "*Unlock-Password*", "*paying*")) or (action_registry_data in ("*encrypted*", "*Unlock-Password*", "*paying*")))))
```

## [HIGH] Potential Registry Persistence Attempt Via Windows Telemetry

Detects potential persistence behavior using the windows telemetry registry key.
Windows telemetry makes use of the binary CompatTelRunner.exe to run a variety of commands and perform the actual telemetry collections.
This binary was created to be easily extensible, and to that end, it relies on the registry to instruct on which commands to run.
The problem is, it will run any arbitrary command without restriction of location or type.

author: Lednyov Alexey, oscd.community, Sreeman | status: test | rule: `registry/registry_set/registry_set_telemetry_persistence.yml` | id: `73a883d0-0348-4be4-a8d8-51031c2564f8` | tags: attack.privilege-escalation, attack.execution, attack.persistence, attack.t1053.005

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_registry | filter (event_type = ENUM.REGISTRY and event_sub_type = ENUM.REGISTRY_SET_VALUE) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((action_registry_key_name contains "\SOFTWARE\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\TelemetryController\" and action_registry_key_name contains "\Command" and ((action_registry_value_name in ("*.bat*", "*.bin*", "*.cmd*", "*.dat*", "*.dll*", "*.exe*", "*.hta*", "*.jar*", "*.js*", "*.msi*", "*.ps*", "*.sh*", "*.vb*")) or (action_registry_data in ("*.bat*", "*.bin*", "*.cmd*", "*.dat*", "*.dll*", "*.exe*", "*.hta*", "*.jar*", "*.js*", "*.msi*", "*.ps*", "*.sh*", "*.vb*")))) and (not ((action_registry_value_name in ("*\system32\CompatTelRunner.exe*", "*\system32\DeviceCensus.exe*")) or (action_registry_data in ("*\system32\CompatTelRunner.exe*", "*\system32\DeviceCensus.exe*"))))))
```

## [HIGH] Potential Signing Bypass Via Windows Developer Features - Registry

Detects when the enablement of developer features such as "Developer Mode" or "Application Sideloading". Which allows the user to install untrusted packages.

author: Nasreddine Bencherchali (Nextron Systems) | status: test | rule: `registry/registry_set/registry_set_turn_on_dev_features.yml` | id: `b110ebaf-697f-4da1-afd5-b536fa27a2c1` | tags: attack.stealth

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_registry | filter (event_type = ENUM.REGISTRY and event_sub_type = ENUM.REGISTRY_SET_VALUE) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((action_registry_key_name in ("*\Microsoft\Windows\CurrentVersion\AppModelUnlock*", "*\Policies\Microsoft\Windows\Appx\*")) and (action_registry_key_name in ("*\AllowAllTrustedApps", "*\AllowDevelopmentWithoutDevLicense")) and (action_registry_value_name = "DWORD (0x00000001)" or action_registry_data = "DWORD (0x00000001)")))
```

## [HIGH] Potential WerFault ReflectDebugger Registry Value Abuse

Detects potential WerFault "ReflectDebugger" registry value abuse for persistence.

author: X__Junior | status: test | rule: `registry/registry_set/registry_set_persistence_reflectdebugger.yml` | id: `0cf2e1c6-8d10-4273-8059-738778f981ad` | tags: attack.stealth, attack.t1036.003

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_registry | filter (event_type = ENUM.REGISTRY and event_sub_type = ENUM.REGISTRY_SET_VALUE) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and action_registry_key_name contains "\Microsoft\Windows\Windows Error Reporting\Hangs\ReflectDebugger")
```

## [HIGH] Potentially Suspicious Command Executed Via Run Dialog Box - Registry

Detects execution of commands via the run dialog box on Windows by checking values of the "RunMRU" registry key.
This technique was seen being abused by threat actors to deceive users into pasting and executing malicious commands, often disguised as CAPTCHA verification steps.

author: Ahmed Farouk, Nasreddine Bencherchali | status: test | rule: `registry/registry_set/registry_set_runmru_susp_command_execution.yml` | id: `a7df0e9e-91a5-459a-a003-4cde67c2ff5d` | tags: attack.execution, attack.t1059.001

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_registry | filter (event_type = ENUM.REGISTRY and event_sub_type = ENUM.REGISTRY_SET_VALUE) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_registry_key_name contains "\Microsoft\Windows\CurrentVersion\Explorer\RunMRU" and ((((action_registry_value_name in ("*powershell*", "*pwsh*")) or (action_registry_data in ("*powershell*", "*pwsh*"))) and ((action_registry_value_name in ("* -e *", "* -ec *", "* -en *", "* -enc *", "* -enco*", "*ftp*", "*Hidden*", "*http*", "*iex*", "*Invoke-*")) or (action_registry_data in ("* -e *", "* -ec *", "* -en *", "* -enc *", "* -enco*", "*ftp*", "*Hidden*", "*http*", "*iex*", "*Invoke-*")))) or ((action_registry_value_name contains "wmic" or action_registry_data contains "wmic") and ((action_registry_value_name in ("*shadowcopy*", "*process call create*")) or (action_registry_data in ("*shadowcopy*", "*process call create*")))))))
```

## [HIGH] Potentially Suspicious ODBC Driver Registered

Detects the registration of a new ODBC driver where the driver is located in a potentially suspicious location

author: Nasreddine Bencherchali (Nextron Systems) | status: test | rule: `registry/registry_set/registry_set_odbc_driver_registered_susp.yml` | id: `e4d22291-f3d5-4b78-9a0c-a1fbaf32a6a4` | tags: attack.credential-access, attack.persistence, attack.t1003

False positives: Unlikely

```sql
config case_sensitive = false | preset=xdr_registry | filter (event_type = ENUM.REGISTRY and event_sub_type = ENUM.REGISTRY_SET_VALUE) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_registry_key_name contains "\SOFTWARE\ODBC\ODBCINST.INI\" and (action_registry_key_name in ("*\Driver", "*\Setup")) and ((action_registry_value_name in ("*:\PerfLogs\*", "*:\ProgramData\*", "*:\Temp\*", "*:\Users\Public\*", "*:\Windows\Registration\CRMLog*", "*:\Windows\System32\com\dmp\*", "*:\Windows\System32\FxsTmp\*", "*:\Windows\System32\Microsoft\Crypto\RSA\MachineKeys\*", "*:\Windows\System32\spool\drivers\color\*", "*:\Windows\System32\spool\PRINTERS\*", "*:\Windows\System32\spool\SERVERS\*", "*:\Windows\System32\Tasks_Migrated\*", "*:\Windows\System32\Tasks\Microsoft\Windows\SyncCenter\*", "*:\Windows\SysWOW64\com\dmp\*", "*:\Windows\SysWOW64\FxsTmp\*", "*:\Windows\SysWOW64\Tasks\Microsoft\Windows\PLA\System\*", "*:\Windows\SysWOW64\Tasks\Microsoft\Windows\SyncCenter\*", "*:\Windows\Tasks\*", "*:\Windows\Temp\*", "*:\Windows\Tracing\*", "*\AppData\Local\Temp\*", "*\AppData\Roaming\*")) or (action_registry_data in ("*:\PerfLogs\*", "*:\ProgramData\*", "*:\Temp\*", "*:\Users\Public\*", "*:\Windows\Registration\CRMLog*", "*:\Windows\System32\com\dmp\*", "*:\Windows\System32\FxsTmp\*", "*:\Windows\System32\Microsoft\Crypto\RSA\MachineKeys\*", "*:\Windows\System32\spool\drivers\color\*", "*:\Windows\System32\spool\PRINTERS\*", "*:\Windows\System32\spool\SERVERS\*", "*:\Windows\System32\Tasks_Migrated\*", "*:\Windows\System32\Tasks\Microsoft\Windows\SyncCenter\*", "*:\Windows\SysWOW64\com\dmp\*", "*:\Windows\SysWOW64\FxsTmp\*", "*:\Windows\SysWOW64\Tasks\Microsoft\Windows\PLA\System\*", "*:\Windows\SysWOW64\Tasks\Microsoft\Windows\SyncCenter\*", "*:\Windows\Tasks\*", "*:\Windows\Temp\*", "*:\Windows\Tracing\*", "*\AppData\Local\Temp\*", "*\AppData\Roaming\*")))))
```

## [HIGH] PowerShell Logging Disabled Via Registry Key Tampering

Detects changes to the registry for the currently logged-in user. In order to disable PowerShell module logging, script block logging or transcription and script execution logging

author: frack113 | status: test | rule: `registry/registry_set/registry_set_powershell_logging_disabled.yml` | id: `fecfd1a1-cc78-4313-a1ea-2ee2e8ec27a7` | tags: attack.stealth, attack.defense-impairment, attack.t1564.001, attack.t1112, attack.persistence

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_registry | filter (event_type = ENUM.REGISTRY and event_sub_type = ENUM.REGISTRY_SET_VALUE) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((action_registry_key_name in ("*\Microsoft\Windows\PowerShell\*", "*\Microsoft\PowerShellCore\*")) and (action_registry_key_name in ("*\ModuleLogging\EnableModuleLogging", "*\ScriptBlockLogging\EnableScriptBlockLogging", "*\ScriptBlockLogging\EnableScriptBlockInvocationLogging", "*\Transcription\EnableTranscripting", "*\Transcription\EnableInvocationHeader", "*\EnableScripts")) and (action_registry_value_name = "DWORD (0x00000000)" or action_registry_data = "DWORD (0x00000000)")))
```

## [HIGH] PowerShell as a Service in Registry

Detects that a powershell code is written to the registry as a service.

author: oscd.community, Natalia Shornikova | status: test | rule: `registry/registry_set/registry_set_powershell_as_service.yml` | id: `4a5f5a5e-ac01-474b-9b4e-d61298c9df1d` | tags: attack.execution, attack.t1569.002

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_registry | filter (event_type = ENUM.REGISTRY and event_sub_type = ENUM.REGISTRY_SET_VALUE) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_registry_key_name contains "\Services\" and action_registry_key_name contains "\ImagePath" and ((action_registry_value_name in ("*powershell*", "*pwsh*")) or (action_registry_data in ("*powershell*", "*pwsh*")))))
```

## [HIGH] Python Function Execution Security Warning Disabled In Excel - Registry

Detects changes to the registry value "PythonFunctionWarnings" that would prevent any warnings or alerts from showing when Python functions are about to be executed.
Threat actors could run malicious code through the new Microsoft Excel feature that allows Python to run within the spreadsheet.

author: Nasreddine Bencherchali (Nextron Systems), @Kostastsale | status: test | rule: `registry/registry_set/registry_set_office_disable_python_security_warnings.yml` | id: `17e53739-a1fc-4a62-b1b9-87711c2d5e44` | tags: attack.defense-impairment, attack.t1685

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_registry | filter (event_type = ENUM.REGISTRY and event_sub_type = ENUM.REGISTRY_SET_VALUE) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_registry_key_name contains "\Microsoft\Office\" and action_registry_key_name contains "\Excel\Security\PythonFunctionWarnings" and (action_registry_value_name = "DWORD (0x00000001)" or action_registry_data = "DWORD (0x00000001)")))
```

## [HIGH] RDP Sensitive Settings Changed

Detects tampering of RDP Terminal Service/Server sensitive settings.
Such as allowing unauthorized users access to a system via the 'fAllowUnsolicited' or enabling RDP via 'fDenyTSConnections', etc.

Below is a list of registry keys/values that are monitored by this rule:

- Shadow: Used to enable Remote Desktop shadowing, which allows an administrator to view or control a user's session.
- DisableRemoteDesktopAntiAlias: Disables anti-aliasing for remote desktop sessions.
- DisableSecuritySettings: Disables certain security settings for Remote Desktop connections.
- fAllowUnsolicited: Allows unsolicited remote assistance offers.
- fAllowUnsolicitedFullControl: Allows unsolicited remote assistance offers with full control.
- InitialProgram: Specifies a program to run automatically when a user logs on to a remote computer.
- ServiceDll: Used in RDP hijacking techniques to specify a custom DLL to be loaded by the Terminal Services service.
- SecurityLayer: Specifies the security layer used for RDP connections.

author: Samir Bousseaden, David ANDRE, Roberto Rodriguez @Cyb3rWard0g, Nasreddine Bencherchali | status: test | rule: `registry/registry_set/registry_set_terminal_server_tampering.yml` | id: `3f6b7b62-61aa-45db-96bd-9c31b36b653c` | tags: attack.persistence, attack.defense-impairment, attack.t1112

False positives: Some of the keys mentioned here could be modified by an administrator while setting group policy (it should be investigated either way)

```sql
config case_sensitive = false | preset=xdr_registry | filter (event_type = ENUM.REGISTRY and event_sub_type = ENUM.REGISTRY_SET_VALUE) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((((action_registry_key_name in ("*\Control\Terminal Server\*", "*\Windows NT\Terminal Services\*")) and action_registry_key_name contains "\Shadow" and ((action_registry_value_name in ("DWORD (0x00000001)", "DWORD (0x00000002)", "DWORD (0x00000003)", "DWORD (0x00000004)")) or (action_registry_data in ("DWORD (0x00000001)", "DWORD (0x00000002)", "DWORD (0x00000003)", "DWORD (0x00000004)")))) or ((action_registry_key_name in ("*\Control\Terminal Server\*", "*\Windows NT\Terminal Services\*")) and (action_registry_key_name in ("*\DisableRemoteDesktopAntiAlias", "*\DisableSecuritySettings", "*\fAllowUnsolicited", "*\fAllowUnsolicitedFullControl")) and (action_registry_value_name = "DWORD (0x00000001)" or action_registry_data = "DWORD (0x00000001)")) or (action_registry_key_name in ("*\Control\Terminal Server\InitialProgram*", "*\Control\Terminal Server\WinStations\RDP-Tcp\InitialProgram*", "*\services\TermService\Parameters\ServiceDll*", "*\Terminal Server\WinStations\RDP-Tcp\SecurityLayer*", "*\Windows NT\Terminal Services\InitialProgram*"))) and (not (action_registry_key_name contains "\SecurityLayer" and (action_registry_value_name = "DWORD (0x00000002)" or action_registry_data = "DWORD (0x00000002)")))))
```

## [HIGH] Registry Disable System Restore

Detects the modification of the registry to disable a system restore on the computer

author: frack113 | status: test | rule: `registry/registry_set/registry_set_disable_system_restore.yml` | id: `5de03871-5d46-4539-a82d-3aa992a69a83` | tags: attack.impact, attack.t1490

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_registry | filter (event_type = ENUM.REGISTRY and event_sub_type = ENUM.REGISTRY_SET_VALUE) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((action_registry_key_name in ("*\Policies\Microsoft\Windows NT\SystemRestore*", "*\Microsoft\Windows NT\CurrentVersion\SystemRestore*")) and (action_registry_key_name in ("*DisableConfig", "*DisableSR")) and (action_registry_value_name = "DWORD (0x00000001)" or action_registry_data = "DWORD (0x00000001)")))
```

## [HIGH] Registry Persistence via Explorer Run Key

Detects a possible persistence mechanism using RUN key for Windows Explorer and pointing to a suspicious folder

author: Florian Roth (Nextron Systems), oscd.community | status: test | rule: `registry/registry_set/registry_set_susp_reg_persist_explorer_run.yml` | id: `b7916c2a-fa2f-4795-9477-32b731f70f11` | tags: attack.privilege-escalation, attack.persistence, attack.t1547.001

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_registry | filter (event_type = ENUM.REGISTRY and event_sub_type = ENUM.REGISTRY_SET_VALUE) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_registry_key_name contains "\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run" and ((action_registry_value_name in ("*:\$Recycle.bin\*", "*:\ProgramData\*", "*:\Temp\*", "*:\Users\Default\*", "*:\Users\Public\*", "*:\Windows\Temp\*", "*\AppData\Local\Temp\*")) or (action_registry_data in ("*:\$Recycle.bin\*", "*:\ProgramData\*", "*:\Temp\*", "*:\Users\Default\*", "*:\Users\Public\*", "*:\Windows\Temp\*", "*\AppData\Local\Temp\*")))))
```

## [HIGH] Registry Persistence via Service in Safe Mode

Detects the modification of the registry to allow a driver or service to persist in Safe Mode.

author: frack113 | status: test | rule: `registry/registry_set/registry_set_add_load_service_in_safe_mode.yml` | id: `1547e27c-3974-43e2-a7d7-7f484fb928ec` | tags: attack.stealth, attack.t1564.001

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_registry | filter (event_type = ENUM.REGISTRY and event_sub_type = ENUM.REGISTRY_SET_VALUE) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (((action_registry_key_name in ("*\Control\SafeBoot\Minimal\*", "*\Control\SafeBoot\Network\*")) and action_registry_key_name contains "\(Default)" and (action_registry_value_name = "Service" or action_registry_data = "Service")) and (not ((actor_process_image_path = "C:\WINDOWS\system32\msiexec.exe" and (action_registry_key_name in ("*\Control\SafeBoot\Minimal\SAVService\(Default)", "*\Control\SafeBoot\Network\SAVService\(Default)"))) or (actor_process_image_path contains "\MBAMInstallerService.exe" and action_registry_key_name contains "\MBAMService\(Default)" and (action_registry_value_name = "Service" or action_registry_data = "Service")) or (actor_process_image_path = "C:\Hexnode\Hexnode Agent\Current\HexnodeAgent.exe" and (action_registry_key_name in ("*\Control\SafeBoot\Minimal\Hexnode Updater\(Default)", "*\Control\SafeBoot\Network\Hexnode Updater\(Default)", "*\Control\SafeBoot\Minimal\Hexnode Agent\(Default)", "*\Control\SafeBoot\Network\Hexnode Agent\(Default)")) and (action_registry_value_name = "Service" or action_registry_data = "Service"))))))
```

## [HIGH] RestrictedAdminMode Registry Value Tampering

Detects changes to the "DisableRestrictedAdmin" registry value in order to disable or enable RestrictedAdmin mode.
RestrictedAdmin mode prevents the transmission of reusable credentials to the remote system to which you connect using Remote Desktop.
This prevents your credentials from being harvested during the initial connection process if the remote server has been compromise

author: frack113 | status: test | rule: `registry/registry_set/registry_set_lsa_disablerestrictedadmin.yml` | id: `d6ce7ebd-260b-4323-9768-a9631c8d4db2` | tags: attack.persistence, attack.defense-impairment, attack.t1112

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_registry | filter (event_type = ENUM.REGISTRY and event_sub_type = ENUM.REGISTRY_SET_VALUE) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and action_registry_key_name contains "System\CurrentControlSet\Control\Lsa\DisableRestrictedAdmin")
```

## [HIGH] Running Chrome VPN Extensions via the Registry 2 VPN Extension

Running Chrome VPN Extensions via the Registry install 2 vpn extension

author: frack113 | status: test | rule: `registry/registry_set/registry_set_chrome_extension.yml` | id: `b64a026b-8deb-4c1d-92fd-98893209dff1` | tags: attack.initial-access, attack.persistence, attack.t1133

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_registry | filter (event_type = ENUM.REGISTRY and event_sub_type = ENUM.REGISTRY_SET_VALUE) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((action_registry_key_name contains "Software\Wow6432Node\Google\Chrome\Extensions" and action_registry_key_name contains "update_url") and (action_registry_key_name in ("*fdcgdnkidjaadafnichfpabhfomcebme*", "*fcfhplploccackoneaefokcmbjfbkenj*", "*bihmplhobchoageeokmgbdihknkjbknd*", "*gkojfkhlekighikafcpjkiklfbnlmeio*", "*jajilbjjinjmgcibalaakngmkilboobh*", "*gjknjjomckknofjidppipffbpoekiipm*", "*nabbmpekekjknlbkgpodfndbodhijjem*", "*kpiecbcckbofpmkkkdibbllpinceiihk*", "*nlbejmccbhkncgokjcmghpfloaajcffj*", "*omghfjlpggmjjaagoclmmobgdodcjboh*", "*bibjcjfmgapbfoljiojpipaooddpkpai*", "*mpcaainmfjjigeicjnlkdfajbioopjko*", "*jljopmgdobloagejpohpldgkiellmfnc*", "*lochiccbgeohimldjooaakjllnafhaid*", "*nhnfcgpcbfclhfafjlooihdfghaeinfc*", "*ookhnhpkphagefgdiemllfajmkdkcaim*", "*namfblliamklmeodpcelkokjbffgmeoo*", "*nbcojefnccbanplpoffopkoepjmhgdgh*", "*majdfhpaihoncoakbjgbdhglocklcgno*", "*lnfdmdhmfbimhhpaeocncdlhiodoblbd*", "*eppiocemhmnlbhjplcgkofciiegomcon*", "*cocfojppfigjeefejbpfmedgjbpchcng*", "*foiopecknacmiihiocgdjgbjokkpkohc*", "*hhdobjgopfphlmjbmnpglhfcgppchgje*", "*jgbaghohigdbgbolncodkdlpenhcmcge*", "*inligpkjkhbpifecbdjhmdpcfhnlelja*", "*higioemojdadgdbhbbbkfbebbdlfjbip*", "*hipncndjamdcmphkgngojegjblibadbe*", "*iolonopooapdagdemdoaihahlfkncfgg*", "*nhfjkakglbnnpkpldhjmpmmfefifedcj*", "*jpgljfpmoofbmlieejglhonfofmahini*", "*fgddmllnllkalaagkghckoinaemmogpe*", "*ejkaocphofnobjdedneohbbiilggdlbi*", "*keodbianoliadkoelloecbhllnpiocoi*", "*hoapmlpnmpaehilehggglehfdlnoegck*", "*poeojclicodamonabcabmapamjkkmnnk*", "*dfkdflfgjdajbhocmfjolpjbebdkcjog*", "*kcdahmgmaagjhocpipbodaokikjkampi*", "*klnkiajpmpkkkgpgbogmcgfjhdoljacg*", "*lneaocagcijjdpkcabeanfpdbmapcjjg*", "*pgfpignfckbloagkfnamnolkeaecfgfh*", "*jplnlifepflhkbkgonidnobkakhmpnmh*", "*jliodmnojccaloajphkingdnpljdhdok*", "*hnmpcagpplmpfojmgmnngilcnanddlhb*", "*ffbkglfijbcbgblgflchnbphjdllaogb*", "*kcndmbbelllkmioekdagahekgimemejo*", "*jdgilggpfmjpbodmhndmhojklgfdlhob*", "*bihhflimonbpcfagfadcnbbdngpopnjb*", "*ppajinakbfocjfnijggfndbdmjggcmde*", "*oofgbpoabipfcfjapgnbbjjaenockbdp*", "*bhnhkdgoefpmekcgnccpnhjfdgicfebm*", "*knmmpciebaoojcpjjoeonlcjacjopcpf*", "*dhadilbmmjiooceioladdphemaliiobo*", "*jedieiamjmoflcknjdjhpieklepfglin*", "*mhngpdlhojliikfknhfaglpnddniijfh*", "*omdakjcmkglenbhjadbccaookpfjihpa*", "*npgimkapccfidfkfoklhpkgmhgfejhbj*", "*akeehkgglkmpapdnanoochpfmeghfdln*", "*gbmdmipapolaohpinhblmcnpmmlgfgje*", "*aigmfoeogfnljhnofglledbhhfegannp*", "*cgojmfochfikphincbhokimmmjenhhgk*", "*ficajfeojakddincjafebjmfiefcmanc*", "*ifnaibldjfdmaipaddffmgcmekjhiloa*", "*jbnmpdkcfkochpanomnkhnafobppmccn*", "*apcfdffemoinopelidncddjbhkiblecc*", "*mjolnodfokkkaichkcjipfgblbfgojpa*", "*oifjbnnafapeiknapihcmpeodaeblbkn*", "*plpmggfglncceinmilojdkiijhmajkjh*", "*mjnbclmflcpookeapghfhapeffmpodij*", "*bblcccknbdbplgmdjnnikffefhdlobhp*", "*aojlhgbkmkahabcmcpifbolnoichfeep*", "*lcmammnjlbmlbcaniggmlejfjpjagiia*", "*knajdeaocbpmfghhmijicidfcmdgbdpm*", "*bdlcnpceagnkjnjlbbbcepohejbheilk*", "*edknjdjielmpdlnllkdmaghlbpnmjmgb*", "*eidnihaadmmancegllknfbliaijfmkgo*", "*ckiahbcmlmkpfiijecbpflfahoimklke*", "*macdlemfnignjhclfcfichcdhiomgjjb*", "*chioafkonnhbpajpengbalkececleldf*", "*amnoibeflfphhplmckdbiajkjaoomgnj*", "*llbhddikeonkpbhpncnhialfbpnilcnc*", "*pcienlhnoficegnepejpfiklggkioccm*", "*iocnglnmfkgfedpcemdflhkchokkfeii*", "*igahhbkcppaollcjeaaoapkijbnphfhb*", "*njpmifchgidinihmijhcfpbdmglecdlb*", "*ggackgngljinccllcmbgnpgpllcjepgc*", "*kchocjcihdgkoplngjemhpplmmloanja*", "*bnijmipndnicefcdbhgcjoognndbgkep*", "*lklekjodgannjcccdlbicoamibgbdnmi*", "*dbdbnchagbkhknegmhgikkleoogjcfge*", "*egblhcjfjmbjajhjhpmnlekffgaemgfh*", "*ehbhfpfdkmhcpaehaooegfdflljcnfec*", "*bkkgdjpomdnfemhhkalfkogckjdkcjkg*", "*almalgbpmcfpdaopimbdchdliminoign*", "*akkbkhnikoeojlhiiomohpdnkhbkhieh*", "*gbfgfbopcfokdpkdigfmoeaajfmpkbnh*", "*bniikohfmajhdcffljgfeiklcbgffppl*", "*lejgfmmlngaigdmmikblappdafcmkndb*", "*ffhhkmlgedgcliajaedapkdfigdobcif*", "*gcknhkkoolaabfmlnjonogaaifnjlfnp*", "*pooljnboifbodgifngpppfklhifechoe*", "*fjoaledfpmneenckfbpdfhkmimnjocfa*", "*aakchaleigkohafkfjfjbblobjifikek*", "*dpplabbmogkhghncfbfdeeokoefdjegm*", "*padekgcemlokbadohgkifijomclgjgif*", "*bfidboloedlamgdmenmlbipfnccokknp*"))))
```

## [HIGH] Service Binary in Suspicious Folder

Detect the creation of a service with a service binary located in a suspicious directory

author: Florian Roth (Nextron Systems), frack113 | status: test | rule: `registry/registry_set/registry_set_creation_service_susp_folder.yml` | id: `a07f0359-4c90-4dc4-a681-8ffea40b4f47` | tags: attack.persistence, attack.defense-impairment, attack.t1112

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_registry | filter (event_type = ENUM.REGISTRY and event_sub_type = ENUM.REGISTRY_SET_VALUE) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (((action_registry_key_name contains "HKLM\System\CurrentControlSet\Services\" and action_registry_key_name contains "\Start" and (actor_process_image_path in ("*\Users\Public\*", "*\Perflogs\*", "*\ADMIN$\*", "*\Temp\*")) and ((action_registry_value_name in ("DWORD (0x00000000)", "DWORD (0x00000001)", "DWORD (0x00000002)")) or (action_registry_data in ("DWORD (0x00000000)", "DWORD (0x00000001)", "DWORD (0x00000002)")))) or (action_registry_key_name contains "HKLM\System\CurrentControlSet\Services\" and action_registry_key_name contains "\ImagePath" and ((action_registry_value_name in ("*\Users\Public\*", "*\Perflogs\*", "*\ADMIN$\*", "*\Temp\*")) or (action_registry_data in ("*\Users\Public\*", "*\Perflogs\*", "*\ADMIN$\*", "*\Temp\*"))))) and (not ((actor_process_image_path contains "\Common Files\" and actor_process_image_path contains "\Temp\") or (action_registry_key_name contains "\CurrentControlSet\Services\MBAMInstallerService\ImagePath" and (action_registry_value_name contains "\AppData\Local\Temp\MBAMInstallerService.exe"" or action_registry_data contains "\AppData\Local\Temp\MBAMInstallerService.exe"") and actor_process_image_path = "C:\Windows\system32\services.exe")))))
```

## [HIGH] Suspicious Application Allowed Through Exploit Guard

Detects applications being added to the "allowed applications" list of exploit guard in order to bypass controlled folder settings

author: Nasreddine Bencherchali (Nextron Systems) | status: test | rule: `registry/registry_set/registry_set_exploit_guard_susp_allowed_apps.yml` | id: `42205c73-75c8-4a63-9db1-e3782e06fda0` | tags: attack.defense-impairment, attack.t1685

False positives: Unlikely

```sql
config case_sensitive = false | preset=xdr_registry | filter (event_type = ENUM.REGISTRY and event_sub_type = ENUM.REGISTRY_SET_VALUE) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_registry_key_name contains "SOFTWARE\Microsoft\Windows Defender\Windows Defender Exploit Guard\Controlled Folder Access\AllowedApplications" and (action_registry_key_name in ("*\Users\Public\*", "*\AppData\Local\Temp\*", "*\Desktop\*", "*\PerfLogs\*", "*\Windows\Temp\*"))))
```

## [HIGH] Suspicious Environment Variable Has Been Registered

Detects the creation of user-specific or system-wide environment variables via the registry. Which contains suspicious commands and strings

author: Nasreddine Bencherchali (Nextron Systems) | status: test | rule: `registry/registry_set/registry_set_suspicious_env_variables.yml` | id: `966315ef-c5e1-4767-ba25-fce9c8de3660` | tags: attack.persistence, attack.stealth

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_registry | filter (event_type = ENUM.REGISTRY and event_sub_type = ENUM.REGISTRY_SET_VALUE) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_registry_key_name contains "\Environment\" and (((action_registry_value_name in ("powershell", "pwsh")) or (action_registry_data in ("powershell", "pwsh"))) or ((action_registry_value_name in ("*\AppData\Local\Temp\*", "*C:\Users\Public\*", "*TVqQAAMAAAAEAAAA*", "*TVpQAAIAAAAEAA8A*", "*TVqAAAEAAAAEABAA*", "*TVoAAAAAAAAAAAAA*", "*TVpTAQEAAAAEAAAA*", "*SW52b2tlL*", "*ludm9rZS*", "*JbnZva2Ut*", "*SQBuAHYAbwBrAGUALQ*", "*kAbgB2AG8AawBlAC0A*", "*JAG4AdgBvAGsAZQAtA*")) or (action_registry_data in ("*\AppData\Local\Temp\*", "*C:\Users\Public\*", "*TVqQAAMAAAAEAAAA*", "*TVpQAAIAAAAEAA8A*", "*TVqAAAEAAAAEABAA*", "*TVoAAAAAAAAAAAAA*", "*TVpTAQEAAAAEAAAA*", "*SW52b2tlL*", "*ludm9rZS*", "*JbnZva2Ut*", "*SQBuAHYAbwBrAGUALQ*", "*kAbgB2AG8AawBlAC0A*", "*JAG4AdgBvAGsAZQAtA*"))) or ((action_registry_value_name in ("SUVY*", "SQBFAF*", "SQBuAH*", "cwBhA*", "aWV4*", "aQBlA*", "R2V0*", "dmFy*", "dgBhA*", "dXNpbm*", "H4sIA*", "Y21k*", "cABhAH*", "Qzpc*", "Yzpc*")) or (action_registry_data in ("SUVY*", "SQBFAF*", "SQBuAH*", "cwBhA*", "aWV4*", "aQBlA*", "R2V0*", "dmFy*", "dgBhA*", "dXNpbm*", "H4sIA*", "Y21k*", "cABhAH*", "Qzpc*", "Yzpc*"))))))
```

## [HIGH] Suspicious Execution Of Renamed Sysinternals Tools - Registry

Detects the creation of the "accepteula" key related to the Sysinternals tools being created from executables with the wrong name (e.g. a renamed Sysinternals tool)

author: Nasreddine Bencherchali (Nextron Systems) | status: test | rule: `registry/registry_set/registry_set_pua_sysinternals_renamed_execution_via_eula.yml` | id: `f50f3c09-557d-492d-81db-9064a8d4e211` | tags: attack.resource-development, attack.t1588.002

False positives: Unlikely

```sql
config case_sensitive = false | preset=xdr_registry | filter (event_type = ENUM.REGISTRY and event_sub_type = ENUM.REGISTRY_SET_VALUE) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (((action_registry_key_name in ("*\Active Directory Explorer*", "*\Handle*", "*\LiveKd*", "*\ProcDump*", "*\Process Explorer*", "*\PsExec*", "*\PsLoggedon*", "*\PsLoglist*", "*\PsPasswd*", "*\PsPing*", "*\PsService*", "*\SDelete*")) and action_registry_key_name contains "\EulaAccepted") and (not (actor_process_image_path in ("*\ADExplorer.exe", "*\ADExplorer64.exe", "*\ADExplorer64a.exe", "*\handle.exe", "*\handle64.exe", "*\handle64a.exe", "*\livekd.exe", "*\livekd64.exe", "*\procdump.exe", "*\procdump64.exe", "*\procdump64a.exe", "*\procexp.exe", "*\procexp64.exe", "*\procexp64a.exe", "*\PsExec.exe", "*\PsExec64.exe", "*\PsExec64a.exe", "*\PsLoggedon.exe", "*\PsLoggedon64.exe", "*\psloglist.exe", "*\psloglist64.exe", "*\psloglist64a.exe", "*\pspasswd.exe", "*\pspasswd64.exe", "*\pspasswd64a.exe", "*\PsPing.exe", "*\PsPing64.exe", "*\PsPing64a.exe", "*\PsService.exe", "*\PsService64.exe", "*\PsService64a.exe", "*\sdelete.exe")))))
```

## [HIGH] Suspicious Path In Keyboard Layout IME File Registry Value

Detects usage of Windows Input Method Editor (IME) keyboard layout feature, which allows an attacker to load a DLL into the process after sending the WM_INPUTLANGCHANGEREQUEST message.
Before doing this, the client needs to register the DLL in a special registry key that is assumed to implement this keyboard layout. This registry key should store a value named "Ime File" with a DLL path.
IMEs are essential for languages that have more characters than can be represented on a standard keyboard, such as Chinese, Japanese, and Korean.

author: X__Junior (Nextron Systems) | status: test | rule: `registry/registry_set/registry_set_ime_suspicious_paths.yml` | id: `9d8f9bb8-01af-4e15-a3a2-349071530530` | tags: attack.defense-impairment, attack.t1685

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_registry | filter (event_type = ENUM.REGISTRY and event_sub_type = ENUM.REGISTRY_SET_VALUE) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((action_registry_key_name contains "\Control\Keyboard Layouts\" and action_registry_key_name contains "Ime File") and (((action_registry_value_name in ("*:\Perflogs\*", "*:\Users\Public\*", "*:\Windows\Temp\*", "*\AppData\Local\Temp\*", "*\AppData\Roaming\*", "*\Temporary Internet*")) or (action_registry_data in ("*:\Perflogs\*", "*:\Users\Public\*", "*:\Windows\Temp\*", "*\AppData\Local\Temp\*", "*\AppData\Roaming\*", "*\Temporary Internet*"))) or (((action_registry_value_name contains ":\Users\" and action_registry_value_name contains "\Favorites\") or (action_registry_data contains ":\Users\" and action_registry_data contains "\Favorites\")) or ((action_registry_value_name contains ":\Users\" and action_registry_value_name contains "\Favourites\") or (action_registry_data contains ":\Users\" and action_registry_data contains "\Favourites\")) or ((action_registry_value_name contains ":\Users\" and action_registry_value_name contains "\Contacts\") or (action_registry_data contains ":\Users\" and action_registry_data contains "\Contacts\"))))))
```

## [HIGH] Suspicious Printer Driver Empty Manufacturer

Detects a suspicious printer driver installation with an empty Manufacturer value

author: Florian Roth (Nextron Systems) | status: test | rule: `registry/registry_set/registry_set_susp_printer_driver.yml` | id: `e0813366-0407-449a-9869-a2db1119dc41` | tags: attack.persistence, attack.privilege-escalation, attack.execution, attack.stealth, attack.t1574

False positives: Alerts on legitimate printer drivers that do not set any more details in the Manufacturer value

```sql
config case_sensitive = false | preset=xdr_registry | filter (event_type = ENUM.REGISTRY and event_sub_type = ENUM.REGISTRY_SET_VALUE) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (((action_registry_key_name contains "\Control\Print\Environments\Windows x64\Drivers" and action_registry_key_name contains "\Manufacturer") and (action_registry_value_name = "(Empty)" or action_registry_data = "(Empty)")) and (not (action_registry_key_name contains "\CutePDF Writer v4.0\" or (action_registry_key_name in ("*\VNC Printer (PS)\*", "*\VNC Printer (UD)\*")) or action_registry_key_name contains "\Version-3\PDF24\"))))
```

## [HIGH] Suspicious Shim Database Patching Activity

Detects installation of new shim databases that try to patch sections of known processes for potential process injection or persistence.

author: Nasreddine Bencherchali (Nextron Systems) | status: test | rule: `registry/registry_set/registry_set_persistence_shim_database_susp_application.yml` | id: `bf344fea-d947-4ef4-9192-34d008315d3a` | tags: attack.privilege-escalation, attack.persistence, attack.t1546.011

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_registry | filter (event_type = ENUM.REGISTRY and event_sub_type = ENUM.REGISTRY_SET_VALUE) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_registry_key_name contains "\SOFTWARE\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Custom\" and (action_registry_key_name in ("*\csrss.exe", "*\dllhost.exe", "*\explorer.exe", "*\RuntimeBroker.exe", "*\services.exe", "*\sihost.exe", "*\svchost.exe", "*\taskhostw.exe", "*\winlogon.exe", "*\WmiPrvSe.exe"))))
```

## [HIGH] Sysmon Driver Altitude Change

Detects changes in Sysmon driver altitude value.
If the Sysmon driver is configured to load at an altitude of another registered service, it will fail to load at boot.

author: B.Talebi | status: test | rule: `registry/registry_set/registry_set_change_sysmon_driver_altitude.yml` | id: `4916a35e-bfc4-47d0-8e25-a003d7067061` | tags: attack.defense-impairment, attack.t1685

False positives: Legitimate driver altitude change to hide sysmon

```sql
config case_sensitive = false | preset=xdr_registry | filter (event_type = ENUM.REGISTRY and event_sub_type = ENUM.REGISTRY_SET_VALUE) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_registry_key_name contains "\Services\" and action_registry_key_name contains "\Instances\Sysmon Instance\Altitude"))
```

## [HIGH] Tamper With Sophos AV Registry Keys

Detects tamper attempts to sophos av functionality via registry key modification

author: Nasreddine Bencherchali (Nextron Systems) | status: test | rule: `registry/registry_set/registry_set_sophos_av_tamper.yml` | id: `9f4662ac-17ca-43aa-8f12-5d7b989d0101` | tags: attack.defense-impairment, attack.t1685

False positives: Some FP may occur when the feature is disabled by the AV itself, you should always investigate if the action was legitimate

```sql
config case_sensitive = false | preset=xdr_registry | filter (event_type = ENUM.REGISTRY and event_sub_type = ENUM.REGISTRY_SET_VALUE) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((action_registry_key_name in ("*\Sophos Endpoint Defense\TamperProtection\Config\SAVEnabled*", "*\Sophos Endpoint Defense\TamperProtection\Config\SEDEnabled*", "*\Sophos\SAVService\TamperProtection\Enabled*")) and (action_registry_value_name = "DWORD (0x00000000)" or action_registry_data = "DWORD (0x00000000)")))
```

## [HIGH] Trust Access Disable For VBApplications

Detects registry changes to Microsoft Office "AccessVBOM" to a value of "1" which disables trust access for VBA on the victim machine and lets attackers execute malicious macros without any Microsoft Office warnings.

author: Trent Liffick (@tliffick), Nasreddine Bencherchali (Nextron Systems) | status: test | rule: `registry/registry_set/registry_set_office_access_vbom_tamper.yml` | id: `1a5c46e9-f32f-42f7-b2bc-6e9084db7fbf` | tags: attack.persistence, attack.defense-impairment, attack.t1112

False positives: Unlikely

```sql
config case_sensitive = false | preset=xdr_registry | filter (event_type = ENUM.REGISTRY and event_sub_type = ENUM.REGISTRY_SET_VALUE) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_registry_key_name contains "\Security\AccessVBOM" and (action_registry_value_name = "DWORD (0x00000001)" or action_registry_data = "DWORD (0x00000001)")))
```

## [HIGH] UAC Bypass Abusing Winsat Path Parsing - Registry

Detects the pattern of UAC Bypass using a path parsing issue in winsat.exe (UACMe 52)

author: Christian Burkard (Nextron Systems) | status: test | rule: `registry/registry_set/registry_set_uac_bypass_winsat.yml` | id: `6597be7b-ac61-4ac8-bef4-d3ec88174853` | tags: attack.privilege-escalation, attack.t1548.002

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_registry | filter (event_type = ENUM.REGISTRY and event_sub_type = ENUM.REGISTRY_SET_VALUE) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_registry_key_name contains "\Root\InventoryApplicationFile\winsat.exe|" and action_registry_key_name contains "\LowerCaseLongPath" and (action_registry_value_name contains "c:\users\" or action_registry_data contains "c:\users\") and (action_registry_value_name contains "\appdata\local\temp\system32\winsat.exe" or action_registry_data contains "\appdata\local\temp\system32\winsat.exe")))
```

## [HIGH] UAC Bypass Using Windows Media Player - Registry

Detects the pattern of UAC Bypass using Windows Media Player osksupport.dll (UACMe 32)

author: Christian Burkard (Nextron Systems) | status: test | rule: `registry/registry_set/registry_set_uac_bypass_wmp.yml` | id: `5f9db380-ea57-4d1e-beab-8a2d33397e93` | tags: attack.privilege-escalation, attack.t1548.002

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_registry | filter (event_type = ENUM.REGISTRY and event_sub_type = ENUM.REGISTRY_SET_VALUE) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_registry_key_name contains "\SOFTWARE\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Compatibility Assistant\Store\C:\Program Files\Windows Media Player\osk.exe" and (action_registry_value_name = "Binary Data" or action_registry_data = "Binary Data")))
```

## [HIGH] UAC Bypass via Event Viewer

Detects UAC bypass method using Windows event viewer

author: Florian Roth (Nextron Systems) | status: test | rule: `registry/registry_set/registry_set_uac_bypass_eventvwr.yml` | id: `7c81fec3-1c1d-43b0-996a-46753041b1b6` | tags: attack.privilege-escalation, attack.t1548.002

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_registry | filter (event_type = ENUM.REGISTRY and event_sub_type = ENUM.REGISTRY_SET_VALUE) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and action_registry_key_name contains "\mscfile\shell\open\command")
```

## [HIGH] UAC Bypass via Sdclt

Detects the pattern of UAC Bypass using registry key manipulation of sdclt.exe (e.g. UACMe 53)

author: Omer Yampel, Christian Burkard (Nextron Systems) | status: test | rule: `registry/registry_set/registry_set_uac_bypass_sdclt.yml` | id: `5b872a46-3b90-45c1-8419-f675db8053aa` | tags: attack.privilege-escalation, attack.t1548.002

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_registry | filter (event_type = ENUM.REGISTRY and event_sub_type = ENUM.REGISTRY_SET_VALUE) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_registry_key_name contains "Software\Classes\exefile\shell\runas\command\isolatedCommand" or (action_registry_key_name contains "Software\Classes\Folder\shell\open\command\SymbolicLinkValue" and (action_registry_value_name ~= "-1[0-9]{3}\\Software\\Classes\\" or action_registry_data ~= "-1[0-9]{3}\\Software\\Classes\\"))))
```

## [HIGH] Uncommon Extension In Keyboard Layout IME File Registry Value

Detects usage of Windows Input Method Editor (IME) keyboard layout feature, which allows an attacker to load a DLL into the process after sending the WM_INPUTLANGCHANGEREQUEST message.
Before doing this, the client needs to register the DLL in a special registry key that is assumed to implement this keyboard layout. This registry key should store a value named "Ime File" with a DLL path.
IMEs are essential for languages that have more characters than can be represented on a standard keyboard, such as Chinese, Japanese, and Korean.

author: X__Junior (Nextron Systems) | status: test | rule: `registry/registry_set/registry_set_ime_non_default_extension.yml` | id: `b888e3f2-224d-4435-b00b-9dd66e9ea1f1` | tags: attack.defense-impairment, attack.t1685

False positives: IMEs are essential for languages that have more characters than can be represented on a standard keyboard, such as Chinese, Japanese, and Korean.

```sql
config case_sensitive = false | preset=xdr_registry | filter (event_type = ENUM.REGISTRY and event_sub_type = ENUM.REGISTRY_SET_VALUE) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((action_registry_key_name contains "\Control\Keyboard Layouts\" and action_registry_key_name contains "Ime File") and (not (action_registry_value_name contains ".ime" or action_registry_data contains ".ime"))))
```

## [HIGH] Uncommon Microsoft Office Trusted Location Added

Detects changes to registry keys related to "Trusted Location" of Microsoft Office where the path is set to something uncommon. Attackers might add additional trusted locations to avoid macro security restrictions.

author: Nasreddine Bencherchali (Nextron Systems) | status: test | rule: `registry/registry_set/registry_set_office_trusted_location_uncommon.yml` | id: `f742bde7-9528-42e5-bd82-84f51a8387d2` | tags: attack.persistence, attack.defense-impairment, attack.t1112

False positives: Other unknown legitimate or custom paths need to be filtered to avoid false positives

```sql
config case_sensitive = false | preset=xdr_registry | filter (event_type = ENUM.REGISTRY and event_sub_type = ENUM.REGISTRY_SET_VALUE) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((action_registry_key_name contains "Security\Trusted Locations\Location" and action_registry_key_name contains "\Path") and (not ((actor_process_image_path contains ":\Program Files\Common Files\Microsoft Shared\ClickToRun\" and actor_process_image_path contains "\OfficeClickToRun.exe") or (actor_process_image_path in ("*:\Program Files\Microsoft Office\*", "*:\Program Files (x86)\Microsoft Office\*")))) and (not ((action_registry_value_name in ("*%APPDATA%\Microsoft\Templates*", "*%%APPDATA%%\Microsoft\Templates*", "*%APPDATA%\Microsoft\Word\Startup*", "*%%APPDATA%%\Microsoft\Word\Startup*", "*:\Program Files (x86)\Microsoft Office\root\Templates\*", "*:\Program Files\Microsoft Office (x86)\Templates*", "*:\Program Files\Microsoft Office\root\Templates\*", "*:\Program Files\Microsoft Office\Templates\*")) or (action_registry_data in ("*%APPDATA%\Microsoft\Templates*", "*%%APPDATA%%\Microsoft\Templates*", "*%APPDATA%\Microsoft\Word\Startup*", "*%%APPDATA%%\Microsoft\Word\Startup*", "*:\Program Files (x86)\Microsoft Office\root\Templates\*", "*:\Program Files\Microsoft Office (x86)\Templates*", "*:\Program Files\Microsoft Office\root\Templates\*", "*:\Program Files\Microsoft Office\Templates\*"))))))
```

## [HIGH] VBScript Payload Stored in Registry

Detects VBScript content stored into registry keys as seen being used by UNC2452 group

author: Florian Roth (Nextron Systems) | status: test | rule: `registry/registry_set/registry_set_vbs_payload_stored.yml` | id: `46490193-1b22-4c29-bdd6-5bf63907216f` | tags: attack.privilege-escalation, attack.persistence, attack.t1547.001

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_registry | filter (event_type = ENUM.REGISTRY and event_sub_type = ENUM.REGISTRY_SET_VALUE) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((action_registry_key_name contains "Software\Microsoft\Windows\CurrentVersion" and ((action_registry_value_name in ("*vbscript:*", "*jscript:*", "*mshtml,*", "*RunHTMLApplication*", "*Execute(*", "*CreateObject*", "*window.close*")) or (action_registry_data in ("*vbscript:*", "*jscript:*", "*mshtml,*", "*RunHTMLApplication*", "*Execute(*", "*CreateObject*", "*window.close*")))) and (not (action_registry_key_name contains "Software\Microsoft\Windows\CurrentVersion\Run" or (actor_process_image_path contains "\msiexec.exe" and action_registry_key_name contains "\SOFTWARE\Microsoft\Windows\CurrentVersion\Installer\UserData\" and ((action_registry_value_name in ("*\Microsoft.NET\Primary Interop Assemblies\Microsoft.mshtml.dll*", "*<\Microsoft.mshtml,fileVersion=*", "*_mshtml_dll_*", "*<\Microsoft.mshtml,culture=*")) or (action_registry_data in ("*\Microsoft.NET\Primary Interop Assemblies\Microsoft.mshtml.dll*", "*<\Microsoft.mshtml,fileVersion=*", "*_mshtml_dll_*", "*<\Microsoft.mshtml,culture=*"))))))))
```

## [HIGH] Wdigest Enable UseLogonCredential

Detects potential malicious modification of the property value of UseLogonCredential from HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest to enable clear-text credentials

author: Roberto Rodriguez (Cyb3rWard0g), OTR (Open Threat Research) | status: test | rule: `registry/registry_set/registry_set_wdigest_enable_uselogoncredential.yml` | id: `d6a9b252-c666-4de6-8806-5561bbbd3bdc` | tags: attack.persistence, attack.defense-impairment, attack.t1112

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_registry | filter (event_type = ENUM.REGISTRY and event_sub_type = ENUM.REGISTRY_SET_VALUE) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_registry_key_name contains "WDigest\UseLogonCredential" and (action_registry_value_name = "DWORD (0x00000001)" or action_registry_data = "DWORD (0x00000001)")))
```

## [HIGH] Windows Defender Service Disabled - Registry

Detects when an attacker or tool disables the  Windows Defender service (WinDefend) via the registry

author: Ján Trenčanský, frack113, AlertIQ, Nasreddine Bencherchali | status: test | rule: `registry/registry_set/registry_set_disable_windows_defender_service.yml` | id: `e1aa95de-610a-427d-b9e7-9b46cfafbe6a` | tags: attack.defense-impairment, attack.t1685

False positives: Administrator actions

```sql
config case_sensitive = false | preset=xdr_registry | filter (event_type = ENUM.REGISTRY and event_sub_type = ENUM.REGISTRY_SET_VALUE) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_registry_key_name contains "\Services\WinDefend\Start" and (action_registry_value_name = "DWORD (0x00000004)" or action_registry_data = "DWORD (0x00000004)")))
```

## [HIGH] Windows Hypervisor Enforced Code Integrity Disabled

Detects changes to the HypervisorEnforcedCodeIntegrity registry key and the "Enabled" value being set to 0 in order to disable the Hypervisor Enforced Code Integrity feature. This allows an attacker to load unsigned and untrusted code to be run in the kernel

author: Nasreddine Bencherchali (Nextron Systems), Anish Bogati | status: test | rule: `registry/registry_set/registry_set_deviceguard_hypervisorenforcedcodeintegrity_disabled.yml` | id: `8b7273a4-ba5d-4d8a-b04f-11f2900d043a` | tags: attack.defense-impairment, attack.t1685

False positives: Legitimate system administration tasks that require disabling HVCI for troubleshooting purposes when certain drivers or applications are incompatible with it.

```sql
config case_sensitive = false | preset=xdr_registry | filter (event_type = ENUM.REGISTRY and event_sub_type = ENUM.REGISTRY_SET_VALUE) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((action_registry_key_name in ("*\Control\DeviceGuard\HypervisorEnforcedCodeIntegrity", "*\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity\Enabled", "*\Microsoft\Windows\DeviceGuard\HypervisorEnforcedCodeIntegrity")) and (action_registry_value_name = "DWORD (0x00000000)" or action_registry_data = "DWORD (0x00000000)")))
```

## [HIGH] Winlogon Notify Key Logon Persistence

Adversaries may abuse features of Winlogon to execute DLLs and/or executables when a user logs in.
Winlogon.exe is a Windows component responsible for actions at logon/logoff as well as the secure attention sequence (SAS) triggered by Ctrl-Alt-Delete.

author: frack113 | status: test | rule: `registry/registry_set/registry_set_winlogon_notify_key.yml` | id: `bbf59793-6efb-4fa1-95ca-a7d288e52c88` | tags: attack.privilege-escalation, attack.persistence, attack.t1547.004

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_registry | filter (event_type = ENUM.REGISTRY and event_sub_type = ENUM.REGISTRY_SET_VALUE) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_registry_key_name contains "\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\Notify\logon" and (action_registry_value_name contains ".dll" or action_registry_data contains ".dll")))
```
