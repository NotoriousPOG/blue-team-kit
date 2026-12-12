# Sigma hunts for Cortex XDR: windows-triage: image_load

30 hunts, highest level first. Back to [index](README.md).

## [CRITICAL] Potential DCOM InternetExplorer.Application DLL Hijack - Image Load

Detects potential DLL hijack of "iertutil.dll" found in the DCOM InternetExplorer.Application Class

author: Roberto Rodriguez @Cyb3rWard0g, Open Threat Research (OTR), wagga | status: test | rule: `image_load/image_load_iexplore_dcom_iertutil_dll_hijack.yml` | id: `f354eba5-623b-450f-b073-0b5b2773b6aa` | tags: attack.lateral-movement, attack.t1021.002, attack.t1021.003

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_image_load | filter event_type = ENUM.LOAD_IMAGE and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (actor_process_image_path contains "\Internet Explorer\iexplore.exe" and action_module_path contains "\Internet Explorer\iertutil.dll"))
```

## [HIGH] Abusable DLL Potential Sideloading From Suspicious Location

Detects potential DLL sideloading of DLLs that are known to be abused from suspicious locations

author: X__Junior (Nextron Systems) | status: test | rule: `image_load/image_load_side_load_abused_dlls_susp_paths.yml` | id: `799a5f48-0ac1-4e0f-9152-71d137d48c2a` | tags: attack.execution, attack.t1059

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_image_load | filter event_type = ENUM.LOAD_IMAGE and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((action_module_path in ("*\coreclr.dll", "*\facesdk.dll", "*\HPCustPartUI.dll", "*\libcef.dll", "*\ZIPDLL.dll")) and ((action_module_path in ("*:\Perflogs\*", "*:\Users\Public\*", "*\Temporary Internet*", "*\Windows\Temp\*")) or ((action_module_path contains ":\Users\" and action_module_path contains "\Favorites\") or (action_module_path contains ":\Users\" and action_module_path contains "\Favourites\") or (action_module_path contains ":\Users\" and action_module_path contains "\Contacts\") or (action_module_path contains ":\Users\" and action_module_path contains "\Pictures\")))))
```

## [HIGH] Aruba Network Service Potential DLL Sideloading

Detects potential DLL sideloading activity via the Aruba Networks Virtual Intranet Access "arubanetsvc.exe" process using DLL Search Order Hijacking

author: Nasreddine Bencherchali (Nextron Systems) | status: test | rule: `image_load/image_load_side_load_aruba_networks_virtual_intranet_access.yml` | id: `90ae0469-0cee-4509-b67f-e5efcef040f7` | tags: attack.privilege-escalation, attack.persistence, attack.execution, attack.stealth, attack.t1574.001

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_image_load | filter event_type = ENUM.LOAD_IMAGE and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((actor_process_image_path contains "\arubanetsvc.exe" and (action_module_path in ("*\wtsapi32.dll", "*\msvcr100.dll", "*\msvcp100.dll", "*\dbghelp.dll", "*\dbgcore.dll", "*\wininet.dll", "*\iphlpapi.dll", "*\version.dll", "*\cryptsp.dll", "*\cryptbase.dll", "*\wldp.dll", "*\profapi.dll", "*\sspicli.dll", "*\winsta.dll", "*\dpapi.dll"))) and (not (action_module_path in ("C:\Windows\System32\*", "C:\Windows\SysWOW64\*", "C:\Windows\WinSxS\*")))))
```

## [HIGH] DLL Loaded From Suspicious Location Via Cmspt.EXE

Detects cmstp loading "dll" or "ocx" files from suspicious locations

author: Nasreddine Bencherchali (Nextron Systems) | status: test | rule: `image_load/image_load_cmstp_load_dll_from_susp_location.yml` | id: `75e508f7-932d-4ebc-af77-269237a84ce1` | tags: attack.stealth, attack.t1218.003

False positives: Unikely

```sql
config case_sensitive = false | preset=xdr_image_load | filter event_type = ENUM.LOAD_IMAGE and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (actor_process_image_path contains "\cmstp.exe" and (action_module_path in ("*\PerfLogs\*", "*\ProgramData\*", "*\Users\*", "*\Windows\Temp\*", "*C:\Temp\*")) and (action_module_path in ("*.dll", "*.ocx"))))
```

## [HIGH] DLL Sideloading Of ShellChromeAPI.DLL

Detects processes loading the non-existent DLL "ShellChromeAPI". One known example is the "DeviceEnroller" binary in combination with the "PhoneDeepLink" flag tries to load this DLL.
Adversaries can drop their own renamed DLL and execute it via DeviceEnroller.exe using this parameter

author: Nasreddine Bencherchali (Nextron Systems) | status: test | rule: `image_load/image_load_side_load_shell_chrome_api.yml` | id: `ee4c5d06-3abc-48cc-8885-77f1c20f4451` | tags: attack.persistence, attack.privilege-escalation, attack.execution, attack.stealth, attack.t1574.001

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_image_load | filter event_type = ENUM.LOAD_IMAGE and (agent_os_type = ENUM.AGENT_OS_WINDOWS and action_module_path contains "\ShellChromeAPI.dll")
```

## [HIGH] Diagnostic Library Sdiageng.DLL Loaded By Msdt.EXE

Detects both of CVE-2022-30190 (Follina) and DogWalk vulnerabilities exploiting msdt.exe binary to load the "sdiageng.dll" library

author: Greg (rule) | status: test | rule: `image_load/image_load_dll_sdiageng_load_by_msdt.yml` | id: `ec8c4047-fad9-416a-8c81-0f479353d7f6` | tags: attack.stealth, attack.t1202

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_image_load | filter event_type = ENUM.LOAD_IMAGE and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (actor_process_image_path contains "\msdt.exe" and action_module_path contains "\sdiageng.dll"))
```

## [HIGH] DotNet CLR DLL Loaded By Scripting Applications

Detects .NET CLR DLLs being loaded by scripting applications such as wscript or cscript. This could be an indication of potential suspicious execution.

author: omkar72, oscd.community | status: test | rule: `image_load/image_load_susp_script_dotnet_clr_dll_load.yml` | id: `4508a70e-97ef-4300-b62b-ff27992990ea` | tags: attack.execution, attack.privilege-escalation, attack.stealth, attack.t1055

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_image_load | filter event_type = ENUM.LOAD_IMAGE and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((actor_process_image_path in ("*\cmstp.exe", "*\cscript.exe", "*\mshta.exe", "*\msxsl.exe", "*\regsvr32.exe", "*\wmic.exe", "*\wscript.exe")) and (action_module_path in ("*\clr.dll", "*\mscoree.dll", "*\mscorlib.dll"))))
```

## [HIGH] Fax Service DLL Search Order Hijack

The Fax service attempts to load ualapi.dll, which is non-existent. An attacker can then (side)load their own malicious DLL using this service.

author: NVISO | status: test | rule: `image_load/image_load_side_load_ualapi.yml` | id: `828af599-4c53-4ed2-ba4a-a9f835c434ea` | tags: attack.privilege-escalation, attack.persistence, attack.execution, attack.stealth, attack.t1574.001

False positives: Unlikely

```sql
config case_sensitive = false | preset=xdr_image_load | filter event_type = ENUM.LOAD_IMAGE and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((actor_process_image_path contains "\fxssvc.exe" and action_module_path contains "ualapi.dll") and (not action_module_path contains "C:\Windows\WinSxS\")))
```

## [HIGH] GAC DLL Loaded Via Office Applications

Detects any GAC DLL being loaded by an Office Product

author: Antonlovesdnb | status: test | rule: `image_load/image_load_office_dotnet_gac_dll_load.yml` | id: `90217a70-13fc-48e4-b3db-0d836c5824ac` | tags: attack.execution, attack.t1204.002

False positives: Legitimate macro usage. Add the appropriate filter according to your environment

```sql
config case_sensitive = false | preset=xdr_image_load | filter event_type = ENUM.LOAD_IMAGE and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((actor_process_image_path in ("*\excel.exe", "*\mspub.exe", "*\onenote.exe", "*\onenoteim.exe", "*\outlook.exe", "*\powerpnt.exe", "*\winword.exe")) and action_module_path contains "C:\Windows\Microsoft.NET\assembly\GAC_MSIL"))
```

## [HIGH] Microsoft Office DLL Sideload

Detects DLL sideloading of DLLs that are part of Microsoft Office from non standard location

author: Nasreddine Bencherchali (Nextron Systems), Wietze Beukema (project and research) | status: test | rule: `image_load/image_load_side_load_office_dlls.yml` | id: `829a3bdf-34da-4051-9cf4-8ed221a8ae4f` | tags: attack.persistence, attack.privilege-escalation, attack.execution, attack.stealth, attack.t1574.001

False positives: Unlikely

```sql
config case_sensitive = false | preset=xdr_image_load | filter event_type = ENUM.LOAD_IMAGE and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_module_path contains "\outllib.dll" and (not (action_module_path in ("C:\Program Files\Microsoft Office\OFFICE*", "C:\Program Files (x86)\Microsoft Office\OFFICE*", "C:\Program Files\Microsoft Office\Root\OFFICE*", "C:\Program Files (x86)\Microsoft Office\Root\OFFICE*")))))
```

## [HIGH] PCRE.NET Package Image Load

Detects processes loading modules related to PCRE.NET package

author: Roberto Rodriguez (Cyb3rWard0g), OTR (Open Threat Research) | status: test | rule: `image_load/image_load_dll_pcre_dotnet_dll_load.yml` | id: `84b0a8f3-680b-4096-a45b-e9a89221727c` | tags: attack.execution, attack.t1059

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_image_load | filter event_type = ENUM.LOAD_IMAGE and (agent_os_type = ENUM.AGENT_OS_WINDOWS and action_module_path contains "\AppData\Local\Temp\ba9ea7344a4a5f591d6e5dc32a13494b\")
```

## [HIGH] Potential DLL Sideloading Via VMware Xfer

Detects loading of a DLL by the VMware Xfer utility from the non-default directory which may be an attempt to sideload arbitrary DLL

author: Nasreddine Bencherchali (Nextron Systems) | status: test | rule: `image_load/image_load_side_load_vmware_xfer.yml` | id: `9313dc13-d04c-46d8-af4a-a930cc55d93b` | tags: attack.privilege-escalation, attack.persistence, attack.execution, attack.stealth, attack.t1574.001

False positives: Unlikely

```sql
config case_sensitive = false | preset=xdr_image_load | filter event_type = ENUM.LOAD_IMAGE and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((actor_process_image_path contains "\VMwareXferlogs.exe" and action_module_path contains "\glib-2.0.dll") and (not action_module_path contains "C:\Program Files\VMware\")))
```

## [HIGH] Potential DLL Sideloading Via comctl32.dll

Detects potential DLL sideloading using comctl32.dll to obtain system privileges

author: Nasreddine Bencherchali (Nextron Systems), Subhash Popuri (@pbssubhash) | status: test | rule: `image_load/image_load_side_load_comctl32.yml` | id: `6360757a-d460-456c-8b13-74cf0e60cceb` | tags: attack.persistence, attack.privilege-escalation, attack.execution, attack.stealth, attack.t1574.001

False positives: Unlikely

```sql
config case_sensitive = false | preset=xdr_image_load | filter event_type = ENUM.LOAD_IMAGE and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((action_module_path in ("C:\Windows\System32\logonUI.exe.local\*", "C:\Windows\System32\werFault.exe.local\*", "C:\Windows\System32\consent.exe.local\*", "C:\Windows\System32\narrator.exe.local\*", "C:\windows\system32\wermgr.exe.local\*")) and action_module_path contains "\comctl32.dll"))
```

## [HIGH] Potential EACore.DLL Sideloading

Detects potential DLL sideloading of "EACore.dll"

author: X__Junior (Nextron Systems) | status: test | rule: `image_load/image_load_side_load_eacore.yml` | id: `edd3ddc3-386f-4ba5-9ada-4376b2cfa7b5` | tags: attack.persistence, attack.privilege-escalation, attack.execution, attack.stealth, attack.t1574.001

False positives: Unlikely

```sql
config case_sensitive = false | preset=xdr_image_load | filter event_type = ENUM.LOAD_IMAGE and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_module_path contains "\EACore.dll" and (not ((actor_process_image_path contains "C:\Program Files\Electronic Arts\EA Desktop\" and actor_process_image_path contains "\EACoreServer.exe") and action_module_path contains "C:\Program Files\Electronic Arts\EA Desktop\"))))
```

## [HIGH] Potential Edputil.DLL Sideloading

Detects potential DLL sideloading of "edputil.dll"

author: X__Junior (Nextron Systems) | status: test | rule: `image_load/image_load_side_load_edputil.yml` | id: `e4903324-1a10-4ed3-981b-f6fe3be3a2c2` | tags: attack.persistence, attack.privilege-escalation, attack.execution, attack.stealth, attack.t1574.001

False positives: Unlikely

```sql
config case_sensitive = false | preset=xdr_image_load | filter event_type = ENUM.LOAD_IMAGE and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_module_path contains "\edputil.dll" and (not (action_module_path in ("C:\Windows\System32\*", "C:\Windows\SysWOW64\*", "C\Windows\WinSxS\*")))))
```

## [HIGH] Potential Iviewers.DLL Sideloading

Detects potential DLL sideloading of "iviewers.dll" (OLE/COM Object Interface Viewer)

author: X__Junior (Nextron Systems) | status: test | rule: `image_load/image_load_side_load_iviewers.yml` | id: `4c21b805-4dd7-469f-b47d-7383a8fcb437` | tags: attack.persistence, attack.privilege-escalation, attack.execution, attack.stealth, attack.t1574.001

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_image_load | filter event_type = ENUM.LOAD_IMAGE and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_module_path contains "\iviewers.dll" and (not (action_module_path in ("C:\Program Files (x86)\Windows Kits\*", "C:\Program Files\Windows Kits\*")))))
```

## [HIGH] Potential Mpclient.DLL Sideloading

Detects potential sideloading of "mpclient.dll" by Windows Defender processes ("MpCmdRun" and "NisSrv") from their non-default directory.

author: Bhabesh Raj | status: test | rule: `image_load/image_load_side_load_windows_defender.yml` | id: `418dc89a-9808-4b87-b1d7-e5ae0cb6effc` | tags: attack.privilege-escalation, attack.persistence, attack.execution, attack.stealth, attack.t1574.001

False positives: Unlikely

```sql
config case_sensitive = false | preset=xdr_image_load | filter event_type = ENUM.LOAD_IMAGE and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((action_module_path contains "\mpclient.dll" and (actor_process_image_path in ("*\MpCmdRun.exe", "*\NisSrv.exe"))) and (not (actor_process_image_path in ("C:\Program Files (x86)\Windows Defender\*", "C:\Program Files\Microsoft Security Client\*", "C:\Program Files\Windows Defender\*", "C:\ProgramData\Microsoft\Windows Defender\Platform\*", "C:\Windows\WinSxS\*")))))
```

## [HIGH] Potential Rcdll.DLL Sideloading

Detects potential DLL sideloading of rcdll.dll

author: X__Junior (Nextron Systems) | status: test | rule: `image_load/image_load_side_load_rcdll.yml` | id: `6e78b74f-c762-4800-82ad-f66787f10c8a` | tags: attack.persistence, attack.privilege-escalation, attack.execution, attack.stealth, attack.t1574.001

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_image_load | filter event_type = ENUM.LOAD_IMAGE and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_module_path contains "\rcdll.dll" and (not (action_module_path in ("C:\Program Files (x86)\Microsoft Visual Studio\*", "C:\Program Files (x86)\Windows Kits\*")))))
```

## [HIGH] Potential RjvPlatform.DLL Sideloading From Non-Default Location

Detects potential DLL sideloading of "RjvPlatform.dll" by "SystemResetPlatform.exe" located in a non-default location.

author: X__Junior (Nextron Systems) | status: test | rule: `image_load/image_load_side_load_rjvplatform_non_default_location.yml` | id: `0e0bc253-07ed-43f1-816d-e1b220fe8971` | tags: attack.persistence, attack.privilege-escalation, attack.execution, attack.stealth, attack.t1574.001

False positives: Unlikely

```sql
config case_sensitive = false | preset=xdr_image_load | filter event_type = ENUM.LOAD_IMAGE and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((action_module_path contains "\RjvPlatform.dll" and actor_process_image_path = "\SystemResetPlatform.exe") and (not actor_process_image_path contains "C:\Windows\System32\SystemResetPlatform\")))
```

## [HIGH] Potential SmadHook.DLL Sideloading

Detects potential DLL sideloading of "SmadHook.dll", a DLL used by SmadAV antivirus

author: X__Junior (Nextron Systems) | status: test | rule: `image_load/image_load_side_load_smadhook.yml` | id: `24b6cf51-6122-469e-861a-22974e9c1e5b` | tags: attack.persistence, attack.privilege-escalation, attack.execution, attack.stealth, attack.t1574.001

False positives: Unlikely

```sql
config case_sensitive = false | preset=xdr_image_load | filter event_type = ENUM.LOAD_IMAGE and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((action_module_path in ("*\SmadHook32c.dll", "*\SmadHook64c.dll")) and (not ((actor_process_image_path in ("C:\Program Files (x86)\SMADAV\SmadavProtect32.exe", "C:\Program Files (x86)\SMADAV\SmadavProtect64.exe", "C:\Program Files\SMADAV\SmadavProtect32.exe", "C:\Program Files\SMADAV\SmadavProtect64.exe")) and (action_module_path in ("C:\Program Files (x86)\SMADAV\*", "C:\Program Files\SMADAV\*"))))))
```

## [HIGH] Potential System DLL Sideloading From Non System Locations

Detects DLL sideloading of DLLs usually located in system locations (System32, SysWOW64, etc.).

author: Nasreddine Bencherchali (Nextron Systems) | status: test | rule: `image_load/image_load_side_load_from_non_system_location.yml` | id: `4fc0deee-0057-4998-ab31-d24e46e0aba4` | tags: attack.persistence, attack.privilege-escalation, attack.execution, attack.stealth, attack.t1574.001

False positives: Legitimate applications loading their own versions of the DLLs mentioned in this rule

```sql
config case_sensitive = false | preset=xdr_image_load | filter event_type = ENUM.LOAD_IMAGE and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((action_module_path in ("*\aclui.dll", "*\activeds.dll", "*\adsldpc.dll", "*\aepic.dll", "*\apphelp.dll", "*\applicationframe.dll", "*\appvpolicy.dll", "*\appxalluserstore.dll", "*\appxdeploymentclient.dll", "*\archiveint.dll", "*\atl.dll", "*\audioses.dll", "*\auditpolcore.dll", "*\authfwcfg.dll", "*\authz.dll", "*\avrt.dll", "*\batmeter.dll", "*\bcd.dll", "*\bcp47langs.dll", "*\bcp47mrm.dll", "*\bcrypt.dll", "*\bderepair.dll", "*\bootmenuux.dll", "*\bootux.dll", "*\cabinet.dll", "*\cabview.dll", "*\certcli.dll", "*\certenroll.dll", "*\cfgmgr32.dll", "*\cldapi.dll", "*\clipc.dll", "*\clusapi.dll", "*\cmpbk32.dll", "*\cmutil.dll", "*\coloradapterclient.dll", "*\colorui.dll", "*\comdlg32.dll", "*\configmanager2.dll", "*\connect.dll", "*\coredplus.dll", "*\coremessaging.dll", "*\coreuicomponents.dll", "*\credui.dll", "*\cryptbase.dll", "*\cryptdll.dll", "*\cryptsp.dll", "*\cryptui.dll", "*\cryptxml.dll", "*\cscapi.dll", "*\cscobj.dll", "*\cscui.dll", "*\d2d1.dll", "*\d3d10_1.dll", "*\d3d10_1core.dll", "*\d3d10.dll", "*\d3d10core.dll", "*\d3d10warp.dll", "*\d3d11.dll", "*\d3d12.dll", "*\d3d9.dll", "*\d3dx9_43.dll", "*\dataexchange.dll", "*\davclnt.dll", "*\dcntel.dll", "*\dcomp.dll", "*\defragproxy.dll", "*\desktopshellext.dll", "*\deviceassociation.dll", "*\devicecredential.dll", "*\devicepairing.dll", "*\devobj.dll", "*\devrtl.dll", "*\dhcpcmonitor.dll", "*\dhcpcsvc.dll", "*\dhcpcsvc6.dll", "*\directmanipulation.dll", "*\dismapi.dll", "*\dismcore.dll", "*\dmcfgutils.dll", "*\dmcmnutils.dll", "*\dmcommandlineutils.dll", "*\dmenrollengine.dll", "*\dmenterprisediagnostics.dll", "*\dmiso8601utils.dll", "*\dmoleaututils.dll", "*\dmprocessxmlfiltered.dll", "*\dmpushproxy.dll", "*\dmxmlhelputils.dll", "*\dnsapi.dll", "*\dot3api.dll", "*\dot3cfg.dll", "*\dpx.dll", "*\drprov.dll", "*\drvstore.dll", "*\dsclient.dll", "*\dsparse.dll", "*\dsprop.dll", "*\dsreg.dll", "*\dsrole.dll", "*\dui70.dll", "*\duser.dll", "*\dusmapi.dll", "*\dwmapi.dll", "*\dwmcore.dll", "*\dwrite.dll", "*\dxcore.dll", "*\dxgi.dll", "*\dxva2.dll", "*\dynamoapi.dll", "*\eappcfg.dll", "*\eappprxy.dll", "*\edgeiso.dll", "*\edputil.dll", "*\efsadu.dll", "*\efsutil.dll", "*\esent.dll", "*\execmodelproxy.dll", "*\explorerframe.dll", "*\fastprox.dll", "*\faultrep.dll", "*\fddevquery.dll", "*\feclient.dll", "*\fhcfg.dll", "*\fhsvcctl.dll", "*\firewallapi.dll", "*\flightsettings.dll", "*\fltlib.dll", "*\framedynos.dll", "*\fveapi.dll", "*\fveskybackup.dll", "*\fvewiz.dll", "*\fwbase.dll", "*\fwcfg.dll", "*\fwpolicyiomgr.dll", "*\fwpuclnt.dll", "*\fxsapi.dll", "*\fxsst.dll", "*\fxstiff.dll", "*\getuname.dll", "*\gpapi.dll", "*\hid.dll", "*\hnetmon.dll", "*\httpapi.dll", "*\icmp.dll", "*\idstore.dll", "*\ieadvpack.dll", "*\iedkcs32.dll", "*\iernonce.dll", "*\iertutil.dll", "*\ifmon.dll", "*\ifsutil.dll", "*\inproclogger.dll", "*\iphlpapi.dll", "*\iri.dll", "*\iscsidsc.dll", "*\iscsium.dll", "*\isv.exe_rsaenh.dll", "*\iumbase.dll", "*\iumsdk.dll", "*\joinutil.dll", "*\kdstub.dll", "*\ksuser.dll", "*\ktmw32.dll", "*\licensemanagerapi.dll", "*\licensingdiagspp.dll", "*\linkinfo.dll", "*\loadperf.dll", "*\lockhostingframework.dll", "*\logoncli.dll", "*\logoncontroller.dll", "*\lpksetupproxyserv.dll", "*\lrwizdll.dll", "*\magnification.dll", "*\maintenanceui.dll", "*\mapistub.dll", "*\mbaexmlparser.dll", "*\mdmdiagnostics.dll", "*\mfc42u.dll", "*\mfcore.dll", "*\mfplat.dll", "*\mi.dll", "*\midimap.dll", "*\mintdh.dll", "*\miutils.dll", "*\mlang.dll", "*\mmdevapi.dll", "*\mobilenetworking.dll", "*\mpr.dll", "*\mprapi.dll", "*\mrmcorer.dll", "*\msacm32.dll", "*\mscms.dll", "*\mscoree.dll", "*\msctf.dll", "*\msctfmonitor.dll", "*\msdrm.dll", "*\msdtctm.dll", "*\msftedit.dll", "*\msi.dll", "*\msiso.dll", "*\msutb.dll", "*\msvcp110_win.dll", "*\mswb7.dll", "*\mswsock.dll", "*\msxml3.dll", "*\mtxclu.dll", "*\napinsp.dll", "*\ncrypt.dll", "*\ndfapi.dll", "*\netapi32.dll", "*\netid.dll", "*\netiohlp.dll", "*\netjoin.dll", "*\netplwiz.dll", "*\netprofm.dll", "*\netprovfw.dll", "*\netsetupapi.dll", "*\netshell.dll", "*\nettrace.dll", "*\netutils.dll", "*\networkexplorer.dll", "*\newdev.dll", "*\ninput.dll", "*\nlaapi.dll", "*\nlansp_c.dll", "*\npmproxy.dll", "*\nshhttp.dll", "*\nshipsec.dll", "*\nshwfp.dll", "*\ntdsapi.dll", "*\ntlanman.dll", "*\ntlmshared.dll", "*\ntmarta.dll", "*\ntshrui.dll", "*\oleacc.dll", "*\omadmapi.dll", "*\onex.dll", "*\opcservices.dll", "*\osbaseln.dll", "*\osksupport.dll", "*\osuninst.dll", "*\p2p.dll", "*\p2pnetsh.dll", "*\p9np.dll", "*\pcaui.dll", "*\pdh.dll", "*\peerdistsh.dll", "*\pkeyhelper.dll", "*\pla.dll", "*\playsndsrv.dll", "*\pnrpnsp.dll", "*\policymanager.dll", "*\polstore.dll", "*\powrprof.dll", "*\printui.dll", "*\prntvpt.dll", "*\profapi.dll", "*\propsys.dll", "*\proximitycommon.dll", "*\proximityservicepal.dll", "*\prvdmofcomp.dll", "*\puiapi.dll", "*\radcui.dll", "*\rasapi32.dll", "*\rasdlg.dll", "*\rasgcw.dll", "*\rasman.dll", "*\rasmontr.dll", "*\reagent.dll", "*\regapi.dll", "*\reseteng.dll", "*\resetengine.dll", "*\resutils.dll", "*\rmclient.dll", "*\rpcnsh.dll", "*\rsaenh.dll", "*\rtutils.dll", "*\rtworkq.dll", "*\samcli.dll", "*\samlib.dll", "*\sapi_onecore.dll", "*\sas.dll", "*\scansetting.dll", "*\scecli.dll", "*\schedcli.dll", "*\secur32.dll", "*\security.dll", "*\sensapi.dll", "*\shell32.dll", "*\shfolder.dll", "*\slc.dll", "*\snmpapi.dll", "*\spectrumsyncclient.dll", "*\spp.dll", "*\sppc.dll", "*\sppcext.dll", "*\srclient.dll", "*\srcore.dll", "*\srmtrace.dll", "*\srpapi.dll", "*\srvcli.dll", "*\ssp_isv.exe_rsaenh.dll", "*\ssp.exe_rsaenh.dll", "*\sspicli.dll", "*\ssshim.dll", "*\staterepository.core.dll", "*\structuredquery.dll", "*\sxshared.dll", "*\systemsettingsthresholdadminflowui.dll", "*\tapi32.dll", "*\tbs.dll", "*\tdh.dll", "*\textshaping.dll", "*\timesync.dll", "*\tpmcoreprovisioning.dll", "*\tquery.dll", "*\tsworkspace.dll", "*\ttdrecord.dll", "*\twext.dll", "*\twinapi.dll", "*\twinui.appcore.dll", "*\uianimation.dll", "*\uiautomationcore.dll", "*\uireng.dll", "*\uiribbon.dll", "*\umpdc.dll", "*\unattend.dll", "*\updatepolicy.dll", "*\upshared.dll", "*\urlmon.dll", "*\userenv.dll", "*\utildll.dll", "*\uxinit.dll", "*\uxtheme.dll", "*\vaultcli.dll", "*\vdsutil.dll", "*\version.dll", "*\virtdisk.dll", "*\vssapi.dll", "*\vsstrace.dll", "*\wbemprox.dll", "*\wbemsvc.dll", "*\wcmapi.dll", "*\wcnnetsh.dll", "*\wdi.dll", "*\wdscore.dll", "*\webservices.dll", "*\wecapi.dll", "*\wer.dll", "*\wevtapi.dll", "*\whhelper.dll", "*\wimgapi.dll", "*\winbio.dll", "*\winbrand.dll", "*\windows.storage.dll", "*\windows.storage.search.dll", "*\windows.ui.immersive.dll", "*\windowscodecs.dll", "*\windowscodecsext.dll", "*\windowsudk.shellcommon.dll", "*\winhttp.dll", "*\wininet.dll", "*\winipsec.dll", "*\winmde.dll", "*\winmm.dll", "*\winnsi.dll", "*\winrnr.dll", "*\winscard.dll", "*\winsqlite3.dll", "*\winsta.dll", "*\winsync.dll", "*\wkscli.dll", "*\wlanapi.dll", "*\wlancfg.dll", "*\wldp.dll", "*\wlidprov.dll", "*\wmiclnt.dll", "*\wmidcom.dll", "*\wmiutils.dll", "*\wmpdui.dll", "*\wmsgapi.dll", "*\wofutil.dll", "*\wpdshext.dll", "*\wscapi.dll", "*\wsdapi.dll", "*\wshbth.dll", "*\wshelper.dll", "*\wsmsvc.dll", "*\wtsapi32.dll", "*\wwancfg.dll", "*\wwapi.dll", "*\xmllite.dll", "*\xolehlp.dll", "*\xpsservices.dll", "*\xwizards.dll", "*\xwtpw32.dll", "*\amsi.dll", "*\appraiser.dll", "*\COMRES.DLL", "*\cryptnet.dll", "*\DispBroker.dll", "*\dsound.dll", "*\dxilconv.dll", "*\FxsCompose.dll", "*\FXSRESM.DLL", "*\msdtcVSp1res.dll", "*\PrintIsolationProxy.dll", "*\rdpendp.dll", "*\rpchttp.dll", "*\storageusage.dll", "*\utcutil.dll", "*\WfsR.dll", "*\igd10iumd64.dll", "*\igd12umd64.dll", "*\igdumdim64.dll", "*\igdusc64.dll", "*\TSMSISrv.dll", "*\TSVIPSrv.dll", "*\wbemcomn.dll", "*\WLBSCTRL.dll", "*\wow64log.dll", "*\WptsExtensions.dll")) and (not ((action_module_path in ("*C:\$WINDOWS.~BT\*", "*C:\$WinREAgent\*", "*C:\Windows\SoftwareDistribution\*", "*C:\Windows\System32\*", "*C:\Windows\SystemTemp\*", "*C:\Windows\SysWOW64\*", "*C:\Windows\WinSxS\*", "*C:\Windows\SyChpe32\*")) or (action_module_path contains "C:\Windows\Temp\" and (actor_process_image_path in ("C:\Windows\WinSxS\arm64*", "C:\Windows\UUS\arm64\*")) and (actor_process_image_path in ("*\TiWorker.exe", "*\wuaucltcore.exe"))) or (action_module_path contains "C:\Windows\Microsoft.NET\" and action_module_path contains "\cscui.dll") or (action_module_path contains "C:\ProgramData\Microsoft\Windows Defender\Platform\" and action_module_path contains "\version.dll") or (action_module_path contains "C:\Program Files\WindowsApps\Microsoft.DirectXRuntime_" and action_module_path contains "\d3dx9_43.dll"))) and (not ((action_module_path contains "C:\Program Files\Microsoft\Exchange Server\" and action_module_path contains "\mswb7.dll") or (action_module_path contains "C:\Program Files\Arsenal-Image-Mounter-" and (action_module_path in ("*\mi.dll", "*\miutils.dl"))) or (actor_process_image_path = "C:\Program Files\Common Files\microsoft shared\ClickToRun\OfficeClickToRun.exe" and action_module_path = "C:\Program Files\Common Files\microsoft shared\ClickToRun\AppVPolicy.dll") or action_module_path contains "C:\Packages\Plugins\Microsoft.GuestConfiguration.ConfigurationforWindows\" or ((actor_process_image_path in ("*C:\Program Files\WindowsApps\DellInc.DellSupportAssistforPCs*", "*C:\Windows\System32\backgroundTaskHost.exe*")) and action_module_path contains "C:\Program Files\WindowsApps\DellInc.DellSupportAssistforPCs") or (actor_process_image_path contains "C:\Program Files\WindowsApps\DellInc.DellSupportAssistforPCs" and actor_process_image_path contains "\wldp.dll") or ((actor_process_image_path in ("C:\Program Files\CheckPoint\*", "C:\Program Files (x86)\CheckPoint\*")) and actor_process_image_path contains "\SmartConsole.exe" and (action_module_path in ("C:\Program Files\CheckPoint\*", "C:\Program Files (x86)\CheckPoint\*")) and action_module_path contains "\PolicyManager.dll")))))
```

## [HIGH] Potential Waveedit.DLL Sideloading

Detects potential DLL sideloading of "waveedit.dll", which is part of the Nero WaveEditor audio editing software.

author: X__Junior (Nextron Systems) | status: test | rule: `image_load/image_load_side_load_waveedit.yml` | id: `71b31e99-9ad0-47d4-aeb5-c0ca3928eeeb` | tags: attack.persistence, attack.privilege-escalation, attack.execution, attack.stealth, attack.t1574.001

False positives: Unlikely

```sql
config case_sensitive = false | preset=xdr_image_load | filter event_type = ENUM.LOAD_IMAGE and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_module_path contains "\waveedit.dll" and (not ((actor_process_image_path in ("C:\Program Files (x86)\Nero\Nero Apps\Nero WaveEditor\waveedit.exe", "C:\Program Files\Nero\Nero Apps\Nero WaveEditor\waveedit.exe")) and (action_module_path in ("C:\Program Files (x86)\Nero\Nero Apps\Nero WaveEditor\*", "C:\Program Files\Nero\Nero Apps\Nero WaveEditor\*"))))))
```

## [HIGH] Potential appverifUI.DLL Sideloading

Detects potential DLL sideloading of "appverifUI.dll"

author: X__Junior (Nextron Systems) | status: test | rule: `image_load/image_load_side_load_appverifui.yml` | id: `ee6cea48-c5b6-4304-a332-10fc6446f484` | tags: attack.persistence, attack.privilege-escalation, attack.execution, attack.stealth, attack.t1574.001

False positives: Unlikely

```sql
config case_sensitive = false | preset=xdr_image_load | filter event_type = ENUM.LOAD_IMAGE and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_module_path contains "\appverifUI.dll" and (not ((actor_process_image_path in ("C:\Windows\SysWOW64\appverif.exe", "C:\Windows\System32\appverif.exe")) and (action_module_path in ("C:\Windows\System32\*", "C:\Windows\SysWOW64\*", "C:\Windows\WinSxS\*"))))))
```

## [HIGH] System Control Panel Item Loaded From Uncommon Location

Detects image load events of system control panel items (.cpl) from uncommon or non-system locations that may indicate DLL sideloading or other abuse techniques.

author: Anish Bogati | status: test | rule: `image_load/image_load_side_load_cpl_from_non_system_location.yml` | id: `2b140a5c-dc02-4bb8-b6b1-8bdb45714cde` | tags: attack.persistence, attack.privilege-escalation, attack.execution, attack.stealth, attack.t1574.001

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_image_load | filter event_type = ENUM.LOAD_IMAGE and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((action_module_path in ("*\appwiz.cpl", "*\bthprops.cpl", "*\hdwwiz.cpl")) and (not (action_module_path in ("C:\Windows\Prefetch\*", "C:\Windows\System32\*", "C:\Windows\SysWOW64\*", "C:\Windows\WinSxS\*")))))
```

## [HIGH] Time Travel Debugging Utility Usage - Image

Detects usage of Time Travel Debugging Utility. Adversaries can execute malicious processes and dump processes, such as lsass.exe, via tttracer.exe.

author: Ensar Şamil, @sblmsrsn, @oscd_initiative | status: test | rule: `image_load/image_load_dll_tttracer_module_load.yml` | id: `e76c8240-d68f-4773-8880-5c6f63595aaf` | tags: attack.credential-access, attack.stealth, attack.t1218, attack.t1003.001

False positives: Legitimate usage by software developers/testers

```sql
config case_sensitive = false | preset=xdr_image_load | filter event_type = ENUM.LOAD_IMAGE and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_module_path in ("*\ttdrecord.dll", "*\ttdwriter.dll", "*\ttdloader.dll")))
```

## [HIGH] UAC Bypass Using Iscsicpl - ImageLoad

Detects the "iscsicpl.exe" UAC bypass technique that leverages a DLL Search Order hijacking technique to load a custom DLL's from temp or a any user controlled location in the users %PATH%

author: Nasreddine Bencherchali (Nextron Systems) | status: test | rule: `image_load/image_load_uac_bypass_iscsicpl.yml` | id: `9ed5959a-c43c-4c59-84e3-d28628429456` | tags: attack.privilege-escalation, attack.t1548.002

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_image_load | filter event_type = ENUM.LOAD_IMAGE and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((actor_process_image_path = "C:\Windows\SysWOW64\iscsicpl.exe" and action_module_path contains "\iscsiexe.dll") and (not (action_module_path contains "C:\Windows\" and action_module_path contains "iscsiexe.dll"))))
```

## [HIGH] UAC Bypass With Fake DLL

Attempts to load dismcore.dll after dropping it

author: oscd.community, Dmitry Uchakin | status: test | rule: `image_load/image_load_uac_bypass_via_dism.yml` | id: `a5ea83a7-05a5-44c1-be2e-addccbbd8c03` | tags: attack.persistence, attack.privilege-escalation, attack.execution, attack.stealth, attack.t1548.002, attack.t1574.001

False positives: Actions of a legitimate telnet client

```sql
config case_sensitive = false | preset=xdr_image_load | filter event_type = ENUM.LOAD_IMAGE and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((actor_process_image_path contains "\dism.exe" and action_module_path contains "\dismcore.dll") and (not action_module_path = "C:\Windows\System32\Dism\dismcore.dll")))
```

## [HIGH] VBA DLL Loaded Via Office Application

Detects VB DLL's loaded by an office application. Which could indicate the presence of VBA Macros.

author: Antonlovesdnb | status: test | rule: `image_load/image_load_office_vbadll_load.yml` | id: `e6ce8457-68b1-485b-9bdd-3c2b5d679aa9` | tags: attack.execution, attack.t1204.002

False positives: Legitimate macro usage. Add the appropriate filter according to your environment

```sql
config case_sensitive = false | preset=xdr_image_load | filter event_type = ENUM.LOAD_IMAGE and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((actor_process_image_path in ("*\excel.exe", "*\mspub.exe", "*\onenote.exe", "*\onenoteim.exe", "*\outlook.exe", "*\powerpnt.exe", "*\winword.exe")) and (action_module_path in ("*\VBE7.DLL", "*\VBEUI.DLL", "*\VBE7INTL.DLL"))))
```

## [HIGH] WMI Persistence - Command Line Event Consumer

Detects WMI command line event consumers

author: Thomas Patzke | status: test | rule: `image_load/image_load_wmi_persistence_commandline_event_consumer.yml` | id: `05936ce2-ee05-4dae-9d03-9a391cf2d2c6` | tags: attack.privilege-escalation, attack.t1546.003, attack.persistence

False positives: Unknown (data set is too small; further testing needed)

```sql
config case_sensitive = false | preset=xdr_image_load | filter event_type = ENUM.LOAD_IMAGE and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (actor_process_image_path = "C:\Windows\System32\wbem\WmiPrvSE.exe" and action_module_path contains "\wbemcons.dll"))
```

## [HIGH] Wmiprvse Wbemcomn DLL Hijack

Detects a threat actor creating a file named `wbemcomn.dll` in the `C:\Windows\System32\wbem\` directory over the network and loading it for a WMI DLL Hijack scenario.

author: Roberto Rodriguez (Cyb3rWard0g), OTR (Open Threat Research) | status: test | rule: `image_load/image_load_wmiprvse_wbemcomn_dll_hijack.yml` | id: `7707a579-e0d8-4886-a853-ce47e4575aaa` | tags: attack.execution, attack.t1047, attack.lateral-movement, attack.t1021.002

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_image_load | filter event_type = ENUM.LOAD_IMAGE and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (actor_process_image_path contains "\wmiprvse.exe" and action_module_path contains "\wbem\wbemcomn.dll"))
```
