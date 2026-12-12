# Sigma hunts for Cortex XDR: windows-triage: file_delete

3 hunts, highest level first. Back to [index](README.md).

## [HIGH] Exchange PowerShell Cmdlet History Deleted

Detects the deletion of the Exchange PowerShell cmdlet History logs which may indicate an attempt to destroy forensic evidence

author: Nasreddine Bencherchali (Nextron Systems) | status: test | rule: `file/file_delete/file_delete_win_delete_exchange_powershell_logs.yml` | id: `a55349d8-9588-4c5a-8e3b-1925fe2a4ffe` | tags: attack.stealth, attack.t1070

False positives: Possible FP during log rotation

```sql
config case_sensitive = false | preset=xdr_file | filter (event_type = ENUM.FILE and event_sub_type = ENUM.FILE_REMOVE) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_file_path contains "\Logging\CmdletInfra\LocalPowerShell\Cmdlet\" and action_file_path contains "_Cmdlet_"))
```

## [HIGH] Prefetch File Deleted

Detects the deletion of a prefetch file which may indicate an attempt to destroy forensic evidence

author: Cedric MAURUGEON | status: test | rule: `file/file_delete/file_delete_win_delete_prefetch.yml` | id: `0a1f9d29-6465-4776-b091-7f43b26e4c89` | tags: attack.stealth, attack.t1070.004

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_file | filter (event_type = ENUM.FILE and event_sub_type = ENUM.FILE_REMOVE) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((action_file_path contains ":\Windows\Prefetch\" and action_file_path contains ".pf") and (not (actor_process_image_path contains ":\windows\system32\svchost.exe" and (actor_effective_username in ("*AUTHORI*", "*AUTORI*"))))))
```

## [HIGH] Unusual File Deletion by Dns.exe

Detects an unexpected file being deleted by dns.exe which my indicate activity related to remote code execution or other forms of exploitation as seen in CVE-2020-1350 (SigRed)

author: Tim Rauch (Nextron Systems), Elastic (idea) | status: test | rule: `file/file_delete/file_delete_win_unusual_deletion_by_dns_exe.yml` | id: `8f0b1fb1-9bd4-4e74-8cdf-a8de4d2adfd0` | tags: attack.persistence, attack.initial-access, attack.t1133

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_file | filter (event_type = ENUM.FILE and event_sub_type = ENUM.FILE_REMOVE) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (actor_process_image_path contains "\dns.exe" and (not action_file_path contains "\dns.log")))
```
