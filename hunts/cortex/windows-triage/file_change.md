# Sigma hunts for Cortex XDR: windows-triage: file_change

1 hunts, highest level first. Back to [index](README.md).

## [HIGH] Unusual File Modification by dns.exe

Detects an unexpected file being modified by dns.exe which my indicate activity related to remote code execution or other forms of exploitation as seen in CVE-2020-1350 (SigRed)

author: Tim Rauch (Nextron Systems), Elastic (idea) | status: test | rule: `file/file_change/file_change_win_unusual_modification_by_dns_exe.yml` | id: `9f383dc0-fdeb-4d56-acbc-9f9f4f8f20f3` | tags: attack.persistence, attack.initial-access, attack.t1133

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_file | filter event_type = ENUM.FILE and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (actor_process_image_path contains "\dns.exe" and (not action_file_path contains "\dns.log")))
```
