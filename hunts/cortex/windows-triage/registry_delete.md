# Sigma hunts for Cortex XDR: windows-triage: registry_delete

1 hunts, highest level first. Back to [index](README.md).

## [HIGH] Removal Of AMSI Provider Registry Keys

Detects the deletion of AMSI provider registry key entries in HKLM\Software\Microsoft\AMSI. This technique could be used by an attacker in order to disable AMSI inspection.

author: frack113 | status: test | rule: `registry/registry_delete/registry_delete_removal_amsi_registry_key.yml` | id: `41d1058a-aea7-4952-9293-29eaaf516465` | tags: attack.defense-impairment, attack.t1685

False positives: Unlikely

```sql
config case_sensitive = false | preset=xdr_registry | filter (event_type = ENUM.REGISTRY and (event_sub_type in (ENUM.REGISTRY_DELETE_KEY, ENUM.REGISTRY_DELETE_VALUE))) and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((action_registry_key_name in ("*{2781761E-28E0-4109-99FE-B9D127C57AFE}", "*{A7C452EF-8E9F-42EB-9F2B-245613CA0DC9}")) and (not ((actor_process_image_path in ("C:\ProgramData\Microsoft\Windows Defender\Platform\*", "C:\Program Files\Windows Defender\*", "C:\Program Files (x86)\Windows Defender\*")) and actor_process_image_path contains "\MsMpEng.exe"))))
```
