# Sigma hunts for Cortex XDR: linux-triage: file_event

2 hunts, highest level first. Back to [index](README.md).

## [HIGH] Triple Cross eBPF Rootkit Default LockFile

Detects the creation of the file "rootlog" which is used by the TripleCross rootkit as a way to check if the backdoor is already running.

author: Nasreddine Bencherchali (Nextron Systems) | status: test | rule: `file_event/file_event_lnx_triple_cross_rootkit_lock_file.yml` | id: `c0239255-822c-4630-b7f1-35362bcb8f44` | tags: attack.stealth

False positives: Unlikely

```sql
config case_sensitive = false | preset=xdr_file | filter event_type = ENUM.FILE and (agent_os_type = ENUM.AGENT_OS_LINUX and action_file_path = "/tmp/rootlog")
```

## [HIGH] Triple Cross eBPF Rootkit Default Persistence

Detects the creation of "ebpfbackdoor" files in both "cron.d" and "sudoers.d" directories. Which both are related to the TripleCross persistence method

author: Nasreddine Bencherchali (Nextron Systems) | status: test | rule: `file_event/file_event_lnx_triple_cross_rootkit_persistence.yml` | id: `1a2ea919-d11d-4d1e-8535-06cda13be20f` | tags: attack.privilege-escalation, attack.execution, attack.persistence, attack.t1053.003

False positives: Unlikely

```sql
config case_sensitive = false | preset=xdr_file | filter event_type = ENUM.FILE and (agent_os_type = ENUM.AGENT_OS_LINUX and action_file_path contains "ebpfbackdoor")
```
