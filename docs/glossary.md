# Glossary

Terms used across the kit, in alphabetical order within each group.

## Investigation

| Term | Meaning |
|---|---|
| **Behaviour hunt** | A search for a technique (for example "Word starting PowerShell") rather than a specific file or address. It still works when the attacker changes tools. The `hunts/` packs are behaviour hunts. |
| **C2** | Command and control: the server that malware calls home to for instructions. |
| **False positive** | A rule firing on legitimate activity. Every rule has some. Judge each hit by whether it fits the machine's normal use. |
| **IOC (indicator of compromise)** | A concrete artifact of an attack: a file hash, IP address, domain, file path, registry key or account name. |
| **Lateral movement** | An attacker moving from one compromised machine to others, typically with stolen credentials over SMB, RDP, WinRM or SSH. |
| **Live response** | Running commands on a machine while it's still running, usually through an EDR or remote shell. |
| **LOLBin (living-off-the-land binary)** | A legitimate, signed system program abused by attackers, such as `certutil`, `mshta`, `rundll32`, `regsvr32` or `bitsadmin`. See [LOLBAS](https://lolbas-project.github.io/) and [GTFOBins](https://gtfobins.github.io/). |
| **MITRE ATT&CK** | A public catalogue of attacker *tactics* (goals, such as persistence) and *techniques* (methods, such as T1053 scheduled tasks). Rule tags such as `attack.t1053.005` refer to it. |
| **Network logon** | A logon over the network (Windows logon type 3), as used by PowerShell remoting. It doesn't leave reusable credentials in the target's memory, unlike an interactive or RDP logon. |
| **Persistence** | Whatever makes malware start again after a reboot or logoff: Run keys, services, scheduled tasks, cron, systemd units, shell init files and so on. |
| **Pivot** | Using one finding (a hash, IP or time) to search for related activity. |
| **SHA-256 / hash** | A fingerprint of a file's contents. Two files with the same SHA-256 are identical. Search it on [VirusTotal](https://www.virustotal.com/) to see whether it's known. |
| **Timeline** | Events from many sources sorted by time, so you can read the order in which things happened. |
| **Triage** | A quick, broad collection and first look, to decide whether a machine is compromised and how urgently. |
| **Volatility order** | Collecting what disappears first (memory, processes, network connections) before what lasts (files on disk, logs). |

## Detection formats and query languages

| Term | Meaning |
|---|---|
| **ASIM** | Microsoft Sentinel's Advanced Security Information Model: parsers such as `imProcessCreate` that give logs from different sources the same field names. |
| **DRL (Detection Rule License)** | The license on SigmaHQ rules. Sharing converted rules is allowed as long as each keeps its author credit. |
| **ECS** | Elastic Common Schema: Elastic's standard field names, such as `process.executable` and `host.name`. |
| **ES\|QL** | Elasticsearch's piped query language (`FROM … \| WHERE … \| STATS …`). |
| **KQL** | Kusto Query Language, used by Microsoft Sentinel and Defender XDR advanced hunting. (Kibana also has an unrelated "KQL" search syntax.) |
| **NDJSON** | Newline-delimited JSON: one JSON object per line. Elastic imports detection rules in this format. |
| **Sigma** | A vendor-neutral YAML format for log detection rules. One Sigma rule can be converted to many query languages. [SigmaHQ](https://github.com/SigmaHQ/sigma) maintains the main public collection. |
| **Sigma level** | How serious a match is: `informational`, `low`, `medium`, `high`, `critical`. |
| **Sigma status** | How mature a rule is: `stable` and `test` are reviewed; `experimental` is new and noisier. |
| **SPL** | Splunk's Search Processing Language. |
| **VQL** | Velociraptor Query Language: the SQL-like language Velociraptor artifacts are written in. |
| **XQL** | Cortex Query Language, used by Palo Alto Cortex XDR and XSIAM. |
| **YARA** | A rule language for matching patterns in files, mostly used to identify malware families. YARA-X is its current Rust implementation. |

## Products and tool types

| Term | Meaning |
|---|---|
| **EDR / XDR** | Endpoint (or extended) detection and response: an agent on each machine that records process, file, network and registry activity and can isolate a host. Examples: Defender for Endpoint, CrowdStrike, Cortex XDR, SentinelOne. |
| **KAPE** | Kroll Artifact Parser and Extractor, a Windows triage collector. Velociraptor's Triage Artifacts cover the same file targets. |
| **Offline collector** | A pre-configured executable that collects a chosen set of artifacts into a zip with no server connection. Velociraptor builds them. |
| **SOC** | Security operations centre: the team that monitors alerts and runs first-line investigation. |
| **SIEM** | Security information and event management: a central log store you can search and alert on. Examples: Splunk, Elastic, Sentinel, Wazuh. |

## Windows artifacts

| Term | Meaning |
|---|---|
| **$MFT** | The NTFS Master File Table: a record of every file on the volume, with timestamps. It's locked while Windows runs, so collecting it needs a raw-disk tool such as Velociraptor. |
| **Amcache** | `Amcache.hve`, a registry hive recording executables that ran or were installed, with their SHA-1. Locked while Windows runs. |
| **Authenticode** | Microsoft's code-signing scheme. "Validly signed" means the signature is intact and chains to a trusted publisher. It says who made a file, not that the file is safe. |
| **COM hijack** | Registering a per-user COM class (`HKCU\Software\Classes\CLSID`) so that a program loads the attacker's DLL instead of the real one. |
| **EVTX** | The Windows event log file format (`Security.evtx`, `System.evtx` and so on). |
| **IFEO** | Image File Execution Options, a registry key that can attach a "debugger" to any program name, so that the attacker's program runs whenever that program starts. |
| **Prefetch** | `C:\Windows\Prefetch\*.pf`: Windows records each program's first runs, run count and last eight run times there. Proof that something ran. |
| **Run key** | `…\CurrentVersion\Run` and `RunOnce` registry keys: programs started at logon. |
| **ServiceDll** | The DLL a shared `svchost.exe` service actually loads. Attackers replace or add one to hide inside svchost. |
| **Shimcache** | AppCompatCache, a registry record of executables Windows has seen, kept for compatibility. It shows presence, not necessarily execution. |
| **SilentProcessExit** | A registry feature that launches a "monitor" program when another program exits. It can be abused for persistence. |
| **SRUM** | System Resource Usage Monitor: per-application network and resource use over about 30 days. |
| **Sysmon** | Microsoft Sysinternals System Monitor: a free driver that logs detailed process, network, file and registry events to the event log. Most Windows Sigma rules assume it. |
| **Tarrask** | A technique (named after malware seen in 2022) that deletes a scheduled task's security descriptor (`SD` value), so the task still runs but `schtasks` and Task Scheduler don't show it. |
| **WMI event subscription** | A filter, consumer and binding in `root\subscription` that runs a command or script when an event occurs. A fileless persistence method. |

## Linux artifacts

| Term | Meaning |
|---|---|
| **AUR** | The Arch User Repository: user-submitted build scripts, not vetted by Arch. Malicious AUR packages have shipped remote-access trojans. |
| **auditd** | The Linux audit daemon. With rules configured, it logs process executions, file access and privilege changes, which is what most Linux Sigma rules need. |
| **Bodyfile** | A text file of file metadata (path, size, MAC times) that The Sleuth Kit's `mactime` turns into a timeline. UAC produces one. |
| **Journal** | systemd's binary log, read with `journalctl`. |
| **`ld.so.preload`** | `/etc/ld.so.preload`: libraries loaded into every program. Empty or missing on almost every system, so any entry is suspicious. It's a classic rootkit technique. |
| **PAM** | Pluggable Authentication Modules: the libraries that check passwords for login, SSH and sudo. A rogue PAM module can log or bypass passwords. |
| **SUID / SGID** | File permission bits that make a program run as its owner (often root) or group. A new or unowned SUID binary is a privilege-escalation backdoor. |
| **Sysmon for Linux** | Microsoft's port of Sysmon to Linux, logging to syslog. |
