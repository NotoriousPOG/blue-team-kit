# Sigma hunts for Cortex XDR: linux-triage: process_creation

31 hunts, highest level first. Back to [index](README.md).

## [HIGH] Capsh Shell Invocation - Linux

Detects the use of the "capsh" utility to invoke a shell.

author: Li Ling, Andy Parkidomo, Robert Rakowski, Blake Hartstein (Bloomberg L.P.) | status: test | rule: `process_creation/proc_creation_lnx_capsh_shell_invocation.yml` | id: `db1ac3be-f606-4e3a-89e0-9607cbe6b98a` | tags: attack.execution, attack.t1059

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_LINUX and (action_process_image_path contains "/capsh" and action_process_image_command_line contains " --"))
```

## [HIGH] Copy Passwd Or Shadow From TMP Path

Detects when the file "passwd" or "shadow" is copied from tmp path

author: Joseliyo Sanchez, @Joseliyo_Jstnk | status: test | rule: `process_creation/proc_creation_lnx_cp_passwd_or_shadow_tmp.yml` | id: `fa4aaed5-4fe0-498d-bbc0-08e3346387ba` | tags: attack.credential-access, attack.t1552.001

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_LINUX and (action_process_image_path contains "/cp" and action_process_image_command_line contains "/tmp/" and (action_process_image_command_line in ("*passwd*", "*shadow*"))))
```

## [HIGH] ESXi Admin Permission Assigned To Account Via ESXCLI

Detects execution of the "esxcli" command with the "system" and "permission" flags in order to assign admin permissions to an account.

author: Nasreddine Bencherchali (Nextron Systems) | status: test | rule: `process_creation/proc_creation_lnx_esxcli_permission_change_admin.yml` | id: `9691f58d-92c1-4416-8bf3-2edd753ec9cf` | tags: attack.persistence, attack.execution, attack.privilege-escalation, attack.t1059.012, attack.t1098

False positives: Legitimate administration activities

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_LINUX and (action_process_image_path contains "/esxcli" and action_process_image_command_line contains "system" and (action_process_image_command_line contains " permission " and action_process_image_command_line contains " set" and action_process_image_command_line contains "Admin")))
```

## [HIGH] History File Deletion

Detects events in which a history file gets deleted, e.g. the ~/bash_history to remove traces of malicious activity

author: Florian Roth (Nextron Systems) | status: test | rule: `process_creation/proc_creation_lnx_susp_history_delete.yml` | id: `1182f3b3-e716-4efa-99ab-d2685d04360f` | tags: attack.impact, attack.t1565.001

False positives: Legitimate administration activities

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_LINUX and ((action_process_image_path in ("*/rm", "*/unlink", "*/shred")) and ((action_process_image_command_line in ("*/.bash_history*", "*/.zsh_history*")) or (action_process_image_command_line in ("*_history", "*.history", "*zhistory")))))
```

## [HIGH] Inline Python Execution - Spawn Shell Via OS System Library

Detects execution of inline Python code via the "-c" in order to call the "system" function from the "os" library, and spawn a shell.

author: Li Ling, Andy Parkidomo, Robert Rakowski, Blake Hartstein (Bloomberg L.P.) | status: test | rule: `process_creation/proc_creation_lnx_python_shell_os_system.yml` | id: `2d2f44ff-4611-4778-a8fc-323a0e9850cc` | tags: attack.execution, attack.t1059

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_LINUX and (((action_process_image_path in ("*/python", "*/python2", "*/python3")) or (action_process_image_path in ("*/python2.*", "*/python3.*"))) and ((action_process_image_command_line contains " -c " and action_process_image_command_line contains "os.system(") and (action_process_image_command_line in ("*/bin/bash*", "*/bin/dash*", "*/bin/fish*", "*/bin/sh*", "*/bin/zsh*")))))
```

## [HIGH] Linux Crypto Mining Indicators

Detects command line parameters or strings often used by crypto miners

author: Florian Roth (Nextron Systems) | status: test | rule: `process_creation/proc_creation_lnx_crypto_mining.yml` | id: `9069ea3c-b213-4c52-be13-86506a227ab1` | tags: attack.impact, attack.t1496

False positives: Legitimate use of crypto miners

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_LINUX and (action_process_image_command_line in ("* --cpu-priority=*", "*--donate-level=0*", "* -o pool.*", "* --nicehash*", "* --algo=rx/0 *", "*stratum+tcp://*", "*stratum+udp://*", "*sh -c /sbin/modprobe msr allow_writes=on*", "*LS1kb25hdGUtbGV2ZWw9*", "*0tZG9uYXRlLWxldmVsP*", "*tLWRvbmF0ZS1sZXZlbD*", "*c3RyYXR1bSt0Y3A6Ly*", "*N0cmF0dW0rdGNwOi8v*", "*zdHJhdHVtK3RjcDovL*", "*c3RyYXR1bSt1ZHA6Ly*", "*N0cmF0dW0rdWRwOi8v*", "*zdHJhdHVtK3VkcDovL*")))
```

## [HIGH] Linux HackTool Execution

Detects known hacktool execution based on image name.

author: Nasreddine Bencherchali (Nextron Systems), Georg Lauenstein (sure[secure]) | status: test | rule: `process_creation/proc_creation_lnx_susp_hktl_execution.yml` | id: `a015e032-146d-4717-8944-7a1884122111` | tags: attack.execution, attack.resource-development, attack.t1587

False positives: Unlikely

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_LINUX and ((action_process_image_path in ("*/crackmapexec", "*/havoc", "*/merlin-agent", "*/merlinServer-Linux-x64", "*/msfconsole", "*/msfvenom", "*/ps-empire server", "*/ps-empire", "*/sliver-client", "*/sliver-server", "*/Villain.py")) or (action_process_image_path in ("*/cobaltstrike*", "*/teamserver*")) or (action_process_image_path in ("*/autorecon", "*/httpx", "*/legion", "*/naabu", "*/netdiscover", "*/nuclei", "*/recon-ng")) or action_process_image_path contains "/sniper" or (action_process_image_path in ("*/dirb", "*/dirbuster", "*/eyewitness", "*/feroxbuster", "*/ffuf", "*/gobuster", "*/wfuzz", "*/whatweb")) or (action_process_image_path in ("*/joomscan", "*/nikto", "*/wpscan")) or (action_process_image_path in ("*/aircrack-ng", "*/bloodhound-python", "*/bpfdos", "*/ebpfki", "*/evil-winrm", "*/hashcat", "*/hoaxshell.py", "*/hydra", "*/john", "*/ncrack", "*/nxc-ubuntu-latest", "*/pidhide", "*/pspy32", "*/pspy32s", "*/pspy64", "*/pspy64s", "*/setoolkit", "*/sqlmap", "*/writeblocker")) or action_process_image_path contains "/linpeas"))
```

## [HIGH] Linux Recon Indicators

Detects events with patterns found in commands used for reconnaissance on linux systems

author: Florian Roth (Nextron Systems) | status: test | rule: `process_creation/proc_creation_lnx_susp_recon_indicators.yml` | id: `0cf7a157-8879-41a2-8f55-388dd23746b7` | tags: attack.reconnaissance, attack.t1592.004, attack.credential-access, attack.t1552.001

False positives: Legitimate administration activities

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_LINUX and (action_process_image_command_line in ("* -name .htpasswd*", "* -perm -4000 *")))
```

## [HIGH] Linux Webshell Indicators

Detects suspicious sub processes of web server processes

author: Florian Roth (Nextron Systems), Nasreddine Bencherchali (Nextron Systems) | status: test | rule: `process_creation/proc_creation_lnx_webshell_detection.yml` | id: `818f7b24-0fba-4c49-a073-8b755573b9c7` | tags: attack.persistence, attack.t1505.003

False positives: Web applications that invoke Linux command line tools

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_LINUX and (((actor_process_image_path in ("*/httpd", "*/lighttpd", "*/nginx", "*/apache2", "*/node", "*/caddy")) or (actor_process_command_line contains "/bin/java" and actor_process_command_line contains "tomcat") or (actor_process_command_line contains "/bin/java" and actor_process_command_line contains "websphere")) and (action_process_image_path in ("*/whoami", "*/ifconfig", "*/ip", "*/bin/uname", "*/bin/cat", "*/bin/crontab", "*/hostname", "*/iptables", "*/netstat", "*/pwd", "*/route"))))
```

## [HIGH] OMIGOD SCX RunAsProvider ExecuteScript

Rule to detect the use of the SCX RunAsProvider ExecuteScript to execute any UNIX/Linux script using the /bin/sh shell.
Script being executed gets created as a temp file in /tmp folder with a scx* prefix.
Then it is invoked from the following directory /etc/opt/microsoft/scx/conf/tmpdir/.
The file in that directory has the same prefix scx*. SCXcore, started as the Microsoft Operations Manager UNIX/Linux Agent, is now used in a host of products including
Microsoft Operations Manager, Microsoft Azure, and Microsoft Operations Management Suite.

author: Roberto Rodriguez (Cyb3rWard0g), OTR (Open Threat Research), MSTIC | status: test | rule: `process_creation/proc_creation_lnx_omigod_scx_runasprovider_executescript.yml` | id: `6eea1bf6-f8d2-488a-a742-e6ef6c1b67db` | tags: attack.privilege-escalation, attack.initial-access, attack.execution, attack.t1068, attack.t1190, attack.t1203

False positives: Legitimate use of SCX RunAsProvider ExecuteScript.

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_LINUX and (action_process_username = "root" and action_process_logon_id = 0 and action_process_cwd = "/var/opt/microsoft/scx/tmp" and action_process_image_command_line contains "/etc/opt/microsoft/scx/conf/tmpdir/scx"))
```

## [HIGH] OMIGOD SCX RunAsProvider ExecuteShellCommand

Rule to detect the use of the SCX RunAsProvider Invoke_ExecuteShellCommand to execute any UNIX/Linux command using the /bin/sh shell.
SCXcore, started as the Microsoft Operations Manager UNIX/Linux Agent, is now used in a host of products including
Microsoft Operations Manager, Microsoft Azure, and Microsoft Operations Management Suite.

author: Roberto Rodriguez (Cyb3rWard0g), OTR (Open Threat Research), MSTIC | status: test | rule: `process_creation/proc_creation_lnx_omigod_scx_runasprovider_executeshellcommand.yml` | id: `21541900-27a9-4454-9c4c-3f0a4240344a` | tags: attack.privilege-escalation, attack.initial-access, attack.execution, attack.t1068, attack.t1190, attack.t1203

False positives: Legitimate use of SCX RunAsProvider Invoke_ExecuteShellCommand.

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_LINUX and (action_process_username = "root" and action_process_logon_id = 0 and action_process_cwd = "/var/opt/microsoft/scx/tmp" and action_process_image_command_line contains "/bin/sh"))
```

## [HIGH] Potential GobRAT File Discovery Via Grep

Detects the use of grep to discover specific files created by the GobRAT malware

author: Joseliyo Sanchez, @Joseliyo_Jstnk | status: test | rule: `process_creation/proc_creation_lnx_malware_gobrat_grep_payload_discovery.yml` | id: `e34cfa0c-0a50-4210-9cb3-5632d08eb041` | tags: attack.discovery, attack.t1082

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_LINUX and (action_process_image_path contains "/grep" and (action_process_image_command_line in ("*apached*", "*frpc*", "*sshd.sh*", "*zone.arm*"))))
```

## [HIGH] Potential Netcat Reverse Shell Execution

Detects execution of netcat with the "-e" flag followed by common shells. This could be a sign of a potential reverse shell setup.

author: @d4ns4n_, Nasreddine Bencherchali (Nextron Systems) | status: test | rule: `process_creation/proc_creation_lnx_netcat_reverse_shell.yml` | id: `7f734ed0-4f47-46c0-837f-6ee62505abd9` | tags: attack.execution, attack.t1059

False positives: Unlikely

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_LINUX and ((action_process_image_path in ("*/nc", "*/ncat")) and (action_process_image_command_line in ("* -c *", "* -e *")) and (action_process_image_command_line in ("* ash*", "* bash*", "* bsh*", "* csh*", "* ksh*", "* pdksh*", "* sh*", "* tcsh*", "*/bin/ash*", "*/bin/bash*", "*/bin/bsh*", "*/bin/csh*", "*/bin/ksh*", "*/bin/pdksh*", "*/bin/sh*", "*/bin/tcsh*", "*/bin/zsh*", "*$IFSash*", "*$IFSbash*", "*$IFSbsh*", "*$IFScsh*", "*$IFSksh*", "*$IFSpdksh*", "*$IFSsh*", "*$IFStcsh*", "*$IFSzsh*"))))
```

## [HIGH] Potential PHP Reverse Shell

Detects usage of the PHP CLI with the "-r" flag which allows it to run inline PHP code. The rule looks for calls to the "fsockopen" function which allows the creation of sockets.
Attackers often leverage this in combination with functions such as "exec" or "fopen" to initiate a reverse shell connection.

author: @d4ns4n_ | status: test | rule: `process_creation/proc_creation_lnx_php_reverse_shell.yml` | id: `c6714a24-d7d5-4283-a36b-3ffd091d5f7e` | tags: attack.execution

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_LINUX and (action_process_image_path contains "/php" and (action_process_image_command_line contains " -r " and action_process_image_command_line contains "fsockopen") and (action_process_image_command_line in ("*ash*", "*bash*", "*bsh*", "*csh*", "*ksh*", "*pdksh*", "*sh*", "*tcsh*", "*zsh*"))))
```

## [HIGH] Potential Perl Reverse Shell Execution

Detects execution of the perl binary with the "-e" flag and common strings related to potential reverse shell activity

author: @d4ns4n_, Nasreddine Bencherchali (Nextron Systems) | status: test | rule: `process_creation/proc_creation_lnx_perl_reverse_shell.yml` | id: `259df6bc-003f-4306-9f54-4ff1a08fa38e` | tags: attack.execution

False positives: Unlikely

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_LINUX and ((action_process_image_path contains "/perl" and action_process_image_command_line contains " -e ") and ((action_process_image_command_line contains "fdopen(" and action_process_image_command_line contains "::Socket::INET") or (action_process_image_command_line contains "Socket" and action_process_image_command_line contains "connect" and action_process_image_command_line contains "open" and action_process_image_command_line contains "exec"))))
```

## [HIGH] Python Reverse Shell Execution Via PTY And Socket Modules

Detects the execution of python with calls to the socket and pty module in order to connect and spawn a potential reverse shell.

author: @d4ns4n_, Nasreddine Bencherchali (Nextron Systems) | status: test | rule: `process_creation/proc_creation_lnx_python_reverse_shell.yml` | id: `32e62bc7-3de0-4bb1-90af-532978fe42c0` | tags: attack.execution

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_LINUX and (action_process_image_path contains "python" and (action_process_image_command_line contains " -c " and action_process_image_command_line contains "import" and action_process_image_command_line contains "pty" and action_process_image_command_line contains "socket" and action_process_image_command_line contains "spawn" and action_process_image_command_line contains ".connect")))
```

## [HIGH] Shell Execution GCC  - Linux

Detects the use of the "gcc" utility to execute a shell. Such behavior may be associated with privilege escalation, unauthorized command execution, or to break out from restricted environments.

author: Li Ling, Andy Parkidomo, Robert Rakowski, Blake Hartstein (Bloomberg L.P.) | status: test | rule: `process_creation/proc_creation_lnx_gcc_shell_execution.yml` | id: `9b5de532-a757-4d70-946c-1f3e44f48b4d` | tags: attack.discovery, attack.t1083

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_LINUX and (((action_process_image_path in ("*/c89", "*/c99", "*/gcc")) and action_process_image_command_line contains "-wrapper") and (action_process_image_command_line in ("*/bin/bash,-s*", "*/bin/dash,-s*", "*/bin/fish,-s*", "*/bin/sh,-s*", "*/bin/zsh,-s*"))))
```

## [HIGH] Shell Execution Of Process Located In Tmp Directory

Detects execution of shells from a parent process located in a temporary (/tmp) directory

author: Joseliyo Sanchez, @Joseliyo_Jstnk | status: test | rule: `process_creation/proc_creation_lnx_susp_shell_child_process_from_parent_tmp_folder.yml` | id: `2fade0b6-7423-4835-9d4f-335b39b83867` | tags: attack.execution

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_LINUX and (actor_process_image_path contains "/tmp/" and (action_process_image_path in ("*/bash", "*/csh", "*/dash", "*/fish", "*/ksh", "*/sh", "*/zsh"))))
```

## [HIGH] Shell Execution via Find - Linux

Detects the use of the find command to execute a shell. Such behavior may be associated with privilege escalation, unauthorized command execution, or exploitation attempt.

author: Li Ling, Andy Parkidomo, Robert Rakowski, Blake Hartstein (Bloomberg L.P.) | status: test | rule: `process_creation/proc_creation_lnx_find_shell_execution.yml` | id: `6adfbf8f-52be-4444-9bac-81b539624146` | tags: attack.discovery, attack.t1083

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_LINUX and ((action_process_image_path contains "/find" and (action_process_image_command_line contains " . " and action_process_image_command_line contains "-exec")) and (action_process_image_command_line in ("*/bin/bash*", "*/bin/dash*", "*/bin/fish*", "*/bin/sh*", "*/bin/zsh*"))))
```

## [HIGH] Shell Execution via Flock - Linux

Detects the use of the "flock" command to execute a shell. Such behavior may be associated with privilege escalation, unauthorized command execution, or to break out from restricted environments.

author: Li Ling, Andy Parkidomo, Robert Rakowski, Blake Hartstein (Bloomberg L.P.) | status: test | rule: `process_creation/proc_creation_lnx_flock_shell_execution.yml` | id: `4b09c71e-4269-4111-9cdd-107d8867f0cc` | tags: attack.discovery, attack.t1083

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_LINUX and ((action_process_image_path contains "/flock" and action_process_image_command_line contains " -u ") and (action_process_image_command_line in ("*/bin/bash*", "*/bin/dash*", "*/bin/fish*", "*/bin/sh*", "*/bin/zsh*"))))
```

## [HIGH] Shell Execution via Git - Linux

Detects the use of the "git" utility to execute a shell. Such behavior may be associated with privilege escalation, unauthorized command execution, or to break out from restricted environments.

author: Li Ling, Andy Parkidomo, Robert Rakowski, Blake Hartstein (Bloomberg L.P.) | status: test | rule: `process_creation/proc_creation_lnx_git_shell_execution.yml` | id: `47b3bbd4-1bf7-48cc-84ab-995362aaa75a` | tags: attack.execution, attack.t1059

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_LINUX and (actor_process_image_path contains "/git" and (actor_process_command_line contains " -p " and actor_process_command_line contains "help") and (action_process_image_command_line in ("*bash 0<&1*", "*dash 0<&1*", "*sh 0<&1*"))))
```

## [HIGH] Shell Execution via Nice - Linux

Detects the use of the "nice" utility to execute a shell. Such behavior may be associated with privilege escalation, unauthorized command execution, or to break out from restricted environments.

author: Li Ling, Andy Parkidomo, Robert Rakowski, Blake Hartstein (Bloomberg L.P.) | status: test | rule: `process_creation/proc_creation_lnx_nice_shell_execution.yml` | id: `093d68c7-762a-42f4-9f46-95e79142571a` | tags: attack.discovery, attack.t1083

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_LINUX and (action_process_image_path contains "/nice" and (action_process_image_command_line in ("*/bin/bash", "*/bin/dash", "*/bin/fish", "*/bin/sh", "*/bin/zsh"))))
```

## [HIGH] Shell Invocation Via Ssh - Linux

Detects the use of the "ssh" utility to execute a shell. Such behavior may be associated with privilege escalation, unauthorized command execution, or to break out from restricted environments.

author: Li Ling, Andy Parkidomo, Robert Rakowski, Blake Hartstein (Bloomberg L.P.) | status: test | rule: `process_creation/proc_creation_lnx_ssh_shell_execution.yml` | id: `8737b7f6-8df3-4bb7-b1da-06019b99b687` | tags: attack.execution, attack.t1059

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_LINUX and ((action_process_image_path contains "/ssh" and (action_process_image_command_line in ("*ProxyCommand=;*", "*permitlocalcommand=yes*", "*localhost*"))) and (action_process_image_command_line in ("*/bin/bash*", "*/bin/dash*", "*/bin/fish*", "*/bin/sh*", "*/bin/zsh*", "*sh 0<&2 1>&2*", "*sh 1>&2 0<&2*"))))
```

## [HIGH] Shell Invocation via Env Command - Linux

Detects the use of the env command to invoke a shell. This may indicate an attempt to bypass restricted environments, escalate privileges, or execute arbitrary commands.

author: Li Ling, Andy Parkidomo, Robert Rakowski, Blake Hartstein (Bloomberg L.P.) | status: test | rule: `process_creation/proc_creation_lnx_env_shell_invocation.yml` | id: `bed978f8-7f3a-432b-82c5-9286a9b3031a` | tags: attack.execution, attack.t1059.004

False positives: Github operations such as ghe-backup

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_LINUX and (action_process_image_path contains "/env" and (action_process_image_command_line in ("*/bin/bash*", "*/bin/dash*", "*/bin/fish*", "*/bin/sh*", "*/bin/zsh*"))))
```

## [HIGH] Suspicious Invocation of Shell via AWK - Linux

Detects the execution of "awk" or it's sibling commands, to invoke a shell using the system() function.
This behavior is commonly associated with attempts to execute arbitrary commands or escalate privileges, potentially leading to unauthorized access or further exploitation.

author: Li Ling, Andy Parkidomo, Robert Rakowski, Blake Hartstein (Bloomberg L.P.) | status: test | rule: `process_creation/proc_creation_lnx_awk_shell_spawn.yml` | id: `8c1a5675-cb85-452f-a298-b01b22a51856` | tags: attack.execution, attack.t1059

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_LINUX and (((action_process_image_path in ("*/awk", "*/gawk", "*/mawk", "*/nawk")) and action_process_image_command_line contains "BEGIN {system") and (action_process_image_command_line in ("*/bin/bash*", "*/bin/dash*", "*/bin/fish*", "*/bin/sh*", "*/bin/zsh*"))))
```

## [HIGH] Suspicious Java Children Processes

Detects java process spawning suspicious children

author: Nasreddine Bencherchali (Nextron Systems) | status: test | rule: `process_creation/proc_creation_lnx_susp_java_children.yml` | id: `d292e0af-9a18-420c-9525-ec0ac3936892` | tags: attack.execution, attack.t1059

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_LINUX and (actor_process_image_path contains "/java" and (action_process_image_command_line in ("*/bin/sh*", "*bash*", "*dash*", "*ksh*", "*zsh*", "*csh*", "*fish*", "*curl*", "*wget*", "*python*"))))
```

## [HIGH] Suspicious Nohup Execution

Detects execution of binaries located in potentially suspicious locations via "nohup"

author: Joseliyo Sanchez, @Joseliyo_Jstnk | status: test | rule: `process_creation/proc_creation_lnx_nohup_susp_execution.yml` | id: `457df417-8b9d-4912-85f3-9dbda39c3645` | tags: attack.execution

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_LINUX and (action_process_image_path contains "/nohup" and action_process_image_command_line contains "/tmp/"))
```

## [HIGH] Syslog Clearing or Removal Via System Utilities

Detects specific commands commonly used to remove or empty the syslog. Which is a technique often used by attacker as a method to hide their tracks

author: Max Altgelt (Nextron Systems), Roberto Rodriguez (Cyb3rWard0g), OTR (Open Threat Research), MSTIC | status: test | rule: `process_creation/proc_creation_lnx_clear_syslog.yml` | id: `3fcc9b35-39e4-44c0-a2ad-9e82b6902b31` | tags: attack.defense-impairment, attack.t1685.006

False positives: Log rotation.; Maintenance.

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_LINUX and ((action_process_image_command_line contains "/var/log/syslog" and ((action_process_image_path contains "/rm" and (action_process_image_command_line in ("* -r *", "* -f *", "* -rf *", "*/var/log/syslog*"))) or action_process_image_path contains "/unlink" or action_process_image_path contains "/mv" or (action_process_image_path contains "/truncate" and (action_process_image_command_line contains "0 " and action_process_image_command_line contains "/var/log/syslog") and (action_process_image_command_line in ("*-s *", "*-c *", "*--size*"))) or (action_process_image_path contains "/ln" and (action_process_image_command_line contains "/dev/null " and action_process_image_command_line contains "/var/log/syslog") and (action_process_image_command_line in ("*-sf *", "*-sfn *", "*-sfT *"))) or (action_process_image_path contains "/cp" and action_process_image_command_line contains "/dev/null") or (action_process_image_path contains "/shred" and action_process_image_command_line contains "-u "))) or ((action_process_image_command_line in ("* > /var/log/syslog*", "* >/var/log/syslog*", "* >| /var/log/syslog*", "*: > /var/log/syslog*", "*:> /var/log/syslog*", "*:>/var/log/syslog*", "*>|/var/log/syslog*")) or (action_process_image_command_line in ("*journalctl --vacuum*", "*journalctl --rotate*")))))
```

## [HIGH] Triple Cross eBPF Rootkit Execve Hijack

Detects execution of a the file "execve_hijack" which is used by the Triple Cross rootkit as a way to elevate privileges

author: Nasreddine Bencherchali (Nextron Systems) | status: test | rule: `process_creation/proc_creation_lnx_triple_cross_rootkit_execve_hijack.yml` | id: `0326c3c8-7803-4a0f-8c5c-368f747f7c3e` | tags: attack.privilege-escalation, attack.stealth

False positives: Unlikely

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_LINUX and (action_process_image_path contains "/sudo" and action_process_image_command_line contains "execve_hijack"))
```

## [HIGH] Triple Cross eBPF Rootkit Install Commands

Detects default install commands of the Triple Cross eBPF rootkit based on the "deployer.sh" script

author: Nasreddine Bencherchali (Nextron Systems) | status: test | rule: `process_creation/proc_creation_lnx_triple_cross_rootkit_install.yml` | id: `22236d75-d5a0-4287-bf06-c93b1770860f` | tags: attack.stealth, attack.t1014

False positives: Unlikely

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_LINUX and (action_process_image_path contains "/sudo" and (action_process_image_command_line contains " tc " and action_process_image_command_line contains " enp0s3 ") and (action_process_image_command_line in ("* qdisc *", "* filter *"))))
```

## [HIGH] Vim GTFOBin Abuse - Linux

Detects the use of "vim" and it's siblings commands to execute a shell or proxy commands.
Such behavior may be associated with privilege escalation, unauthorized command execution, or to break out from restricted environments.

author: Nasreddine Bencherchali (Nextron Systems), Luc Génaux | status: test | rule: `process_creation/proc_creation_lnx_vim_shell_execution.yml` | id: `7ab8f73a-fcff-428b-84aa-6a5ff7877dea` | tags: attack.execution, attack.discovery, attack.t1059, attack.t1083

False positives: Unknown

```sql
config case_sensitive = false | preset=xdr_process | filter (event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START) and (agent_os_type = ENUM.AGENT_OS_LINUX and (((action_process_image_path in ("*/rvim", "*/vi", "*/vim", "*/vimdiff")) and (action_process_image_command_line in ("* --cmd *", "* -c*"))) and (action_process_image_command_line in ("*:!/*", "*:!$*", "*:!..*", "*:lua *", "*:py *", "*:shell*", "*/bin/bash*", "*/bin/dash*", "*/bin/fish*", "*/bin/sh*", "*/bin/csh*", "*/bin/ksh*", "*/bin/zsh*", "*/bin/tmux*"))))
```
