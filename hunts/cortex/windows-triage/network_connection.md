# Sigma hunts for Cortex XDR: windows-triage: network_connection

19 hunts, highest level first. Back to [index](README.md).

## [HIGH] Communication To LocaltoNet Tunneling Service Initiated

Detects an executable initiating a network connection to "LocaltoNet" tunneling sub-domains.
LocaltoNet is a reverse proxy that enables localhost services to be exposed to the Internet.
Attackers have been seen to use this service for command-and-control activities to bypass MFA and perimeter controls.

author: Andreas Braathen (mnemonic.io) | status: test | rule: `network_connection/net_connection_win_domain_localtonet_tunnel.yml` | id: `3ab65069-d82a-4d44-a759-466661a082d1` | tags: attack.command-and-control, attack.t1572, attack.t1090, attack.t1102

False positives: Legitimate use of the LocaltoNet service.

```sql
config case_sensitive = false | preset=network_story | filter event_type = ENUM.NETWORK and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((action_external_hostname in ("*.localto.net", "*.localtonet.com")) and action_network_success = "true"))
```

## [HIGH] Communication To Ngrok Tunneling Service Initiated

Detects an executable initiating a network connection to "ngrok" tunneling domains.
Attackers were seen using this "ngrok" in order to store their second stage payloads and malware.
While communication with such domains can be legitimate, often times is a sign of either data exfiltration by malicious actors or additional download.

author: Florian Roth (Nextron Systems) | status: test | rule: `network_connection/net_connection_win_domain_ngrok_tunnel.yml` | id: `1d08ac94-400d-4469-a82f-daee9a908849` | tags: attack.exfiltration, attack.command-and-control, attack.t1567, attack.t1568.002, attack.t1572, attack.t1090, attack.t1102, attack.s0508

False positives: Legitimate use of the ngrok service.

```sql
config case_sensitive = false | preset=network_story | filter event_type = ENUM.NETWORK and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_external_hostname in ("*tunnel.us.ngrok.com*", "*tunnel.eu.ngrok.com*", "*tunnel.ap.ngrok.com*", "*tunnel.au.ngrok.com*", "*tunnel.sa.ngrok.com*", "*tunnel.jp.ngrok.com*", "*tunnel.in.ngrok.com*")))
```

## [HIGH] Network Communication Initiated To File Sharing Domains From Process Located In Suspicious Folder

Detects executables located in potentially suspicious directories initiating network connections towards file sharing domains.

author: Florian Roth (Nextron Systems), Nasreddine Bencherchali (Nextron Systems) | status: test | rule: `network_connection/net_connection_win_susp_file_sharing_domains_susp_folders.yml` | id: `e0f8ab85-0ac9-423b-a73a-81b3c7b1aa97` | tags: attack.command-and-control, attack.t1105

False positives: Some installers located in the temp directory might communicate with the Github domains in order to download additional software. Baseline these cases or move the github domain to a lower level hunting rule.

```sql
config case_sensitive = false | preset=network_story | filter event_type = ENUM.NETWORK and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((actor_process_image_path in ("*:\$Recycle.bin*", "*:\Perflogs\*", "*:\Temp\*", "*:\Users\Default\*", "*:\Users\Public\*", "*:\Windows\Fonts\*", "*:\Windows\IME\*", "*:\Windows\System32\Tasks\*", "*:\Windows\Tasks\*", "*:\Windows\Temp\*", "*\AppData\Temp\*", "*\config\systemprofile\*", "*\Windows\addins\*")) and (action_network_success = "true" and (action_external_hostname in ("*.githubusercontent.com", "*0x0.st", "*anonfiles.com", "*bashupload.com", "*cdn.discordapp.com", "*chunk.io", "*ddns.net", "*dl.dropboxusercontent.com", "*ghostbin.co", "*github.com", "*glitch.me", "*gofile.io", "*hastebin.com", "*mediafire.com", "*mega.co.nz", "*mega.nz", "*onrender.com", "*pages.dev", "*paste.ee", "*pastebin.com", "*pastebin.pl", "*pastetext.net", "*pixeldrain.com", "*privatlab.com", "*privatlab.net", "*send.exploit.in", "*sendspace.com", "*storage.googleapis.com", "*storjshare.io", "*supabase.co", "*temp.sh", "*transfer.sh", "*trycloudflare.com", "*ufile.io", "*w3spaces.com", "*workers.dev", "*x0.at")))))
```

## [HIGH] Network Communication With Crypto Mining Pool

Detects initiated network connections to crypto mining pools

author: Florian Roth (Nextron Systems), Nasreddine Bencherchali (Nextron Systems) | status: stable | rule: `network_connection/net_connection_win_domain_crypto_mining_pools.yml` | id: `fa5b1358-b040-4403-9868-15f7d9ab6329` | tags: attack.impact, attack.t1496

False positives: Unlikely

```sql
config case_sensitive = false | preset=network_story | filter event_type = ENUM.NETWORK and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_external_hostname in ("alimabi.cn", "ap.luckpool.net", "bcn.pool.minergate.com", "bcn.vip.pool.minergate.com", "bohemianpool.com", "ca-aipg.miningocean.org", "ca-dynex.miningocean.org", "ca-neurai.miningocean.org", "ca-qrl.miningocean.org", "ca-upx.miningocean.org", "ca-zephyr.miningocean.org", "ca.minexmr.com", "ca.monero.herominers.com", "cbd.monerpool.org", "cbdv2.monerpool.org", "cryptmonero.com", "crypto-pool.fr", "crypto-pool.info", "cryptonight-hub.miningpoolhub.com", "d1pool.ddns.net", "d5pool.us", "daili01.monerpool.org", "de-aipg.miningocean.org", "de-dynex.miningocean.org", "de-zephyr.miningocean.org", "de.minexmr.com", "dl.nbminer.com", "donate.graef.in", "donate.ssl.xmrig.com", "donate.v2.xmrig.com", "donate.xmrig.com", "donate2.graef.in", "drill.moneroworld.com", "dwarfpool.com", "emercoin.com", "emercoin.net", "emergate.net", "ethereumpool.co", "eu.luckpool.net", "eu.minerpool.pw", "fcn-xmr.pool.minergate.com", "fee.xmrig.com", "fr-aipg.miningocean.org", "fr-dynex.miningocean.org", "fr-neurai.miningocean.org", "fr-qrl.miningocean.org", "fr-upx.miningocean.org", "fr-zephyr.miningocean.org", "fr.minexmr.com", "hellominer.com", "herominers.com", "hk-aipg.miningocean.org", "hk-dynex.miningocean.org", "hk-neurai.miningocean.org", "hk-qrl.miningocean.org", "hk-upx.miningocean.org", "hk-zephyr.miningocean.org", "huadong1-aeon.ppxxmr.com", "iwanttoearn.money", "jw-js1.ppxxmr.com", "koto-pool.work", "lhr.nbminer.com", "lhr3.nbminer.com", "linux.monerpool.org", "lokiturtle.herominers.com", "luckpool.net", "masari.miner.rocks", "mine.c3pool.com", "mine.moneropool.com", "mine.ppxxmr.com", "mine.zpool.ca", "mine1.ppxxmr.com", "minemonero.gq", "miner.ppxxmr.com", "miner.rocks", "minercircle.com", "minergate.com", "minerpool.pw", "minerrocks.com", "miners.pro", "minerxmr.ru", "minexmr.cn", "minexmr.com", "mining-help.ru", "miningpoolhub.com", "mixpools.org", "moner.monerpool.org", "moner1min.monerpool.org", "monero-master.crypto-pool.fr", "monero.crypto-pool.fr", "monero.hashvault.pro", "monero.herominers.com", "monero.lindon-pool.win", "monero.miners.pro", "monero.riefly.id", "monero.us.to", "monerocean.stream", "monerogb.com", "monerohash.com", "moneroocean.stream", "moneropool.com", "moneropool.nl", "monerorx.com", "monerpool.org", "moriaxmr.com", "mro.pool.minergate.com", "multipool.us", "myxmr.pw", "na.luckpool.net", "nanopool.org", "nbminer.com", "node3.luckpool.net", "noobxmr.com", "pangolinminer.comgandalph3000.com", "pool.4i7i.com", "pool.armornetwork.org", "pool.cortins.tk", "pool.gntl.co.uk", "pool.hashvault.pro", "pool.minergate.com", "pool.minexmr.com", "pool.monero.hashvault.pro", "pool.ppxxmr.com", "pool.somec.cc", "pool.support", "pool.supportxmr.com", "pool.usa-138.com", "pool.xmr.pt", "pool.xmrfast.com", "pool2.armornetwork.org", "poolchange.ppxxmr.com", "pooldd.com", "poolmining.org", "poolto.be", "ppxvip1.ppxxmr.com", "ppxxmr.com", "prohash.net", "r.twotouchauthentication.online", "randomx.xmrig.com", "ratchetmining.com", "seed.emercoin.com", "seed.emercoin.net", "seed.emergate.net", "seed1.joulecoin.org", "seed2.joulecoin.org", "seed3.joulecoin.org", "seed4.joulecoin.org", "seed5.joulecoin.org", "seed6.joulecoin.org", "seed7.joulecoin.org", "seed8.joulecoin.org", "sg-aipg.miningocean.org", "sg-dynex.miningocean.org", "sg-neurai.miningocean.org", "sg-qrl.miningocean.org", "sg-upx.miningocean.org", "sg-zephyr.miningocean.org", "sg.minexmr.com", "sheepman.mine.bz", "siamining.com", "sumokoin.minerrocks.com", "supportxmr.com", "suprnova.cc", "teracycle.net", "trtl.cnpool.cc", "trtl.pool.mine2gether.com", "turtle.miner.rocks", "us-aipg.miningocean.org", "us-dynex.miningocean.org", "us-neurai.miningocean.org", "us-west.minexmr.com", "us-zephyr.miningocean.org", "usxmrpool.com", "viaxmr.com", "webservicepag.webhop.net", "xiazai.monerpool.org", "xiazai1.monerpool.org", "xmc.pool.minergate.com", "xmo.pool.minergate.com", "xmr-asia1.nanopool.org", "xmr-au1.nanopool.org", "xmr-eu1.nanopool.org", "xmr-eu2.nanopool.org", "xmr-jp1.nanopool.org", "xmr-us-east1.nanopool.org", "xmr-us-west1.nanopool.org", "xmr-us.suprnova.cc", "xmr-usa.dwarfpool.com", "xmr.2miners.com", "xmr.5b6b7b.ru", "xmr.alimabi.cn", "xmr.bohemianpool.com", "xmr.crypto-pool.fr", "xmr.crypto-pool.info", "xmr.f2pool.com", "xmr.hashcity.org", "xmr.hex7e4.ru", "xmr.ip28.net", "xmr.monerpool.org", "xmr.mypool.online", "xmr.nanopool.org", "xmr.pool.gntl.co.uk", "xmr.pool.minergate.com", "xmr.poolto.be", "xmr.ppxxmr.com", "xmr.prohash.net", "xmr.simka.pw", "xmr.somec.cc", "xmr.suprnova.cc", "xmr.usa-138.com", "xmr.vip.pool.minergate.com", "xmr1min.monerpool.org", "xmrf.520fjh.org", "xmrf.fjhan.club", "xmrfast.com", "xmrigcc.graef.in", "xmrminer.cc", "xmrpool.de", "xmrpool.eu", "xmrpool.me", "xmrpool.net", "xmrpool.xyz", "xx11m.monerpool.org", "xx11mv2.monerpool.org", "xxx.hex7e4.ru", "zarabotaibitok.ru", "zer0day.ru")))
```

## [HIGH] Network Connection Initiated By AddinUtil.EXE

Detects a network connection initiated by the Add-In deployment cache updating utility "AddInutil.exe".
This could indicate a potential command and control communication as this tool doesn't usually initiate network activity.

author: Michael McKinley (@McKinleyMike), Tony Latteri (@TheLatteri) | status: test | rule: `network_connection/net_connection_win_addinutil_initiated.yml` | id: `5205613d-2a63-4412-a895-3a2458b587b3` | tags: attack.stealth, attack.t1218

False positives: Unknown

```sql
config case_sensitive = false | preset=network_story | filter event_type = ENUM.NETWORK and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_network_success = "true" and actor_process_image_path contains "\addinutil.exe"))
```

## [HIGH] Network Connection Initiated By Eqnedt32.EXE

Detects network connections from the Equation Editor process "eqnedt32.exe".

author: Max Altgelt (Nextron Systems) | status: test | rule: `network_connection/net_connection_win_eqnedt.yml` | id: `a66bc059-c370-472c-a0d7-f8fd1bf9d583` | tags: attack.execution, attack.t1203

False positives: Unlikely

```sql
config case_sensitive = false | preset=network_story | filter event_type = ENUM.NETWORK and (agent_os_type = ENUM.AGENT_OS_WINDOWS and actor_process_image_path contains "\eqnedt32.exe")
```

## [HIGH] Network Connection Initiated By IMEWDBLD.EXE

Detects a network connection initiated by IMEWDBLD.EXE. This might indicate potential abuse of the utility as a LOLBIN in order to download arbitrary files or additional payloads.

author: frack113 | status: test | rule: `network_connection/net_connection_win_imewdbld.yml` | id: `8d7e392e-9b28-49e1-831d-5949c6281228` | tags: attack.command-and-control, attack.t1105

False positives: Unknown

```sql
config case_sensitive = false | preset=network_story | filter event_type = ENUM.NETWORK and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_network_success = "true" and actor_process_image_path contains "\IMEWDBLD.exe"))
```

## [HIGH] Network Connection Initiated From Process Located In Potentially Suspicious Or Uncommon Location

Detects a network connection initiated by programs or processes running from suspicious or uncommon files system locations.

author: Florian Roth (Nextron Systems), Nasreddine Bencherchali (Nextron Systems) | status: test | rule: `network_connection/net_connection_win_susp_initiated_uncommon_or_suspicious_locations.yml` | id: `7b434893-c57d-4f41-908d-6a17bf1ae98f` | tags: attack.command-and-control, attack.t1105

False positives: Unknown

```sql
config case_sensitive = false | preset=network_story | filter event_type = ENUM.NETWORK and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((action_network_success = "true" and (actor_process_image_path in ("*:\$Recycle.bin*", "*:\Perflogs\*", "*:\Temp\*", "*:\Users\Default\*", "*:\Users\Public\*", "*:\Windows\Fonts\*", "*:\Windows\IME\*", "*:\Windows\System32\Tasks\*", "*:\Windows\Tasks\*", "*\config\systemprofile\*", "*\Contacts\*", "*\Favorites\*", "*\Favourites\*", "*\Music\*", "*\Pictures\*", "*\Videos\*", "*\Windows\addins\*"))) and (not (action_external_hostname in ("*.githubusercontent.com", "*0x0.st", "*anonfiles.com", "*bashupload.com", "*cdn.discordapp.com", "*chunk.io", "*ddns.net", "*dl.dropboxusercontent.com", "*ghostbin.co", "*github.com", "*glitch.me", "*gofile.io", "*hastebin.com", "*mediafire.com", "*mega.co.nz", "*mega.nz", "*onrender.com", "*pages.dev", "*paste.ee", "*pastebin.com", "*pastebin.pl", "*pastetext.net", "*portmap.io", "*privatlab.com", "*privatlab.net", "*send.exploit.in", "*sendspace.com", "*storage.googleapis.com", "*storjshare.io", "*supabase.co", "*temp.sh", "*transfer.sh", "*trycloudflare.com", "*ufile.io", "*w3spaces.com", "*workers.dev", "*x0.at")))))
```

## [HIGH] Network Connection Initiated Via Notepad.EXE

Detects a network connection that is initiated by the "notepad.exe" process.
This might be a sign of process injection from a beacon process or something similar.
Notepad rarely initiates a network communication except when printing documents for example.

author: EagleEye Team | status: test | rule: `network_connection/net_connection_win_notepad.yml` | id: `e81528db-fc02-45e8-8e98-4e84aba1f10b` | tags: attack.privilege-escalation, attack.command-and-control, attack.execution, attack.stealth, attack.t1055

False positives: Printing documents via notepad might cause communication with the printer via port 9100 or similar.

```sql
config case_sensitive = false | preset=network_story | filter event_type = ENUM.NETWORK and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (actor_process_image_path contains "\notepad.exe" and (not action_remote_port = 9100)))
```

## [HIGH] Outbound Network Connection Initiated By Cmstp.EXE

Detects a network connection initiated by Cmstp.EXE
Its uncommon for "cmstp.exe" to initiate an outbound network connection. Investigate the source of such requests to determine if they are malicious.

author: Nasreddine Bencherchali (Nextron Systems) | status: test | rule: `network_connection/net_connection_win_cmstp_initiated_connection.yml` | id: `efafe0bf-4238-479e-af8f-797bd3490d2d` | tags: attack.stealth, attack.t1218.003

False positives: Unknown

```sql
config case_sensitive = false | preset=network_story | filter event_type = ENUM.NETWORK and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((actor_process_image_path contains "\cmstp.exe" and action_network_success = "true") and (not (action_remote_ip incidr "127.0.0.0/8" or action_remote_ip incidr "10.0.0.0/8" or action_remote_ip incidr "172.16.0.0/12" or action_remote_ip incidr "192.168.0.0/16" or action_remote_ip incidr "169.254.0.0/16" or action_remote_ip incidr "::1/128" or action_remote_ip incidr "fe80::/10" or action_remote_ip incidr "fc00::/7"))))
```

## [HIGH] Outbound Network Connection Initiated By Microsoft Dialer

Detects outbound network connection initiated by Microsoft Dialer.
The Microsoft Dialer, also known as Phone Dialer, is a built-in utility application included in various versions of the Microsoft Windows operating system. Its primary function is to provide users with a graphical interface for managing phone calls via a modem or a phone line connected to the computer.
This is an outdated process in the current conext of it's usage and is a common target for info stealers for process injection, and is used to make C2 connections, common example is "Rhadamanthys"

author: CertainlyP | status: test | rule: `network_connection/net_connection_win_dialer_initiated_connection.yml` | id: `37e4024a-6c80-4d8f-b95d-2e7e94f3a8d1` | tags: attack.execution, attack.command-and-control, attack.t1071.001

False positives: In Modern Windows systems, unable to see legitimate usage of this process, However, if an organization has legitimate purpose for this there can be false positives.

```sql
config case_sensitive = false | preset=network_story | filter event_type = ENUM.NETWORK and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((actor_process_image_path contains ":\Windows\System32\dialer.exe" and action_network_success = "true") and (not (action_remote_ip incidr "127.0.0.0/8" or action_remote_ip incidr "10.0.0.0/8" or action_remote_ip incidr "172.16.0.0/12" or action_remote_ip incidr "192.168.0.0/16" or action_remote_ip incidr "169.254.0.0/16" or action_remote_ip incidr "::1/128" or action_remote_ip incidr "fe80::/10" or action_remote_ip incidr "fc00::/7"))))
```

## [HIGH] Outbound Network Connection Initiated By Script Interpreter

Detects a script interpreter wscript/cscript opening a network connection to a non-local network. Adversaries may use script to download malicious payloads.

author: frack113, Florian Roth (Nextron Systems) | status: test | rule: `network_connection/net_connection_win_wscript_cscript_outbound_connection.yml` | id: `992a6cae-db6a-43c8-9cec-76d7195c96fc` | tags: attack.command-and-control, attack.t1105

False positives: Legitimate scripts

```sql
config case_sensitive = false | preset=network_story | filter event_type = ENUM.NETWORK and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((action_network_success = "true" and (actor_process_image_path in ("*\wscript.exe", "*\cscript.exe"))) and (not ((action_remote_ip incidr "127.0.0.0/8" or action_remote_ip incidr "10.0.0.0/8" or action_remote_ip incidr "172.16.0.0/12" or action_remote_ip incidr "192.168.0.0/16" or action_remote_ip incidr "169.254.0.0/16" or action_remote_ip incidr "::1/128" or action_remote_ip incidr "fe80::/10" or action_remote_ip incidr "fc00::/7") or action_remote_ip incidr "20.0.0.0/11"))))
```

## [HIGH] Potentially Suspicious Malware Callback Communication

Detects programs that connect to known malware callback ports based on statistical analysis from two different sandbox system databases

author: Florian Roth (Nextron Systems) | status: test | rule: `network_connection/net_connection_win_susp_malware_callback_port.yml` | id: `4b89abaa-99fe-4232-afdd-8f9aa4d20382` | tags: attack.persistence, attack.command-and-control, attack.t1571

False positives: Unknown

```sql
config case_sensitive = false | preset=network_story | filter event_type = ENUM.NETWORK and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((action_network_success = "true" and (action_remote_port in (100, 198, 200, 243, 473, 666, 700, 743, 777, 1443, 1515, 1777, 1817, 1904, 1960, 2443, 2448, 3360, 3675, 3939, 4040, 4433, 4438, 4443, 4444, 4455, 5445, 5552, 5649, 6625, 7210, 7777, 8143, 8843, 9631, 9943, 10101, 12102, 12103, 12322, 13145, 13394, 13504, 13505, 13506, 13507, 14102, 14103, 14154, 49180, 65520, 65535))) and (not (action_remote_ip incidr "127.0.0.0/8" or action_remote_ip incidr "10.0.0.0/8" or action_remote_ip incidr "172.16.0.0/12" or action_remote_ip incidr "192.168.0.0/16" or action_remote_ip incidr "169.254.0.0/16" or action_remote_ip incidr "::1/128" or action_remote_ip incidr "fe80::/10" or action_remote_ip incidr "fc00::/7")) and (not (actor_process_image_path in ("C:\Program Files\*", "C:\Program Files (x86)\*")))))
```

## [HIGH] Process Initiated Network Connection To Ngrok Domain

Detects an executable initiating a network connection to "ngrok" domains.
Attackers were seen using this "ngrok" in order to store their second stage payloads and malware.
While communication with such domains can be legitimate, often times is a sign of either data exfiltration by malicious actors or additional download.

author: Florian Roth (Nextron Systems) | status: test | rule: `network_connection/net_connection_win_domain_ngrok.yml` | id: `18249279-932f-45e2-b37a-8925f2597670` | tags: attack.exfiltration, attack.command-and-control, attack.t1567, attack.t1572, attack.t1102

False positives: Legitimate use of the ngrok service.

```sql
config case_sensitive = false | preset=network_story | filter event_type = ENUM.NETWORK and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (action_network_success = "true" and (action_external_hostname in ("*.ngrok-free.app", "*.ngrok-free.dev", "*.ngrok.app", "*.ngrok.dev", "*.ngrok.io"))))
```

## [HIGH] RDP Over Reverse SSH Tunnel

Detects svchost hosting RDP termsvcs communicating with the loopback address and on TCP port 3389

author: Samir Bousseaden | status: test | rule: `network_connection/net_connection_win_rdp_reverse_tunnel.yml` | id: `5f699bc5-5446-4a4a-a0b7-5ef2885a3eb4` | tags: attack.command-and-control, attack.t1572, attack.lateral-movement, attack.t1021.001

False positives: Unknown

```sql
config case_sensitive = false | preset=network_story | filter event_type = ENUM.NETWORK and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((actor_process_image_path contains "\svchost.exe" and action_network_success = "true" and action_local_port = 3389) and (action_remote_ip incidr "127.0.0.0/8" or action_remote_ip incidr "::1/128")))
```

## [HIGH] RDP to HTTP or HTTPS Target Ports

Detects svchost hosting RDP termsvcs communicating to target systems on TCP port 80 or 443

author: Florian Roth (Nextron Systems) | status: test | rule: `network_connection/net_connection_win_rdp_to_http.yml` | id: `b1e5da3b-ca8e-4adf-915c-9921f3d85481` | tags: attack.command-and-control, attack.t1572, attack.lateral-movement, attack.t1021.001

False positives: Unknown

```sql
config case_sensitive = false | preset=network_story | filter event_type = ENUM.NETWORK and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (actor_process_image_path contains "\svchost.exe" and action_network_success = "true" and action_local_port = 3389 and (action_remote_port in (80, 443))))
```

## [HIGH] Silenttrinity Stager Msbuild Activity

Detects a possible remote connections to Silenttrinity c2

author: Kiran kumar s, oscd.community | status: test | rule: `network_connection/net_connection_win_silenttrinity_stager_msbuild_activity.yml` | id: `50e54b8d-ad73-43f8-96a1-5191685b17a4` | tags: attack.execution, attack.stealth, attack.t1127.001

False positives: Unknown

```sql
config case_sensitive = false | preset=network_story | filter event_type = ENUM.NETWORK and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (actor_process_image_path contains "\msbuild.exe" and ((action_remote_port in (80, 443)) and action_network_success = "true")))
```

## [HIGH] Suspicious Dropbox API Usage

Detects an executable that isn't dropbox but communicates with the Dropbox API

author: Florian Roth (Nextron Systems) | status: test | rule: `network_connection/net_connection_win_domain_dropbox_api.yml` | id: `25eabf56-22f0-4915-a1ed-056b8dae0a68` | tags: attack.command-and-control, attack.exfiltration, attack.t1105, attack.t1567.002

False positives: Legitimate use of the API with a tool that the author wasn't aware of

```sql
config case_sensitive = false | preset=network_story | filter event_type = ENUM.NETWORK and (agent_os_type = ENUM.AGENT_OS_WINDOWS and ((action_network_success = "true" and (action_external_hostname in ("*api.dropboxapi.com", "*content.dropboxapi.com"))) and (not actor_process_image_path contains "\Dropbox")))
```

## [HIGH] Uncommon Network Connection Initiated By Certutil.EXE

Detects a network connection initiated by the certutil.exe utility.
Attackers can abuse the utility in order to download malware or additional payloads.

author: frack113, Florian Roth (Nextron Systems) | status: test | rule: `network_connection/net_connection_win_certutil_initiated_connection.yml` | id: `0dba975d-a193-4ed1-a067-424df57570d1` | tags: attack.command-and-control, attack.t1105

False positives: Unknown

```sql
config case_sensitive = false | preset=network_story | filter event_type = ENUM.NETWORK and (agent_os_type = ENUM.AGENT_OS_WINDOWS and (actor_process_image_path contains "\certutil.exe" and action_network_success = "true" and (action_remote_port in (80, 135, 443, 445))))
```
