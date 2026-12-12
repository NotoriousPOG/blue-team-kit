# Hunting across the estate

This is stage 3 of the workflow. You've confirmed something on one host; now find out
whether it's anywhere else. There are two kinds of search, and you usually need both:

| | Indicator search | Behaviour hunt |
|---|---|---|
| Looks for | The exact things you found: a hash, IP, domain, file name, account | Techniques, such as "Office spawning PowerShell" or "certutil downloading a file" |
| Finds | The same attacker, using the same files and infrastructure | The same *kind* of activity, even with new files and new infrastructure |
| Where it is | [Indicator searches](#indicator-searches) below: short templates you fill in | The pre-converted Sigma packs in this folder |
| Use it | First, as soon as you have an indicator | Next, scoped to the time window and the hosts or users involved |

Terms such as IOC, SPL, KQL, ASIM and XQL are explained in the
[glossary](../docs/glossary.md).

## Which folder is mine?

Use the folder for the product that holds your **endpoint** logs (process, file,
network and registry activity). If you have more than one, use each for the data it
holds.

| Folder | Product | Query language | Use it if… |
|---|---|---|---|
| [`splunk/`](splunk/) | Splunk | SPL | Windows event logs and Sysmon go to Splunk |
| [`elastic/`](elastic/) | Elastic Security | Lucene, as detection rules | You run Elastic Security with Elastic Agent, Winlogbeat or Sysmon data in ECS format |
| [`esql/`](esql/) | Elasticsearch | ES\|QL | As above, but you want queries to run by hand in Discover instead of rules |
| [`sentinel/`](sentinel/) | Microsoft Sentinel | KQL over ASIM parsers | Your Sentinel workspace has the ASIM parsers (`imProcessCreate` and so on) |
| [`defender/`](defender/) | Microsoft Defender XDR | KQL over `Device*` tables | You have Defender for Endpoint (advanced hunting) |
| [`cortex/`](cortex/) | Palo Alto Cortex XDR | XQL | You have Cortex XDR or XSIAM |
| — | Anything else (Wazuh, OpenSearch, QRadar, Chronicle…) | — | Run the Sigma packs through [pySigma](https://sigmahq.io/docs/digging-deeper/backends.html) for your backend, and use the indicator searches below as a pattern |

Every folder also has a `*.skipped.tsv` listing the rules that product couldn't express
and why. Most skips are rules for raw Windows event logs that EDRs don't keep. Those
rules still work on the host's own logs with Hayabusa, Chainsaw and Zircolite.

## Indicator searches

Replace the example values with your own. `1a061c74…` stands for a full 64-character
SHA-256; paste the whole hash. Set the time range to cover at least the
whole suspected incident, plus some days before it (attackers often test first).

### Splunk

Splunk searches raw text, so one search covers every log source:

```spl
index=* earliest=-30d "1a061c74619de6af8c02cba0fa00754bdd9e3515c0e08cad6350c7adfc8cdd5b"
| stats count min(_time) as first max(_time) as last by host, sourcetype
| convert ctime(first) ctime(last)
```

Swap the quoted value for an IP (`"185.220.101.4"`), a file name (`"nvsmart.exe"`) or an
account (`"svc_backup"`). Raw-text search isn't case-sensitive.

### Elastic (Kibana Discover, KQL bar)

```text
process.hash.sha256 : "1a061c74…" or file.hash.sha256 : "1a061c74…"
destination.ip : "185.220.101.4" or source.ip : "185.220.101.4"
process.name : "NvSmart.exe" or file.name : "NvSmart.exe"
user.name : "svc_backup"
```

Values are case-sensitive here. Add `host.name` as a column to see which machines are involved.

### Elasticsearch ES|QL

```esql
FROM logs-*
| WHERE process.hash.sha256 == "1a061c74…" OR file.hash.sha256 == "1a061c74…"
| STATS hits = COUNT(*), first = MIN(@timestamp), last = MAX(@timestamp) BY host.name, process.executable
```

```esql
FROM logs-*
| WHERE destination.ip == TO_IP("185.220.101.4")
| STATS hits = COUNT(*) BY host.name, process.name, destination.port
```

### Microsoft Defender XDR (advanced hunting)

```kql
union DeviceProcessEvents, DeviceFileEvents, DeviceImageLoadEvents
| where Timestamp > ago(30d)
| where SHA256 == "1a061c74…" or InitiatingProcessSHA256 == "1a061c74…"
| summarize hits = count(), first = min(Timestamp), last = max(Timestamp) by DeviceName, FileName, FolderPath
```

```kql
DeviceNetworkEvents
| where Timestamp > ago(30d)
| where RemoteIP == "185.220.101.4" or RemoteUrl has "bad-domain.example"
| summarize hits = count() by DeviceName, InitiatingProcessFileName, RemotePort
```

```kql
DeviceProcessEvents
| where Timestamp > ago(30d)
| where FileName =~ "nvsmart.exe" or AccountName =~ "svc_backup"
| project Timestamp, DeviceName, AccountName, FolderPath, ProcessCommandLine, InitiatingProcessFileName
```

### Microsoft Sentinel

If Sentinel receives Defender data, the Defender queries above work unchanged. With the
ASIM parsers:

```kql
imProcessCreate
| where TimeGenerated > ago(30d)
| where TargetProcessSHA256 == "1a061c74…" or TargetProcessName endswith @"\nvsmart.exe"
| summarize hits = count() by Dvc, ActorUsername, TargetProcessName
```

```kql
imNetworkSession
| where TimeGenerated > ago(30d)
| where DstIpAddr == "185.220.101.4"
| summarize hits = count() by Dvc, SrcIpAddr, DstPortNumber
```

When you don't know which table holds it, `search "185.220.101.4"` looks everywhere.
It's slow, so keep the time range short.

### Cortex XDR (XQL)

```xql
dataset = xdr_data
| filter action_process_image_sha256 = "1a061c74…" or actor_process_image_sha256 = "1a061c74…" or action_file_sha256 = "1a061c74…"
| fields _time, agent_hostname, actor_process_image_path, action_process_image_path, action_file_path
```

```xql
dataset = xdr_data
| filter action_remote_ip = "185.220.101.4"
| comp count() as hits by agent_hostname, actor_process_image_name, action_remote_port
```

```xql
dataset = xdr_data
| filter lowercase(action_process_image_name) = "nvsmart.exe"
| fields _time, agent_hostname, action_process_image_path, action_process_image_command_line
```

### Anything else

A full-text search for the value over the widest index and longest time range you can
afford is always a valid first step. For example, in Wazuh search
`wazuh-alerts-*` (and `wazuh-archives-*` if archiving is enabled) in Discover.

## Behaviour hunts: using the packs

The packs are the SigmaHQ **triage** sets: Windows and Linux rules at level high or
critical, status stable or test, from release `r2026-07-01`. Every query keeps its
rule's title, level, author and ID.

| Folder | What's in it | How to run it |
|---|---|---|
| `splunk/` | `windows-triage.conf`, `linux-triage.conf` in `savedsearches.conf` format | Copy one stanza's `search =` line into Search, or install the file in an app's `local/` folder to get them all as saved searches |
| `elastic/` | `*.ndjson` detection rules | Security → Rules → **Import rules**. They import **disabled**. Enable the ones you've tested |
| `esql/` | `*.esql`, one query per rule with its title in a `//` comment | Paste into Discover in ES\|QL mode |
| `sentinel/` | `*.kql`, one query per rule | Paste into Logs or a Hunting query |
| `defender/` | `*.kql`, one query per rule | Paste into Advanced hunting |
| `cortex/` | One Markdown file per log category, plus `queries.json` | Start at [`windows-triage/README.md`](cortex/windows-triage/README.md) or [`linux-triage/README.md`](cortex/linux-triage/README.md) and paste into XQL search |

There are hundreds of queries per pack, so don't run them all at once. Choose by what
you found in stage 2:

1. **Start from the technique.** If Hayabusa flagged *Suspicious Encoded PowerShell*,
   search the pack file for "PowerShell" and run those queries. In the Cortex files,
   the category (`process_creation`, `registry_set`…) narrows it further.
2. **Scope it** to the time window, and widen from the suspect host to its subnet,
   then to the estate:
   - Splunk: `host="WS-0142"`
   - KQL: `| where DeviceName == "ws-0142"` (Defender) or `| where Dvc has "WS-0142"` (ASIM)
   - XQL: `| filter agent_hostname = "WS-0142"`
   - ES|QL: `| WHERE host.name == "WS-0142"`
3. **Judge each hit** as you did in stage 2: does the user, path, parent process and
   time fit that machine? A hit is a lead, not a verdict.
4. **Pivot.** Every confirmed hit gives you new indicators (a hash, a path, a remote
   IP). Run the indicator searches with them and repeat until nothing new turns up.

## Refreshing

```bash
sigma/convert.sh all              # regenerate every target from sigma/packs
sigma/convert.sh splunk windows   # convert the full Windows pack, not just triage (bigger, noisier)
```

These are generated files. Don't edit them by hand. Re-run the converter instead. See
[sigma/README.md](../sigma/README.md) for caveats about field mapping and false positives.
