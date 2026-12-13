# Analysing what you collected

This is stage 2 of the workflow: you have a triage archive from the suspect host, and
you want to know what happened on it. Do all of this on your **analysis workstation**,
against a copy of the archive, never on the suspect host.

Each tool below has the same five parts: what it is, when to use it, how to run it
(bash and PowerShell), how to read the output, and what to do next. Unfamiliar terms
are explained in the [glossary](../docs/glossary.md).

- [Before you start](#before-you-start)
- [Which tool for which question](#which-tool-for-which-question)
- [Windows event logs: Hayabusa](#hayabusa-timeline-and-detections-start-here), [Chainsaw](#chainsaw-second-opinion-on-windows-event-logs), [Zircolite](#zircolite-sigma-for-windows-and-linux-logs)
- [Linux logs](#linux-logs)
- [Files on disk: YARA-X and Loki-RS](#files-on-disk-yara-x-and-loki-rs)
- [Deeper collection: Velociraptor and UAC](#deeper-collection-velociraptor-and-uac)
- [Windows artifacts with Eric Zimmerman's tools](#windows-artifacts-with-eric-zimmermans-tools)
- [Suggested order](#suggested-order)

## Before you start

### 1. Load the tool variables

`tools/env.sh` (bash, zsh), `tools/env.fish` and `tools/env.ps1` set one variable per tool, so every command on this
page works from any folder and you never type a version number. Run `fetch-tools`
first (see the [main README](../README.md#quick-start)).

```bash
# Linux, bash or zsh
source ~/blue-team-kit/tools/env.sh
# Linux, fish
source ~/blue-team-kit/tools/env.fish
```

```powershell
# Windows PowerShell: note the leading dot and space
. C:\blue-team-kit\tools\env.ps1
```

| Variable | Linux file | Windows file |
|---|---|---|
| `K` | the kit root | the kit root |
| `HAYABUSA` | `tools/bin/hayabusa/hayabusa-<ver>-lin-x64-musl` | `tools\bin\hayabusa\hayabusa-<ver>-win-x64.exe` |
| `CHAINSAW` | `tools/bin/chainsaw/chainsaw/chainsaw` | `tools\bin\chainsaw\chainsaw\chainsaw.exe` |
| `CHAINSAW_MAPPING` | `…/chainsaw/mappings/sigma-event-logs-all.yml` | same, under `chainsaw\` |
| `ZIRCOLITE` | `tools/bin/zircolite/Zircolite-<ver>-linux-x64/Zircolite` | `tools\bin\zircolite\Zircolite-<ver>-windows-x64\Zircolite.exe` |
| `ZIRCOLITE_RULES` | Zircolite's bundled `rules/` folder | same |
| `YR` | `tools/bin/yara-x/yr` | `tools\bin\yara-x\yr.exe` |
| `YARA_RULES` | `tools/bin/yara-forge-core/packages/core/yara-rules-core.yar` | same |
| `LOKI_DIR` | `tools/bin/loki-rs` (contains `loki`, `loki-util`) | same (contains `loki.exe`, `loki-util.exe`) |
| `VELOCIRAPTOR` | `tools/bin/velociraptor/velociraptor-<ver>-linux-amd64-musl` | `tools\bin\velociraptor\velociraptor-<ver>-windows-amd64.exe` |
| `UAC_DIR` | `tools/bin/uac/uac-<ver>` | — (UAC is for Unix-like hosts) |
| `AUTORUNSC`, `SIGCHECK` | — | `tools\bin\sysinternals\autorunsc64.exe`, `sigcheck64.exe` |
| `SIGMA_PACKS` | `sigma/packs` (built by `build-packs.sh`) | `sigma\packs` (built by `build-packs.ps1`) |

In PowerShell, run a program held in a variable with the call operator: `& $HAYABUSA help`.

### 2. Unpack the archive and set `CASE`

Copy the archive off the collection media, record its SHA-256 in your case notes, and
unpack it into a case folder. `CASE` is the unpacked triage folder; every command below
reads from it and writes its results into it.

```bash
# Linux triage.sh made INC1234.tar.gz; it unpacks to a folder called INC1234
mkdir -p ~/cases && cp /mnt/usb/INC1234.tar.gz ~/cases/
sha256sum ~/cases/INC1234.tar.gz            # matches the hash triage.sh printed?
tar -xzf ~/cases/INC1234.tar.gz -C ~/cases/
CASE=~/cases/INC1234                        # in fish: set CASE ~/cases/INC1234
```

```powershell
# Invoke-Triage.ps1 made INC1234.zip; the zip has no top folder, so name one
Copy-Item E:\cases\INC1234.zip C:\cases\
Get-FileHash C:\cases\INC1234.zip            # matches the hash the script printed?
Expand-Archive C:\cases\INC1234.zip -DestinationPath C:\cases\INC1234
$CASE = 'C:\cases\INC1234'
```

A Windows archive can be analysed from a Linux workstation, and the other way round.
The tools read the files, not the OS that produced them.

## Which tool for which question

| Question | Tool | Why this one |
|---|---|---|
| What happened on this Windows box, in time order? | **Hayabusa** | Fastest, about 4,000 rules built in, and the most readable output. Start here. |
| Do the kit's own Sigma packs fire on these event logs? | **Chainsaw** | A second engine with different parsing. Use it to confirm Hayabusa or to run one specific pack. |
| I have Linux auditd or Sysmon for Linux logs | **Zircolite** | The only one of the three that reads Linux logs. It also reads EVTX. |
| Is there known malware in these files? | **YARA-X** | You choose the rules; precise and scriptable. |
| Is there malware, or known-bad file names, hashes or C2 addresses? | **Loki-RS** | Brings its own YARA, hash, filename and C2 indicator sets, and scores the results. |
| I need locked files (`$MFT`, Amcache, registry hives) or a forensic-grade collection | **Velociraptor** (Windows, Linux, macOS) or **UAC** (Linux, macOS, BSD, ESXi) | See [Deeper collection](#deeper-collection-velociraptor-and-uac) |

---

## Hayabusa: timeline and detections (start here)

**What it is.** A fast Windows event log analyser from Yamato Security. It reads every
`.evtx` file in a folder, applies about 4,000 built-in Sigma and Hayabusa rules, and
writes one CSV timeline of everything that matched.

**When to use it.** First, on every Windows case. It answers "what happened, and
when?" in seconds.

**Run it.** Hayabusa finds its own `rules/` and `config/` next to the binary, so no
`cd` is needed.

```bash
"$HAYABUSA" dfir-timeline -d "$CASE/evtx" -w -m high \
    -o "$CASE/hayabusa-high.csv" -H "$CASE/hayabusa-high.html"
```

```powershell
& $HAYABUSA dfir-timeline -d "$CASE\evtx" -w -m high `
    -o "$CASE\hayabusa-high.csv" -H "$CASE\hayabusa-high.html"
```

| Flag | Meaning |
|---|---|
| `dfir-timeline` | The timeline command. (Hayabusa 3.x called it `csv-timeline`; older guides use that name.) |
| `-d` | Folder of `.evtx` files; Hayabusa searches it recursively |
| `-w` | Skip the interactive rule-selection wizard |
| `-m high` | Only rules at level `high` or `critical`. Start here, then re-run with `-m medium` once you know what you're looking for |
| `-o` | CSV output file |
| `-H` | HTML summary: hits per rule and per computer, plus first and last seen |

**Read the output.** Open the CSV in [Timeline Explorer](https://ericzimmerman.github.io/)
(Windows), LibreOffice or Excel. One row is one event that matched one rule.

| Column | What it holds |
|---|---|
| `Timestamp` | When the event happened, in the time zone of the analysis machine (add `-U` for UTC) |
| `RuleTitle` | The rule that fired, such as *Suspicious Encoded PowerShell Command Line* |
| `Level` | `critical`, `high`, `medium`, `low` or `informational`. Sort on this first |
| `Computer` | The host that logged the event |
| `Channel`, `EventID`, `RecordID` | Which log and event. The record ID finds the raw event later |
| `Details` | The important fields, separated by `¦`: command line (`Cmdline`), process (`Proc`), parent (`ParentCmdline`), user, hashes |
| `ExtraFieldInfo` | Every other field in the event |
| `RuleID` | The rule's ID, to look it up in `tools/bin/hayabusa/rules/` |

How to work through it:

1. Open the HTML summary. It shows which rules fired most and the first and last time
   each was seen. That gives you the shape of the incident.
2. In the CSV, filter `Level` to `critical`, then `high`. For each hit, read `Details`:
   who ran what, from which parent, with which command line.
3. **Normal vs suspicious.** Rules fire on admin tools too. A hit is worth chasing when
   the user, the path (`AppData`, `Temp`, `ProgramData`), the parent process
   (`winword.exe` starting `powershell.exe`) or the time (03:00 on a Sunday) doesn't
   fit what that machine normally does.
4. **Pivot on time.** Once you have one bad event, sort by `Timestamp` and read the
   few minutes either side of it, including lower-level hits. Re-run with `-m medium`
   or `-m low` if you need more context.

**Also useful.**

```bash
"$HAYABUSA" logon-summary -d "$CASE/evtx" -o "$CASE/logons"   # successful and failed logons by account and source IP
"$HAYABUSA" search -d "$CASE/evtx" -k "nvsmart.exe" -i         # every event that mentions a string (-i: any case)
"$HAYABUSA" update-rules                                       # refresh the built-in rules between releases
```

`logon-summary` is the quickest way to spot lateral movement: a logon type 3 (network)
or 10 (RDP) from a workstation that shouldn't be connecting to this one.

**Next.** Write down the hashes, file paths, command lines, remote IPs and accounts
from the hits you believe. They're your indicators for
[stage 3](../hunts/README.md). On the public EVTX-ATTACK-SAMPLES set (278 logs),
`-m high` produced 640 hits in under 2 seconds, so expect plenty of rows on a busy host.

---

## Chainsaw: second opinion on Windows event logs

**What it is.** A Windows event log hunter from WithSecure. Here it runs the kit's own
Sigma packs (built from the pinned SigmaHQ release) rather than Hayabusa's rule set.

**When to use it.** To confirm a Hayabusa finding with a different engine, or to run
exactly the `windows-triage` pack that your SIEM hunts were built from, so that the
host-level and estate-level results line up.

**Run it.**

```bash
"$CHAINSAW" hunt "$CASE/evtx" -s "$SIGMA_PACKS/windows-triage" \
    --mapping "$CHAINSAW_MAPPING" --csv -o "$CASE/chainsaw" --skip-errors
```

```powershell
& $CHAINSAW hunt "$CASE\evtx" -s "$SIGMA_PACKS\windows-triage" `
    --mapping $CHAINSAW_MAPPING --csv -o "$CASE\chainsaw" --skip-errors
```

| Flag | Meaning |
|---|---|
| `hunt` | Run detection rules over logs |
| `-s` | A folder of Sigma rules |
| `--mapping` | Tells Chainsaw how Sigma field names map onto Windows event fields. Required with `-s` |
| `--csv -o DIR` | Write CSV files into `DIR` instead of printing tables |
| `--skip-errors` | Carry on past a corrupt `.evtx` file or a rule Chainsaw can't load. Without it, one bad file stops the run |
| `--level critical` | Optional: only load rules at that level |

**Read the output.** `$CASE/chainsaw/sigma.csv`, one row per hit:

| Column | What it holds |
|---|---|
| `timestamp` | When the event happened (UTC) |
| `detections` | The Sigma rule title |
| `path` | Which `.evtx` file the event came from |
| `Computer`, `Event ID`, `Record ID` | Host and event |
| `Event Data` | The event's fields |

Read it the same way as Hayabusa: sort by time, read the fields, and ask whether the
activity fits the machine. A rule that fires in both tools is a stronger lead.

**Next.** Add anything new to your indicator list.

---

## Zircolite: Sigma for Windows and Linux logs

**What it is.** A Sigma engine that loads logs into an SQLite database and runs each rule
as a SQL query. It reads Windows EVTX and also Linux auditd and Sysmon for Linux logs,
which Hayabusa and Chainsaw can't.

**When to use it.** For Linux logs (see [Linux logs](#linux-logs)), or as a third engine
for Windows EVTX.

**Run it on Windows event logs.**

```bash
"$ZIRCOLITE" -e "$CASE/evtx" -r "$SIGMA_PACKS/windows-triage" \
    -o "$CASE/zircolite.json" --timeline "$CASE/zircolite-timeline.csv"
```

```powershell
& $ZIRCOLITE -e "$CASE\evtx" -r "$SIGMA_PACKS\windows-triage" `
    -o "$CASE\zircolite.json" --timeline "$CASE\zircolite-timeline.csv"
```

| Flag | Meaning |
|---|---|
| `-e` | The log file or folder |
| `-r` | Rules: a folder of Sigma YAML, or one of Zircolite's pre-built JSON rule sets in `$ZIRCOLITE_RULES` |
| `-o` | JSON results |
| `--timeline` | Also write a CSV timeline of the hits |
| `--min-level high` | Optional: ignore rules below that level |

Zircolite also writes `zircolite.log` in the current folder.

**Read the output.** Start with `zircolite.json`. It holds one entry per rule that fired,
with its `title`, `rule_level`, `count` and the full events under `matches`. This prints
one line per rule:

```bash
python3 -c 'import json,sys
for r in json.load(open(sys.argv[1])): print(r["rule_level"], r["count"], r["title"])' "$CASE/zircolite.json"
```

`zircolite-timeline.csv` holds *every* event, not just the hits, so it can be hundreds of
megabytes. Hits are the rows whose `RuleTitle` column is not `-`. Its other columns
include `Timestamp`, `Computer`, `Level`, `Details`, `Tactics` and `Techniques`
(MITRE ATT&CK), and `OriginalLogfile`. Leave `--timeline` off when you only want
the hits.

---

## Linux logs

Sigma rules for Linux need detailed process and file events, which only **auditd** or
**Sysmon for Linux** record. `triage.sh` copies those logs into `files/` if they exist.

```bash
# auditd logs (if auditd was running). With -AU, Zircolite reads only *.log by default;
# -fp adds the rotated audit.log.1, .2 and so on. rules_linux.json is Zircolite's Linux rule set.
"$ZIRCOLITE" -e "$CASE/files/var/log/audit" -AU -fp 'audit.log*' \
    -r "$ZIRCOLITE_RULES/rules_linux.json" -o "$CASE/zircolite-auditd.json" \
    --timeline "$CASE/zircolite-auditd.csv"

# Sysmon for Linux (if installed). -S parses its syslog XML format.
"$ZIRCOLITE" -e "$CASE/files/var/log/sysmon" -S -r "$SIGMA_PACKS/linux-triage" \
    -o "$CASE/zircolite-sysmon.json" --timeline "$CASE/zircolite-sysmon.csv"
```

| Flag | Meaning |
|---|---|
| `-AU` | Input is auditd format |
| `-S` | Input is Sysmon for Linux |
| `-fp` | File-name pattern to read, replacing the default extension |

Most desktops and many servers run neither, so there's often nothing for Sigma to
match. In that case, rely on `triage.sh`'s Flags and package-integrity results, and
search the journal for logons and privilege use:

```bash
grep -E 'Accepted|Failed password|session opened for user root|COMMAND=' "$CASE/journal.txt" | less
```

| Line contains | Means | Suspicious when |
|---|---|---|
| `Accepted password` / `Accepted publickey` | Successful SSH logon | From an IP or at a time you can't explain |
| `Failed password` | Failed SSH logon | Many in a row (brute force), especially followed by an `Accepted` |
| `session opened for user root` | Someone became root (`sudo`, `su`) | By an account that doesn't normally administer the box |
| `COMMAND=` | The exact command run with `sudo` | Downloads, new users, edits to `/etc`, disabling logging |

---

## Files on disk: YARA-X and Loki-RS

**What to scan.** The triage scripts copy configuration, scripts and logs, not
arbitrary binaries, so there are three sources of files to scan:

1. **The copied files in the triage folder:** `$CASE/files` (Linux) or
   `$CASE/powershell-history` (Windows; a Windows triage has no `files` folder, so
   files you pull off the host, below, are usually the main target). This is fast, and it catches malicious scripts
   in cron jobs, shell init files, autostart entries and command history. Don't scan
   the whole `$CASE` folder once you've run other tools on it. Their reports quote the
   malicious command lines they found, so YARA matches the reports too.
2. **Specific files the Flags pointed you at.** Copy them off the host into
   `$CASE/samples/`: `scp` on Linux, `Copy-Item -FromSession` over PowerShell
   remoting, or your EDR's "retrieve file" action. Keep them zipped with a password
   when they're not being scanned, so nothing opens them by accident.
3. **A whole disk.** Mount a disk image read-only and scan the mount point.

| | YARA-X | Loki-RS |
|---|---|---|
| Rules | Whatever you point it at; the kit fetches YARA Forge `core` | Its own bundle: YARA Forge rules plus hash, file-name and C2 indicator lists |
| Output | One line per match: rule and file | A scored report: ALERT, WARNING, NOTICE |
| Best for | Precise questions ("does this family's rule match?"), scripting | A broad "is anything here known-bad?" sweep |

Use Loki-RS for the first sweep and YARA-X for targeted checks and your own rules.

### YARA-X

**What it is.** The Rust rewrite of YARA, the pattern-matching language for describing
malware. It's maintained by VirusTotal and is the successor to classic YARA. The
[YARA Forge](https://yarahq.github.io/) `core` package is about 5,000 curated public
rules chosen for low false positives.

**When to use it.** For targeted checks ("does this family's rule match?"), your own
rules, or scripting.

```bash
"$YR" scan -r -w "$YARA_RULES" "$CASE/files"       # copied files from a Linux triage
"$YR" scan -r -w -s "$YARA_RULES" "$CASE/samples"  # pulled files, with matching strings
```

```powershell
& $YR scan -r -w $YARA_RULES "$CASE\powershell-history"
& $YR scan -r -w -s $YARA_RULES "$CASE\samples"
```

`-r` recurses into folders, `-w` silences compatibility warnings from older rules, and
`-s` prints the matching strings.

**Read the output.** No output means no matches. Each match is one line, the rule name
then the file. With `-s`, each matching string follows on its own line as offset,
length, string ID and the bytes that matched:

```text
MALPEDIA_Win_Mimikatz_Auto /home/me/cases/INC1234/samples/update.bin
0x1c40:12:$sequence_3: 8b 4c 24 ...
```

Look the rule name up in YARA Forge's rule file to read its `description`, `author`
and `reference` metadata. A match on a file in a temp folder, or one that Flags
already marked, is a strong lead. A generic rule (such as a packer or "suspicious
strings") matching a signed vendor binary is usually a false positive. For broader
sweeps, swap `core` for YARA Forge's `extended` or `full` package (more rules, more
noise).

### Loki-RS

**What it is.** A Rust IOC and YARA scanner by Florian Roth, the successor to the
original Python LOKI. It checks file names, hashes and contents against its
signature bundle and scores each finding.

**When to use it.** For the first broad sweep of pulled files or a mounted image.

**Run it.** Loki-RS loads `./signatures/` from the current folder, so `cd` into its
folder first. `--no-procs` skips scanning running processes, which on your analysis
workstation would only scan your own machine. `--scan-all-files` scans every file
whatever its extension. By default Loki-RS skips extensions it considers harmless,
such as `.txt`, and malware is often renamed.

```bash
cd "$LOKI_DIR"
./loki-util update        # refresh the signature bundle (needs internet)
./loki --no-tui --no-procs --scan-all-files -f "$CASE/samples" -l "$CASE/loki.log" -j "$CASE/loki.jsonl"
cd -
```

```powershell
Push-Location $LOKI_DIR
.\loki-util.exe update
.\loki.exe --no-tui --no-procs --scan-all-files -f "$CASE\samples" -l "$CASE\loki.log" -j "$CASE\loki.jsonl"
Pop-Location
```

**Read the output.** The last line summarises the scan, for example
`Files scanned: 412 Matched: 3 | Alerts: 1 Warnings: 2 Notices: 0`. The HTML report
is written next to the log (`$CASE/loki.html`) and is the easiest to read.

| Level | Meaning | What to do |
|---|---|---|
| `ALERT` | High score: a known-bad hash, a strong YARA match, or several indicators together | Treat it as malware until shown otherwise |
| `WARNING` | Medium score: a weaker rule, or a suspicious name or location | Investigate the file and where it came from |
| `NOTICE` | Low score | Context only; often benign |

**Live scanning.** Loki-RS can also scan a running suspect host
(`--scan-hard-drives`, with processes). That breaks the kit's "analyse elsewhere"
ground rule, because it executes on the host and reads every file. Only do it from
read-only media, with your process owner's approval, after triage collection is
complete.

---

## Deeper collection: Velociraptor and UAC

The triage scripts are quick and need nothing installed, but they can't read locked
files or produce a forensic-grade collection. When triage says "this is real", collect
more before anyone remediates.

| | Velociraptor offline collector | UAC |
|---|---|---|
| Targets | Windows, Linux, macOS | Linux, macOS, BSD, Solaris, AIX, ESXi |
| What you run on the host | One executable you build in advance | A folder of shell scripts |
| Gets locked Windows files (`$MFT`, Amcache, registry hives) | Yes | — |
| Output | A zip you open in Velociraptor's GUI | A `.tar.gz` of files plus command output |
| Effort | Build the collector once, reuse it | None; run it |

### Velociraptor offline collector

**What it is.** A DFIR platform that runs VQL queries ("artifacts") on endpoints. The
same binary can run a throwaway local server with a web UI, which is all you need to
build an offline collector.

1. **Start the local GUI** on your workstation. It creates a temporary datastore,
   starts a server and a local client, and opens the web UI in your browser:
   ```bash
   "$VELOCIRAPTOR" gui
   ```
   ```powershell
   & $VELOCIRAPTOR gui
   ```
2. **Import the triage artifacts (once).** In the left menu, open **Server Artifacts**.
   Click **+ (New collection)**, search for `Server.Import.Extras`, select it, then
   **Launch**. This imports the community
   [Triage Artifacts](https://triage.velocidex.com/) (KAPE-style file collections
   such as `$MFT`, registry hives, event logs and browser history) and the Sigma
   artifacts.
3. **Build the collector.** In **Server Artifacts**, use **Build offline collector**
   (or collect the `Server.Utils.CreateCollector` server artifact). Pick the target
   OS, then add artifacts:
   - Windows: the triage file collection, `Windows.Sysinternals.Autoruns`,
     `Windows.Packs.Persistence`, `Windows.Sigma.EventLogs`
   - Linux: `Linux.Sys.Pslist`, `Linux.Sys.Crontab`, `Linux.Sys.Services`,
     `Linux.Sys.SUID`, `Linux.Sysinternals.Autoruns`

   Launch it, then download the generated executable from the collection's
   **Uploaded files** tab.
4. **Run the collector** elevated on the suspect host, from removable media or
   through EDR live response. It writes `Collection-<host>-<time>.zip` next to itself.
5. **Import the result.** Back in the GUI, collect the `Server.Utils.ImportCollection`
   server artifact with the zip's path. The collection then appears as a client,
   and you can browse each artifact's results as tables and download the files.

### UAC (Unix-like Artifacts Collector)

**What it is.** A shell-script collector for Unix-like systems. It needs only the
standard system utilities. It runs live-response commands, hashes executables,
builds a bodyfile timeline and copies logs and configuration.

Copy the `$UAC_DIR` folder (`uac-<version>`) to read-only media, attach it to the
suspect host, and run UAC from inside that folder (it must be the current directory):

```bash
cd /media/usb/uac-*/
sudo ./uac -p ir_triage /mnt/usb/INC1234        # profiles: ir_triage, full, offline_ir_triage, offline
sudo ./uac -p ir_triage -H /mnt/usb/INC1234     # also hash every collected file
```

**Read the output.** UAC writes `uac-<host>-<os>-<timestamp>.tar.gz` (plus a `.log`)
to the destination. Inside it:

| Path | Contents |
|---|---|
| `live_response/` | Command output by topic: `process/`, `network/`, `system/`, `packages/` and so on |
| `bodyfile/bodyfile.txt` | File metadata for a timeline. Turn it into one with The Sleuth Kit: `mactime -b bodyfile.txt -d > timeline.csv` |
| `hash_executables/` | Hashes of executables, to check against VirusTotal or your blocklists |
| `[root]/` | Copies of collected files at their original paths: logs, cron, systemd units, shell histories |

Read `live_response/` the same way as the `triage.sh` output. Run YARA-X or Loki-RS
over `[root]/`, and Zircolite over `[root]/var/log/audit/` if auditd was running.

---

## Windows artifacts with Eric Zimmerman's tools

**What they are.** Free Windows forensic parsers (Prefetch, Amcache, Shimcache,
registry, `$MFT`, event logs) that write CSV, plus **Timeline Explorer** for reading
large CSVs. They aren't fetched by the kit. Install them on a Windows analysis box
with the official `Get-ZimmermanTools.ps1` (see [TOOLS.md](../TOOLS.md)), then:

```powershell
$CASE = 'C:\cases\INC1234'                                  # if not already set
PECmd.exe -d "$CASE\prefetch" --csv "$CASE\parsed"         # what ran, when, how often, files it touched
EvtxECmd.exe -d "$CASE\evtx" --csv "$CASE\parsed"          # every event log normalised into one CSV
```

Open the CSVs in Timeline Explorer and filter on the time window you found with Hayabusa.
In PECmd output, look for executables run from user-writable folders and anything
whose first run is close to the incident.

## Suggested order

1. **Flags** in the triage output (see the [Windows](../triage/windows/README.md#reading-the-results)
   and [Linux](../triage/linux/README.md#reading-the-results) READMEs). They take
   minutes and often find it.
2. **Hayabusa `-m high`** over `evtx/`, to see what happened and when. Then `-m medium`
   around the times that matter.
3. **Loki-RS or YARA-X** over the triage folder's copied files and anything you pulled off the host.
4. **Pivot:** take the hashes, paths, IPs and accounts from steps 1 to 3 and search the
   estate (see [hunts/](../hunts/README.md)).
5. If it's real, do a **deeper collection** (Velociraptor or UAC) before remediation
   wipes the evidence.
