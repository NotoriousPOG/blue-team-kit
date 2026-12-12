# Analysing what you collected

Run these on your **analysis workstation**, against a copy of the triage archive, not
on the suspect host. Fetch the tools first with `tools/fetch-tools.sh` (Linux) or
`tools\fetch-tools.ps1` (Windows). The paths below are relative to the kit root, Linux
builds are shown, and the Windows builds take the same flags.

```bash
K=$PWD                                   # kit root
CASE=~/cases/INC1234/triage-WS-0142-20261212-0915   # unpacked triage folder
```

## Windows event logs

### Hayabusa: timeline and detections (start here)

Hayabusa reads every `.evtx` file in a folder and applies about 4,000 Sigma and Hayabusa
rules. Run it from its own folder so it finds its `config/`.

```bash
cd "$K/tools/bin/hayabusa"
./hayabusa-*-lin-x64-musl dfir-timeline -d "$CASE/evtx" -r ./rules -w -m medium \
    -o "$CASE/hayabusa-timeline.csv" -H "$CASE/hayabusa-summary.html"
```

- `-w` skips the interactive wizard. `-m medium` hides low and informational hits;
  use `-m high` for a first pass on a noisy host.
- Open the CSV in Timeline Explorer or a spreadsheet. The HTML summary ranks hosts and rules.
- `logon-summary -d "$CASE/evtx"` lists successful and failed logons by account and
  source, which is useful for lateral movement.
- `./hayabusa-* update-rules` refreshes the rules between releases.

On the public EVTX-ATTACK-SAMPLES set (278 logs), `-m high` produced 640 detections
in under 2 seconds.

### Chainsaw: Sigma hunt with a different engine

Use Chainsaw as a second opinion, or to run one of the kit's Sigma packs:

```bash
cd "$K/tools/bin/chainsaw/chainsaw"
./chainsaw hunt "$CASE/evtx" -s "$K/sigma/packs/windows-triage" \
    --mapping mappings/sigma-event-logs-all.yml --csv -o "$CASE/chainsaw" --skip-errors
```

Results go to `$CASE/chainsaw/sigma.csv`. Add `--level critical` to see only the worst
hits. Chainsaw can also parse `$MFT`, Shimcache, Amcache and SRUM if you have them
(see `chainsaw --help`).

### Zircolite: Sigma in SQL, plus Linux logs

```bash
Z="$K/tools/bin/zircolite/Zircolite-*-linux-x64/Zircolite"
$Z -e "$CASE/evtx" -r "$K/sigma/packs/windows-triage" -o "$CASE/zircolite.json" --timeline "$CASE/zircolite-timeline.csv"
```

## Linux logs

```bash
# auditd logs from triage.sh (if auditd was running)
$Z -e "$CASE/files/var/log/audit" -AU -fp 'audit.log*' -r "$(dirname $Z)/rules/rules_linux.json" -o "$CASE/zircolite-auditd.json"

# Sysmon for Linux, if installed
$Z -e "$CASE/files/var/log/sysmon" -S -r "$K/sigma/packs/linux-triage" -o "$CASE/zircolite-sysmon.json"
```

Without auditd or Sysmon for Linux, there's little for Sigma to match on a Linux box.
Use `triage.sh`'s flags, package-integrity output and `journal.txt`, and grep the
journal for the usual suspects:

```bash
grep -E 'Accepted|Failed password|session opened for user root|COMMAND=' "$CASE/journal.txt" | less
```

## Files on disk: YARA

```bash
YR="$K/tools/bin/yara-x/yr"
RULES="$K/tools/bin/yara-forge-core/packages/core/yara-rules-core.yar"

# Scan files you pulled off the host (quarantine copies, the triage archive's evidence)
$YR scan -r -w "$RULES" ~/cases/INC1234/suspicious-files/

# Print the matching strings too
$YR scan -r -w -s "$RULES" sample.bin
```

`-w` silences compatibility warnings from older rules. YARA Forge publishes `core`
(low false positives, included), `extended` and `full` packages. Swap in a larger one
for deeper sweeps.

### Loki-RS: IOC and YARA scanner with its own signatures

Run it on a mounted image or copied files. It can also run live on a suspect host from
read-only media if your process allows that.

```bash
cd "$K/tools/bin/loki-rs"
sudo ./loki --no-tui -f /mnt/evidence-image          # one folder
sudo ./loki --no-tui --scan-hard-drives              # live: every local filesystem, plus processes
./loki-util update                                   # refresh its YARA Forge signatures
```

It writes `loki_<host>_<date>.log`, `.jsonl` and an HTML report in the current folder.

## Deeper collection

### Velociraptor offline collector (Windows, Linux, macOS)

Velociraptor builds a single executable that collects a chosen set of artifacts,
including locked files (`$MFT`, Amcache, registry hives) and memory-resident data, into
a zip.

```bash
cd "$K/tools/bin/velociraptor"
./velociraptor-*-linux-amd64-musl gui        # local server and web UI, no setup needed
```

In the web UI:
1. **Server Artifacts → New collection → `Server.Import.Extras`** imports the
   [Triage Artifacts](https://triage.velocidex.com/) (KAPE-style target collections)
   and the Sigma project.
2. **Server Artifacts → Build offline collector.** Pick the target OS and add artifacts.
   Good defaults for Windows: the triage collection, `Windows.Sysinternals.Autoruns`,
   `Windows.Packs.Persistence`, `Windows.Sigma.EventLogs`. For Linux: `Linux.Sys.Pslist`,
   `Linux.Sys.Crontab`, `Linux.Sys.Services`, `Linux.Sys.SUID`, `Linux.Sysinternals.Autoruns`.
3. Download the collector, run it elevated on the suspect host, and bring back the zip.
   Open it in the same GUI with **Hunt Manager → Import collection**.

### UAC (Linux, macOS, BSD, ESXi)

UAC is a forensic-grade collector for Unix-like systems: bodyfile timelines, hashes,
live response and logs.

```bash
cd "$K/tools/bin/uac/uac-*"
sudo ./uac -p ir_triage /mnt/usb/INC1234           # profiles: ir_triage, full, offline_ir_triage, offline
sudo ./uac -p ir_triage -H /mnt/usb/INC1234        # also hash every collected file
```

Copy the whole `uac-*` folder to the host on read-only media. UAC only needs a shell
and the standard utilities.

## Windows artifacts with Eric Zimmerman's tools (Windows analysis box)

Install them with the official `Get-ZimmermanTools.ps1` (see [TOOLS.md](../TOOLS.md)), then:

```powershell
PECmd.exe -d $CASE\prefetch --csv $CASE\parsed          # what ran, when, how often, files it touched
EvtxECmd.exe -d $CASE\evtx --csv $CASE\parsed           # every event log normalised into one CSV
```

Open the CSVs in **Timeline Explorer** and filter on the time window from Hayabusa.

## Suggested order

1. Triage flags (see the triage READMEs), which take minutes and often find it.
2. Hayabusa `dfir-timeline -m high` over `evtx/`, to see what happened and when.
3. Pivot: take hashes, paths, IPs and accounts from steps 1 and 2 and search the
   estate with your SIEM or EDR (see [hunts/](../hunts/README.md)).
4. YARA over anything suspicious you pulled off the host.
5. If it's real, do a deeper collection (Velociraptor or UAC) before remediation wipes the evidence.
