# 🛡️ blue-team-kit

**A portable, vendor-neutral kit for answering "is this endpoint compromised?" on
Windows and Linux, and for hunting across your logs with community detection rules.**

![Windows](https://img.shields.io/badge/Windows-PowerShell%205.1%2B-0078D4?logo=windows)
![Linux](https://img.shields.io/badge/Linux-bash-FCC624?logo=linux&logoColor=black)
![Sigma](https://img.shields.io/badge/Sigma-SigmaHQ%20r2026--07--01-5A2D82)
![Targets](https://img.shields.io/badge/hunts-Splunk%20%7C%20Elastic%20%7C%20Sentinel%20%7C%20Defender%20%7C%20Cortex-informational)
![License](https://img.shields.io/badge/license-MIT-green)

- 🔍 **Read-only triage scripts** for Windows and Linux that collect processes, network
  connections, persistence, suspicious files and logs into one hashed archive. A
  **Flags** column points you at what to look at first.
- 📜 **Sigma rule packs** built from [SigmaHQ](https://github.com/SigmaHQ/sigma): split into
  Windows and Linux, each with a high-confidence *triage* subset.
- 🎯 **Ready-to-use hunts**: those packs converted for Splunk, Elastic, ES|QL, Microsoft
  Sentinel, Defender XDR and Cortex XDR, with every rule credited to its author.
- 🧰 **A pinned, checksum-verified tool downloader** for Hayabusa, Chainsaw, Zircolite,
  YARA-X, Loki-RS, Velociraptor, UAC, YARA Forge and Sysinternals.
- 📘 **Guides**: an analysis cookbook, a suspected-compromise playbook, and
  "where malware lives" cheat sheets for Windows and Linux.

## How it fits together

```mermaid
%%{init: {"flowchart": {"wrappingWidth": 320, "padding": 20}}}%%
flowchart TD
    A["Suspect endpoint"] --> B["1. Collect<br/>triage script, read-only"]
    B --> C["Hashed archive<br/>CSVs, event logs, configs"]
    C --> D["2a. Review Flags<br/>persistence, processes, files"]
    C --> E["2b. Sigma and timeline<br/>Hayabusa, Chainsaw, Zircolite"]
    C --> F["2c. Scan for malware<br/>YARA-X, Loki-RS"]
    D --> G["Indicators<br/>hashes, paths, IPs, accounts"]
    E --> G
    F --> G
    G --> H["3. Hunt the estate<br/>hunts/ for your SIEM or EDR"]
```

## Quick start

**1. Set up your analysis workstation.** This is a clean machine you trust, not the
suspect host. It downloads every tool, checks each against a pinned SHA-256, and builds
the Sigma packs.

```bash
# Linux
git clone https://github.com/NotoriousPOG/blue-team-kit.git ~/blue-team-kit && cd ~/blue-team-kit
tools/fetch-tools.sh        # download and verify every tool into tools/bin/
sigma/build-packs.sh        # build the Windows and Linux Sigma packs
source tools/env.sh         # one variable per tool: $HAYABUSA, $CHAINSAW, $YR…
                            # in fish: source tools/env.fish
```

```powershell
# Windows PowerShell
git clone https://github.com/NotoriousPOG/blue-team-kit.git C:\blue-team-kit; cd C:\blue-team-kit
Set-ExecutionPolicy -Scope Process Bypass   # allow the kit's unsigned scripts in this window only
.\tools\fetch-tools.ps1      # also fetches Sysinternals Autoruns and Sigcheck
.\sigma\build-packs.ps1
. .\tools\env.ps1            # note the leading dot and space
```

The hunts in `hunts/` are already converted. You only need [uv](https://docs.astral.sh/uv/getting-started/installation/)
and bash (Linux, WSL or Git Bash) to regenerate them with `sigma/convert.sh`.

**2. Collect from the suspect endpoint.** Copy `triage/` over on read-only media, or run
it remotely (see the [Windows](triage/windows/README.md#running-it) and
[Linux](triage/linux/README.md#running-it) guides).

```powershell
# Windows, elevated, with the kit on E:. Writes E:\cases\INC1234\ and E:\cases\INC1234.zip
powershell -ExecutionPolicy Bypass -File E:\blue-team-kit\triage\windows\Invoke-Triage.ps1 -OutputPath E:\cases\INC1234
```

```bash
# Linux, as root, with the kit on /mnt/usb. Writes /mnt/usb/INC1234/ and /mnt/usb/INC1234.tar.gz
sudo /mnt/usb/blue-team-kit/triage/linux/triage.sh -o /mnt/usb/INC1234
```

Both print the archive's SHA-256. Put it in your case notes.

**3. Analyse on your workstation.** Unpack the archive, read the rows with **Flags**
first, then build a timeline from the event logs. For a Windows archive:

```bash
mkdir -p ~/cases/INC1234 && unzip -q /mnt/usb/INC1234.zip -d ~/cases/INC1234
CASE=~/cases/INC1234        # in fish: set CASE ~/cases/INC1234
"$HAYABUSA" dfir-timeline -d "$CASE/evtx" -w -m high -o "$CASE/hayabusa-high.csv"
```

```powershell
Expand-Archive E:\cases\INC1234.zip -DestinationPath C:\cases\INC1234
$CASE = 'C:\cases\INC1234'
& $HAYABUSA dfir-timeline -d "$CASE\evtx" -w -m high -o "$CASE\hayabusa-high.csv"
```

A Linux archive unpacks with `tar -xzf INC1234.tar.gz -C ~/cases`. It has no event
logs, so its Flags and package-integrity results are the place to start.

[analysis/README.md](analysis/README.md) has the full steps for each tool, on Linux and
Windows, including how to read the output.

**4. Scope.** Search the estate for the hashes, IPs, paths and accounts you found, then
run the matching behaviour hunts. See [hunts/README.md](hunts/README.md) for both.

## What's inside

```text
blue-team-kit/
├── triage/
│   ├── windows/Invoke-Triage.ps1   live triage, PowerShell 5.1+, no installs
│   └── linux/triage.sh             live triage, bash (Arch, Debian, RHEL families)
├── sigma/
│   ├── build-packs.sh / .ps1       SigmaHQ release → windows/, linux/, *-triage/ packs
│   └── convert.sh                  packs → splunk | elastic | esql | sentinel | defender | cortex
├── hunts/                          pre-converted triage packs for each target
├── tools/
│   ├── manifest.tsv                pinned versions + SHA-256 for every download
│   ├── fetch-tools.sh / .ps1       download, verify, unpack into tools/bin/
│   └── env.sh / .fish / .ps1       set $HAYABUSA, $CHAINSAW… so the docs' commands work anywhere
├── analysis/README.md              how to run each tool on the evidence and read its output
├── docs/
│   ├── playbook.md                 suspected-compromise checklist
│   ├── glossary.md                 every term and acronym the kit uses
│   ├── windows-locations.md        where Windows malware hides and persists
│   └── linux-locations.md          where Linux malware hides and persists
└── TOOLS.md                        every tool, version, license and why it was chosen
```

| Start here | When you want to… |
|---|---|
| [triage/windows](triage/windows/README.md) · [triage/linux](triage/linux/README.md) | Collect from a suspect machine and read the results |
| [analysis](analysis/README.md) | Run Hayabusa, Chainsaw, Zircolite, YARA-X, Loki-RS, Velociraptor or UAC |
| [sigma](sigma/README.md) · [hunts](hunts/README.md) | Use or regenerate detection queries for your SIEM or EDR |
| [docs/playbook](docs/playbook.md) | Follow an investigation end to end |
| [docs/glossary](docs/glossary.md) | Look up a term (EVTX, IOC, ASIM, Tarrask, SUID…) |
| [TOOLS.md](TOOLS.md) | See what's pinned, and how to upgrade |

## Which tool when

| Question | Use |
|---|---|
| Is this one machine compromised, right now? | `triage/` script, then review Flags |
| What happened, in time order? | Hayabusa `dfir-timeline` on the collected `evtx/` folder |
| Do any Sigma rules fire on these logs? | Hayabusa or Chainsaw (Windows EVTX); Zircolite (EVTX, auditd, Sysmon for Linux) |
| Is there known malware on disk? | Loki-RS for a broad sweep; YARA-X for targeted rules |
| Does it appear anywhere else in the estate? | Indicator searches, then the behaviour hunts for your SIEM or EDR ([hunts/](hunts/README.md)) |
| I need locked files ($MFT, Amcache) or a full forensic collection | Velociraptor offline collector (Windows, Linux, macOS) or UAC (Linux and other Unix-like systems) |
| What persists on this Windows box, with VirusTotal context? | Sysinternals Autoruns (`& $AUTORUNSC -accepteula -a * -c -h -s -v > autoruns.csv`) |

## Ground rules

- **Collect before you change anything.** The triage scripts are read-only. Don't kill,
  delete or clean up until the evidence is safe.
- **Bring trusted tools; analyse elsewhere.** Run from read-only media, install nothing on
  the suspect host, and analyse a copy on a clean machine.
- **Avoid interactive admin logons on a suspect box.** RDP or console logons leave
  reusable credentials in memory. Prefer PowerShell remoting, SSH or EDR live response.
- **Record hashes.** Both scripts print the archive's SHA-256. Put it in your case notes.
- **Get authorisation.** Only investigate systems you're permitted to.

## Keeping it current

- To upgrade a tool, update its row in [`tools/manifest.tsv`](tools/manifest.tsv)
  (version, URL, and the SHA-256 from the release page), then re-run `fetch-tools`.
- The `sigma-rules` row pins the SigmaHQ release. After bumping it, run
  `sigma/build-packs.sh && sigma/convert.sh all`.
- Between releases, `hayabusa update-rules` and `loki-util update` refresh those tools' own rules.

## License

The kit's own scripts and documentation are [MIT](LICENSE). The converted queries in
`hunts/` come from [SigmaHQ](https://github.com/SigmaHQ/sigma) rules and stay under the
[Detection Rule License 1.1](https://github.com/SigmaHQ/Detection-Rule-License): if you
share them, keep each rule's author credit, which every query already carries. The
tools that `fetch-tools` downloads keep their own licenses (see [TOOLS.md](TOOLS.md)).

## Further reading

- [fabacab/awesome-cybersecurity-blueteam](https://github.com/fabacab/awesome-cybersecurity-blueteam):
  the widely used list of blue-team tools (cloud, Kubernetes, honeypots, DevSecOps, NSM,
  SIEM). Last updated mid-2024, so check that a tool is still maintained before adopting it.
- [Nervi0z/blue-team-tools](https://github.com/Nervi0z/blue-team-tools): a per-domain
  reference list (network monitoring, phishing, CTI). Marked by its author as no longer
  actively maintained.
- [SigmaHQ rule guide](https://sigmahq.io/docs/basics/rules.html): reading and writing Sigma rules.
- [Hayabusa](https://github.com/Yamato-Security/hayabusa): every timeline and metrics command.
