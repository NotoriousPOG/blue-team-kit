# Sigma rule packs

[Sigma](https://sigmahq.io) is the standard, vendor-neutral format for log detections.
The [SigmaHQ](https://github.com/SigmaHQ/sigma) project maintains about 3,000 rules.
This folder turns its pinned release into per-OS packs that you can use with any
tool that reads Sigma, or convert into your SIEM's query language.

## Build the packs

```bash
tools/fetch-tools.sh sigma-rules     # downloads and verifies the pinned SigmaHQ release
sigma/build-packs.sh                 # Windows: .\sigma\build-packs.ps1 (same result)
```

```text
windows           2095 rules
windows-triage    1138 rules
linux              134 rules
linux-triage        64 rules
```

| Pack | Contents | Use it for |
|---|---|---|
| `windows` | Every SigmaHQ Windows rule (Sysmon, Security, System, PowerShell, Defender and more) | Deep hunts, threat-hunting sweeps |
| `windows-triage` | Windows rules at level **high or critical** with status **stable or test** | Start here on a suspect host: fewer, higher-confidence hits |
| `linux` | Every SigmaHQ Linux rule (process creation, file events, auditd, builtin logs) | Deep hunts |
| `linux-triage` | Linux rules at level high or critical, status stable or test | Start here |

The packs are plain folders of Sigma YAML, so any Sigma-aware tool can read them:

```bash
# After `source tools/env.sh`; full steps and output guide in ../analysis/README.md
"$CHAINSAW" hunt "$CASE/evtx" -s "$SIGMA_PACKS/windows-triage" --mapping "$CHAINSAW_MAPPING" --csv -o "$CASE/chainsaw"
"$ZIRCOLITE" -e "$CASE/evtx" -r "$SIGMA_PACKS/windows-triage" -o "$CASE/zircolite.json"
```

## Convert to your SIEM or EDR

```bash
./convert.sh <target> [pack ...]     # packs default to windows-triage linux-triage
./convert.sh all                     # every target
```

| Target | Output | How to use it |
|---|---|---|
| `splunk` | `hunts/splunk/<pack>.conf` | A `savedsearches.conf`: drop it into an app's `local/` folder, or copy single searches |
| `elastic` | `hunts/elastic/<pack>.ndjson` | Kibana → Security → Rules → **Import rules** |
| `esql` | `hunts/esql/<pack>.esql` | Paste into Discover (ES\|QL mode) |
| `sentinel` | `hunts/sentinel/<pack>.kql` | Sentinel Logs or Hunting, using the ASIM parsers (`imProcessCreate`, `imRegistry` and so on) |
| `defender` | `hunts/defender/<pack>.kql` | Defender XDR → Hunting → Advanced hunting (`DeviceProcessEvents` and so on) |
| `cortex` | `hunts/cortex/<pack>/` | Cortex XDR → Query Builder → XQL. One Markdown file per log category, plus `queries.json` |

The Elastic rules are written **disabled**, so importing them doesn't switch on hundreds
of untuned alerts at once.

You only need this to regenerate `hunts/` (for example after a SigmaHQ upgrade); the
converted hunts are already in the repo. `convert.sh` is a bash script (Linux, macOS, or
WSL or Git Bash on Windows) and needs [uv](https://docs.astral.sh/uv/getting-started/installation/),
Astral's Python package runner (`pacman -S uv`, `brew install uv`, `winget install astral-sh.uv`,
or the installer on that page). It runs pinned converter versions in throwaway
environments and installs nothing globally. `cortex` falls back to a local
virtualenv if uv is missing. Exact versions and the reasons for them are in
[TOOLS.md](../TOOLS.md).

Each rule converts on its own, and any rule the target can't express is listed in
`<pack>.skipped.tsv` with the reason. Results from the triage packs:

| Target | Windows triage | Linux triage | Main reason for skips |
|---|---:|---:|---|
| splunk | 1138 | 64 | |
| elastic | 1138 | 64 | |
| esql | 1128 | 47 | Some value modifiers aren't supported in ES\|QL |
| sentinel | 569 | 38 | No ASIM table for many raw Windows event log sources |
| defender | 812 | 36 | Defender has no table for raw Windows event logs |
| cortex | 519 | 38 | Cortex keeps EDR telemetry, not raw Windows event logs; some Sysmon fields have no Cortex equivalent |

Rules skipped for a SIEM or EDR still work in Hayabusa, Chainsaw and Zircolite against
the collected `.evtx` files, because those tools read the raw logs.

### Caveats

- **These are leads, not finished detections.** The converters map Sigma's
  Sysmon-style field names to each product's schema, and a few mappings are
  approximate. Test a query and tune its false positives before you schedule it as an alert.
- **Linux field names.** Linux Sigma rules use Sysmon for Linux and auditd field names.
  Splunk, Elastic and ES|QL get them unmapped, so rename the fields to match how your
  Linux logs are indexed.
- **Rule freshness.** The packs come from the pinned SigmaHQ release (see TOOLS.md). To
  use newer rules, point `build-packs.sh` at a clone of SigmaHQ's `master` branch by
  replacing `tools/bin/sigma-rules/rules`.

## Files

| File | Purpose |
|---|---|
| `build-packs.sh`, `build-packs.ps1` | Build `packs/` from the downloaded SigmaHQ release (bash and PowerShell) |
| `convert.sh` | One entry point for every target |
| `convert_rules.py` | Rule-by-rule converter for any pySigma backend; writes the backend's native output format |
| `convert-to-xql.sh`, `convert_to_xql.py` | Cortex XDR converter that writes browsable Markdown |
