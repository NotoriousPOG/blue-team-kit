# Hunt packs

The SigmaHQ **triage** packs (Windows and Linux rules at level high or critical, status
stable or test), pre-converted for common SIEMs and EDRs. They come from SigmaHQ
release `r2026-07-01`.

| Folder | Product | File |
|---|---|---|
| [`splunk/`](splunk/) | Splunk | `windows-triage.conf`, `linux-triage.conf` (savedsearches.conf format) |
| [`elastic/`](elastic/) | Elastic Security | `*.ndjson`: import via Security → Rules → Import rules |
| [`esql/`](esql/) | Elasticsearch ES\|QL | `*.esql` |
| [`sentinel/`](sentinel/) | Microsoft Sentinel (ASIM) | `*.kql` |
| [`defender/`](defender/) | Microsoft Defender XDR advanced hunting | `*.kql` |
| [`cortex/`](cortex/) | Palo Alto Cortex XDR | [`windows-triage/README.md`](cortex/windows-triage/README.md), [`linux-triage/README.md`](cortex/linux-triage/README.md) |

Every folder also has `*.skipped.tsv`, which lists the rules that product couldn't
express and why.

## Using a hunt during an investigation

1. **Scope it.** Add the host or user you're investigating, for example:
   - Splunk: `host="WS-0142"`
   - KQL: `| where DeviceName == "ws-0142"` (Defender) or `| where Dvc has "WS-0142"` (ASIM)
   - XQL: `| filter agent_hostname = "WS-0142"`
   - ES|QL: `| where host.name == "WS-0142"`
2. **Set the time range** to cover the suspected activity, plus some margin before it.
3. **Pivot on hits.** A hit is a lead. Take its hash, file path, command line or remote IP
   and search the whole estate for it.

## Refreshing

```bash
sigma/convert.sh all              # regenerate every target from sigma/packs
sigma/convert.sh splunk windows   # convert the full Windows pack, not just triage (bigger, noisier)
```

These are generated files. Don't edit them by hand. Re-run the converter instead. See
[sigma/README.md](../sigma/README.md) for caveats about field mapping and false positives.
