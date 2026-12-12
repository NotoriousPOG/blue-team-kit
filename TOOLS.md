# Tools and pinned versions

Every downloaded tool is pinned in [`tools/manifest.tsv`](tools/manifest.tsv) with
the SHA-256 the project published for that release asset. GitHub records each asset's
digest, and `fetch-tools` refuses any download that doesn't match.

Versions were checked on **2026-12-12** against each project's GitHub releases API.
"Last activity" is the repository's most recent push on that date.

## Downloaded by `fetch-tools`

| Tool | Version | Released | What it's for | Source | License | Last activity |
|---|---|---|---|---|---|---|
| Hayabusa | 4.5.2 | 2026-12-08 | Fast Windows event-log timelines with Sigma and Hayabusa rules | [Yamato-Security/hayabusa](https://github.com/Yamato-Security/hayabusa) | RPL-1.5 | 2026-12-08 |
| Chainsaw | 2.18.1 | 2026-11-29 | Sigma and Chainsaw rules over EVTX; also MFT, Shimcache, Amcache, SRUM | [WithSecureOpenSource/chainsaw](https://github.com/WithSecureOpenSource/chainsaw) | GPL-3.0 | 2026-11-29 |
| Zircolite | 4.10.2 | 2026-12-02 | Sigma over EVTX, **auditd**, Sysmon for Linux, JSON, CSV | [wagga40/Zircolite](https://github.com/wagga40/Zircolite) | LGPL-3.0 | 2026-12-02 |
| YARA-X | 1.25.0 | 2026-11-26 | YARA scanning (the maintained successor to YARA, CLI `yr`) | [VirusTotal/yara-x](https://github.com/VirusTotal/yara-x) | BSD-3-Clause | 2026-12-10 |
| Loki-RS | 2.13.1 | 2026-09-27 | IOC and YARA scanner, bundled signatures (Rust rewrite of LOKI) | [Neo23x0/Loki-RS](https://github.com/Neo23x0/Loki-RS) | GPL-3.0 | 2026-09-27 |
| Velociraptor | 0.77.4 | 2026-11-23 | Offline collectors, live forensics, fleet hunting | [Velocidex/velociraptor](https://github.com/Velocidex/velociraptor) | AGPL-3.0 | 2026-12-12 |
| UAC | 3.5.0 | 2026-12-07 | Unix-like Artifacts Collector: forensic collection for Linux, macOS, BSD, Solaris, AIX, ESXi | [tclahr/uac](https://github.com/tclahr/uac) | Apache-2.0 | 2026-12-10 |
| YARA Forge (core) | 20261206 | 2026-12-06 | Curated, quality-checked YARA rule package | [YARAHQ/yara-forge](https://github.com/YARAHQ/yara-forge) | GPL-3.0 (packaging); rules keep their own licenses | 2026-12-06 |
| SigmaHQ rules (core+) | r2026-07-01 | 2026-07-09 | Sigma detection rules: stable, test and experimental, all levels | [SigmaHQ/sigma](https://github.com/SigmaHQ/sigma) | DRL-1.1 | 2026-12-10 |
| Sysinternals Autoruns, Sigcheck | latest | n/a | Persistence review and signature checks on Windows (`fetch-tools.ps1` only) | [download.sysinternals.com](https://learn.microsoft.com/sysinternals/) | Sysinternals license | Microsoft |

Sysinternals publishes no hashes for its zips. `fetch-tools.ps1` instead checks that
every extracted `.exe` has a valid Authenticode signature from Microsoft Corporation,
and deletes any that don't.

SigmaHQ's newest release was cut in July, but the repository is active. To get rules
newer than the release, point `sigma/build-packs.sh` at a clone of the `master` branch.

## Rule converters (run through `uv`, nothing installed globally)

| Package | Version | Used for | Why this version |
|---|---|---|---|
| pysigma | 2.4.0 | Splunk, Elastic, ES\|QL conversion | Newest 2.x; required by the backends below |
| pysigma-backend-splunk | 3.1.0 | Splunk SPL / savedsearches.conf | Latest (2026-12-05) |
| pysigma-backend-elasticsearch | 2.2.1 | Elastic Lucene rules, ES\|QL | Latest (2026-12-08) |
| pysigma | 1.5.1 | Sentinel, Defender, Cortex conversion | Newest 1.x (2026-09-21); the two backends below don't support pySigma 2 yet |
| pysigma-backend-kusto | 1.0.1 | Sentinel (ASIM) and Defender XDR KQL | Latest (2025-11-28); requires pySigma <2 |
| pysigma-backend-cortexxdr | 0.1.6 | Cortex XDR XQL | Latest (2026-10-08); listed as stable in the SigmaHQ plugin directory; requires pySigma <2 |

`sigma-cli` isn't used directly. Its current release (4.1.2) needs pySigma 2, and its
`--skip-unsupported` flag doesn't catch every backend error, so one bad rule can abort
a pack. `sigma/convert_rules.py` and `sigma/convert_to_xql.py` convert rule by rule instead.

## Recommended, fetched manually

| Tool | Why it's not automated |
|---|---|
| [Eric Zimmerman's tools](https://ericzimmerman.github.io/) (PECmd, AmcacheParser, EvtxECmd, Timeline Explorer) | Best-in-class Windows artifact parsers. Install with the official `Get-ZimmermanTools.ps1` (MIT). Needs the .NET runtime. |
| [THOR Lite](https://www.nextron-systems.com/thor-lite/) | Free, but the download needs registration and a license key. |
| [KAPE](https://www.kroll.com/en/services/cyber/incident-response-litigation-support/kroll-artifact-parser-extractor-kape) | Download needs registration, and commercial use needs a license. Velociraptor's offline collector with the Triage Artifacts covers the same collections. |

## Considered and left out

| Tool | Reason |
|---|---|
| LOKI (Python) | Last release 2023-05. Its author's Rust rewrite, Loki-RS, is included instead. |
| PersistenceSniper | No commits since 2024-12-11. Autoruns and `Invoke-Triage.ps1` cover the same persistence locations. |
| YARA (classic) | Still maintained, but VirusTotal now develops YARA-X as its successor. YARA-X reads the same rules. |
