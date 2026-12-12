#!/usr/bin/env bash
# Convert Sigma packs into queries for your SIEM or EDR.
#
#   ./convert.sh <target> [pack ...]
#
# Targets:
#   splunk     Splunk SPL as a savedsearches.conf (one saved search per rule)
#   elastic    Elastic Security detection rules, NDJSON (Kibana > Security > Rules > Import)
#   esql       Elasticsearch ES|QL queries
#   sentinel   Microsoft Sentinel KQL using ASIM tables
#   defender   Microsoft Defender XDR advanced hunting KQL
#   cortex     Palo Alto Cortex XDR XQL (runs convert-to-xql.sh)
#   all        every target above
#
# Packs default to windows-triage and linux-triage. Build them first with ./build-packs.sh.
# Output: ../hunts/<target>/<pack>.<ext>, plus <pack>.skipped.tsv listing rules the
# target cannot express (each rule converts on its own, so one bad rule never aborts a pack).
#
# Field mapping: Windows rules go through the target's Windows pipeline (Sysmon and
# Security log fields mapped to Splunk, ECS, ASIM or Defender names). Linux rules
# use Sysmon for Linux / auditd field names; Splunk and Elastic get them unmapped,
# so adjust field names to match how your Linux logs are indexed.
#
# Pinned converters (pySigma 2.x and 1.x backends cannot share one install):
#   pysigma 2.4.0 + pysigma-backend-splunk 3.1.0 + pysigma-backend-elasticsearch 2.2.1
#   pysigma 1.5.1 + pysigma-backend-kusto 1.0.1
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
hunts="$here/../hunts"
target="${1:-}"
[[ -n "$target" ]] || { sed -n '2,25p' "$0"; exit 2; }
shift
packs=("$@")
[[ ${#packs[@]} -eq 0 ]] && packs=(windows-triage linux-triage)

if [[ "$target" == all ]]; then
  for t in splunk elastic esql sentinel defender cortex; do "$0" "$t" "${packs[@]}"; done
  exit 0
fi
if [[ "$target" == cortex ]]; then
  exec "$here/convert-to-xql.sh" "${packs[@]}"
fi

command -v uv >/dev/null || { echo "convert.sh needs uv (https://docs.astral.sh/uv/). cortex works without it." >&2; exit 2; }
[[ -d "$here/packs" ]] || { echo "No packs yet. Run ./build-packs.sh first." >&2; exit 2; }

sigma2() { uv run -q --no-project --with pysigma==2.4.0 --with pysigma-backend-splunk==3.1.0 \
             --with pysigma-backend-elasticsearch==2.2.1 python "$here/convert_rules.py" "$@"; }
sigma1() { uv run -q --no-project --with pysigma==1.5.1 --with pysigma-backend-kusto==1.0.1 \
             python "$here/convert_rules.py" "$@"; }

mkdir -p "$hunts/$target"
for p in "${packs[@]}"; do
  src="$here/packs/$p"
  [[ -d "$src" ]] || { echo "unknown pack: $p" >&2; exit 2; }
  win=0; [[ "$p" == windows* ]] && win=1
  case "$target" in
    splunk)   cli=sigma2; ext=conf;   args=(-t splunk -f savedsearches)
              if [[ $win -eq 1 ]]; then args+=(-p splunk_windows); fi ;;
    elastic)  cli=sigma2; ext=ndjson; args=(-t lucene -f siem_rule_ndjson)
              if [[ $win -eq 1 ]]; then args+=(-p ecs_windows); fi ;;
    esql)     cli=sigma2; ext=esql;   args=(-t esql)
              if [[ $win -eq 1 ]]; then args+=(-p ecs_windows); fi ;;
    sentinel) cli=sigma1; ext=kql;    args=(-t kusto -p sentinel_asim) ;;
    defender) cli=sigma1; ext=kql;    args=(-t kusto -p microsoft_xdr) ;;
    *) echo "unknown target: $target" >&2; exit 2 ;;
  esac
  out="$hunts/$target/$p.$ext"
  result=$("$cli" "${args[@]}" "$src" "$out") || { echo "conversion failed for $target/$p" >&2; continue; }
  printf '%-9s %-15s %-28s -> hunts/%s/%s.%s\n' "$target" "$p" "$result" "$target" "$p" "$ext"
done
