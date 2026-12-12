# Source this (bash or zsh) to get one variable per tool, so the commands in the docs
# work as written from any folder:
#
#   source ~/blue-team-kit/tools/env.sh
#
# fish users: run `bash` first, or prefix each command with `bash -c`.
# Run tools/fetch-tools.sh before sourcing it.

K="$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")/.." && pwd)"   # kit root
_b="$K/tools/bin"
_first() { find "$1" -maxdepth "${3:-1}" -name "$2" 2>/dev/null | sort | head -n 1; }

HAYABUSA="$(_first "$_b/hayabusa" 'hayabusa-*-lin-x64*')"
CHAINSAW="$_b/chainsaw/chainsaw/chainsaw"
CHAINSAW_MAPPING="$_b/chainsaw/chainsaw/mappings/sigma-event-logs-all.yml"
ZIRCOLITE="$(_first "$_b/zircolite" 'Zircolite' 2)"
ZIRCOLITE_RULES="$(dirname "${ZIRCOLITE:-.}")/rules"
YR="$_b/yara-x/yr"
YARA_RULES="$_b/yara-forge-core/packages/core/yara-rules-core.yar"
LOKI_DIR="$_b/loki-rs"
VELOCIRAPTOR="$(_first "$_b/velociraptor" 'velociraptor-*-linux-*')"
UAC_DIR="$(_first "$_b/uac" 'uac-*')"
SIGMA_PACKS="$K/sigma/packs"
export K HAYABUSA CHAINSAW CHAINSAW_MAPPING ZIRCOLITE ZIRCOLITE_RULES YR YARA_RULES \
       LOKI_DIR VELOCIRAPTOR UAC_DIR SIGMA_PACKS
unset _b
unset -f _first

for _v in HAYABUSA CHAINSAW ZIRCOLITE YR LOKI_DIR VELOCIRAPTOR UAC_DIR; do
  eval "[ -e \"\${$_v}\" ]" || echo "env.sh: $_v not found; run $K/tools/fetch-tools.sh" >&2
done
[ -d "$SIGMA_PACKS/windows-triage" ] || echo "env.sh: no Sigma packs yet; run $K/sigma/build-packs.sh" >&2
unset _v
