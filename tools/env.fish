# Source this (fish) to get one variable per tool, so the commands in the docs
# work as written from any folder:
#
#   source ~/blue-team-kit/tools/env.fish
#
# bash or zsh users: source env.sh instead. Run tools/fetch-tools.sh before sourcing it.

set -gx K (path resolve (path dirname (status filename))/..)   # kit root
set -l b $K/tools/bin

function __btk_first --argument-names dir pattern depth
    test -n "$depth"; or set depth 1
    find $dir -maxdepth $depth -name $pattern 2>/dev/null | sort | head -n 1
end

set -gx HAYABUSA (__btk_first $b/hayabusa 'hayabusa-*-lin-x64*')
set -gx CHAINSAW $b/chainsaw/chainsaw/chainsaw
set -gx CHAINSAW_MAPPING $b/chainsaw/chainsaw/mappings/sigma-event-logs-all.yml
set -gx ZIRCOLITE (__btk_first $b/zircolite Zircolite 2)
if test -n "$ZIRCOLITE"
    set -gx ZIRCOLITE_RULES (path dirname $ZIRCOLITE)/rules
else
    set -gx ZIRCOLITE_RULES ./rules
end
set -gx YR $b/yara-x/yr
set -gx YARA_RULES $b/yara-forge-core/packages/core/yara-rules-core.yar
set -gx LOKI_DIR $b/loki-rs
set -gx VELOCIRAPTOR (__btk_first $b/velociraptor 'velociraptor-*-linux-*')
set -gx UAC_DIR (__btk_first $b/uac 'uac-*')
set -gx SIGMA_PACKS $K/sigma/packs
functions -e __btk_first

for v in HAYABUSA CHAINSAW ZIRCOLITE YR LOKI_DIR VELOCIRAPTOR UAC_DIR
    test -n "$$v"; and test -e "$$v"
    or echo "env.fish: $v not found; run $K/tools/fetch-tools.sh" >&2
end
test -d $SIGMA_PACKS/windows-triage
or echo "env.fish: no Sigma packs yet; run $K/sigma/build-packs.sh" >&2
