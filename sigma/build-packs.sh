#!/usr/bin/env bash
# Build Sigma rule packs from the pinned SigmaHQ release.
#
# Packs (written to sigma/packs/, which git ignores):
#   windows/          every SigmaHQ Windows rule
#   linux/            every SigmaHQ Linux rule
#   windows-triage/   Windows rules at level high or critical, status stable or test
#   linux-triage/     Linux rules at level high or critical, status stable or test
#
# The triage packs are the place to start on a suspect host: fewer, higher-confidence hits.
# Fetch the rules first with:  ../tools/fetch-tools.sh sigma-rules
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
src="$here/../tools/bin/sigma-rules/rules"
packs="$here/packs"

if [[ ! -d "$src" ]]; then
  echo "Sigma rules not found at $src" >&2
  echo "Run: $here/../tools/fetch-tools.sh sigma-rules" >&2
  exit 2
fi

rm -rf "$packs"
mkdir -p "$packs"

for os in windows linux; do
  cp -R "$src/$os" "$packs/$os"
  # Triage pack: keep a rule only when its top-level level and status both qualify.
  (cd "$src/$os" && find . -name '*.yml' -print0 |
    xargs -0 grep -lE '^level: (high|critical)\s*$' |
    xargs grep -lE '^status: (stable|test)\s*$' |
    while read -r f; do
      mkdir -p "$packs/$os-triage/$(dirname "$f")"
      cp "$f" "$packs/$os-triage/$f"
    done)
done

cp "$src/../version.txt" "$packs/SIGMA-VERSION.txt" 2>/dev/null || true
for p in windows windows-triage linux linux-triage; do
  printf '%-16s %5d rules\n' "$p" "$(find "$packs/$p" -name '*.yml' | wc -l)"
done
