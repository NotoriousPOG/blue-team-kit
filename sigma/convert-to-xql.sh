#!/usr/bin/env bash
# Convert the Sigma packs to Cortex XDR XQL hunt packs.
#
#   ./convert-to-xql.sh               # converts windows-triage and linux-triage
#   ./convert-to-xql.sh windows linux # converts the full packs too (slower, noisier)
#
# Output goes to ../hunts/cortex/<pack>/ (README.md index, one .md per category,
#   queries.json, skipped.tsv)
#
# Pinned versions (see TOOLS.md for why these):
#   pysigma 1.5.1 + pysigma-backend-cortexxdr 0.1.6
#   The backend needs pySigma 1.x; current sigma-cli needs pySigma 2.x, so this
#   uses the library directly rather than sigma-cli.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
out="$here/../hunts/cortex"
packs=("$@")
[[ ${#packs[@]} -eq 0 ]] && packs=(windows-triage linux-triage)

if [[ ! -d "$here/packs" ]]; then
  echo "No packs yet. Run ./build-packs.sh first." >&2
  exit 2
fi

deps=(pysigma==1.5.1 pysigma-backend-cortexxdr==0.1.6)
if command -v uv >/dev/null; then
  run=(uv run -q --no-project)
  for d in "${deps[@]}"; do run+=(--with "$d"); done
  run+=(python)
else
  # Fallback without uv: a private virtualenv next to this script.
  venv="$here/.venv"
  if [[ ! -x "$venv/bin/python" ]]; then
    python3 -m venv "$venv"
    "$venv/bin/pip" install -q "${deps[@]}"
  fi
  run=("$venv/bin/python")
fi

sigma_version="$(awk -F'\t' '$1=="sigma-rules"{print $2}' "$here/../tools/manifest.tsv")"
mkdir -p "$out"
for p in "${packs[@]}"; do
  [[ -d "$here/packs/$p" ]] || { echo "unknown pack: $p" >&2; exit 2; }
  "${run[@]}" "$here/convert_to_xql.py" "$here/packs/$p" "$out/$p" \
    --title "Sigma hunts for Cortex XDR: $p" \
    --source "SigmaHQ $sigma_version, pack $p"
done
