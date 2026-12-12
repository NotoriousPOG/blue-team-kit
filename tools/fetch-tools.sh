#!/usr/bin/env bash
# Download the pinned tools in manifest.tsv, verify each SHA-256, and unpack
# them under tools/bin/<name>/. Run this on your ANALYSIS workstation, not on a
# suspect endpoint.
#
#   ./fetch-tools.sh                 # every tool for this platform, plus "any"
#   ./fetch-tools.sh hayabusa uac    # only the named tools
#   PLATFORM=windows-x64 ./fetch-tools.sh   # stage Windows builds from Linux (e.g. for a USB kit)
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
manifest="$here/manifest.tsv"
dl="$here/downloads"
bin="$here/bin"

if [[ -z "${PLATFORM:-}" ]]; then
  case "$(uname -s)-$(uname -m)" in
    Linux-x86_64) PLATFORM=linux-x64 ;;
    *) echo "Unsupported host $(uname -s)-$(uname -m); set PLATFORM=linux-x64 or windows-x64" >&2; exit 2 ;;
  esac
fi

for cmd in curl sha256sum tar unzip gzip; do
  command -v "$cmd" >/dev/null || { echo "missing required command: $cmd" >&2; exit 2; }
done

mkdir -p "$dl" "$bin"
wanted=("$@")
failed=0

is_wanted() {
  [[ ${#wanted[@]} -eq 0 ]] && return 0
  local w; for w in "${wanted[@]}"; do [[ "$w" == "$1" ]] && return 0; done
  return 1
}

while IFS=$'\t' read -r name version platform type sha256 url; do
  [[ "$name" == "name" ]] && continue
  [[ "$platform" == "$PLATFORM" || "$platform" == "any" ]] || continue
  is_wanted "$name" || continue

  file="$dl/$(basename "$url")"
  dest="$bin/$name"
  [[ "$PLATFORM" == windows-* && "$platform" != any ]] && dest="$bin/windows/$name"

  if [[ -f "$dest/.installed" ]] && [[ "$(cat "$dest/.installed")" == "$version $sha256" ]]; then
    echo "ok       $name $version (already installed)"
    continue
  fi

  echo "fetch    $name $version"
  curl -fsSL --retry 3 -o "$file.part" "$url"
  if ! echo "$sha256  $file.part" | sha256sum -c --quiet - 2>/dev/null; then
    echo "FAILED   $name: SHA-256 mismatch, file discarded" >&2
    rm -f "$file.part"; failed=1; continue
  fi
  mv "$file.part" "$file"

  rm -rf "$dest"; mkdir -p "$dest"
  case "$type" in
    zip)    unzip -q -o "$file" -d "$dest" ;;
    tar.gz) tar -xzf "$file" -C "$dest" ;;
    gz)     out="$(basename "$url" .gz)"; gzip -dc "$file" > "$dest/$out"; chmod +x "$dest/$out" ;;
    *)      cp "$file" "$dest/" ;;
  esac
  # Make the unpacked Linux binaries executable (zip archives drop the mode bit).
  [[ "$PLATFORM" == linux-* ]] && find "$dest" -maxdepth 3 -type f \( -name '*-lin-*' -o -name 'chainsaw' -o -name 'yr' -o -name 'loki*' -o -name 'zircolite*' -o -name 'uac' \) -exec chmod +x {} + 2>/dev/null || true
  echo "$version $sha256" > "$dest/.installed"
  echo "verified $name $version -> ${dest#"$here"/}"
done < "$manifest"

exit "$failed"
