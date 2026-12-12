"""Convert a folder of Sigma rules with any installed pySigma backend, one rule at a time.

sigma-cli's --skip-unsupported does not catch every backend error, so a single
odd rule can abort a whole pack. This converts each rule on its own, skips the
ones that fail (listing them in <output>.skipped.tsv), and then writes the
backend's output format, the same as sigma-cli would.

Run through convert.sh, which pins the pySigma versions:
    python convert_rules.py -t splunk -p splunk_windows -f savedsearches RULES_DIR OUTPUT_FILE
"""

from __future__ import annotations

import argparse
import json
import sys
import warnings
from pathlib import Path

warnings.filterwarnings("ignore")

from sigma.collection import SigmaCollection  # noqa: E402
from sigma.plugins import InstalledSigmaPlugins  # noqa: E402
from sigma.rule import SigmaRule  # noqa: E402


def attribution(rule: SigmaRule) -> str:
    """Credit line required by the Detection Rule License 1.1."""
    author = (rule.author or "unknown").strip()
    rule_id = f", id {rule.id}" if rule.id else ""
    return f"Sigma rule by {author} (SigmaHQ{rule_id}, DRL 1.1)"


def write_result(result, out: Path, fmt: str) -> None:
    if isinstance(result, str):
        text = result
    elif isinstance(result, list) and all(isinstance(r, str) for r in result):
        text = "\n\n".join(result)
    elif isinstance(result, list) and fmt.endswith("ndjson"):
        # Import rules disabled: hundreds of untuned rules switched on at once would flood
        # the alert queue. Enable the ones you've tested.
        for r in result:
            if isinstance(r, dict) and "enabled" in r:
                r["enabled"] = False
        text = "\n".join(json.dumps(r) for r in result)
    else:
        text = json.dumps(result, indent=2)
    out.write_text(text + "\n", encoding="utf-8")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("-t", "--target", required=True)
    ap.add_argument("-p", "--pipeline", action="append", default=[])
    ap.add_argument("-f", "--format", default="default")
    ap.add_argument("rules_dir", type=Path)
    ap.add_argument("output", type=Path)
    args = ap.parse_args()

    plugins = InstalledSigmaPlugins.autodiscover()
    if args.target not in plugins.backends:
        print(f"unknown target {args.target}; installed: {', '.join(sorted(plugins.backends))}", file=sys.stderr)
        return 2
    pipeline = plugins.get_pipeline_resolver().resolve(args.pipeline) if args.pipeline else None
    backend = plugins.backends[args.target](processing_pipeline=pipeline)

    queries: list = []
    skipped: list[tuple[str, str]] = []
    converted = 0
    for path in sorted(args.rules_dir.rglob("*.yml")):
        rel = str(path.relative_to(args.rules_dir))
        try:
            collection = SigmaCollection.from_yaml(path.read_text(encoding="utf-8"))
            rules = [r for r in collection.rules if isinstance(r, SigmaRule)]
            if not rules:
                skipped.append((rel, "not a detection rule (correlation or filter)"))
                continue
            rule = rules[0]
            # The Detection Rule License (DRL 1.1) requires shared rules, including
            # converted ones, to keep the rule author. Formats with a description field
            # (Splunk savedsearches, Elastic rules) carry it there.
            credit = attribution(rule)
            rule.description = f"{(rule.description or '').strip()} | {credit}".lstrip(" |")
            result = backend.convert_rule(rule, args.format)
            if not result:
                skipped.append((rel, "backend produced no query"))
                continue
            if args.format == "default":
                # Plain query formats carry no rule name, so label each one with // comments
                # (KQL and ES|QL both accept them).
                level = rule.level.name.upper() if rule.level else "N/A"
                label = f"// [{level}] {rule.title}\n// rule: {rel}\n// {credit}"
                result = [f"{label}\n{q}" if isinstance(q, str) else q for q in result]
            queries.extend(result)
            converted += 1
        except Exception as exc:  # one bad rule must not stop the pack
            skipped.append((rel, " ".join(str(exc).split())[:200] or type(exc).__name__))

    args.output.parent.mkdir(parents=True, exist_ok=True)
    write_result(backend.finalize(queries, args.format), args.output, args.format)
    skipped_file = args.output.with_name(args.output.stem + ".skipped.tsv")
    skipped_file.write_text("rule\treason\n" + "".join(f"{p}\t{r}\n" for p, r in skipped), encoding="utf-8")
    print(f"converted {converted}, skipped {len(skipped)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
