#!/usr/bin/env python3
"""Derive pDashboardVersion from the QuickSight analysis definition.

WHY THIS EXISTS
---------------
AWS::QuickSight::Template and AWS::QuickSight::Dashboard are snapshot-based. Their
properties point at the analysis and at each other, and none of them changes when
the analysis *definition* changes. So CloudFormation sees no diff, does nothing,
and the published dashboard silently stays on an older snapshot while the analysis
moves on.

The templates expose pDashboardVersion purely so there is something to change.
Bumping it by hand works but fails silently when you forget, so this script derives
it instead: a short hash of the analysis resource block. It changes exactly when
the analysis changes, and never when it doesn't.

Rather than passing the value on the sam command line -- which risks dropping the
other parameter_overrides -- this rewrites pDashboardVersion inside the samconfig
file, keeping every parameter in one place.

Standard library only, so it runs anywhere python3 does.
"""
from __future__ import annotations

import argparse
import hashlib
import re
import sys
from pathlib import Path

ANALYTICS_TEMPLATE = Path("kms-analytics-stack/kms-insights-analytics-template.yml")
ANALYSIS_LOGICAL_ID = "QuicksightAnalysisTemplate"
PARAM = "pDashboardVersion"
HASH_LEN = 12

# a resource logical id or a new top-level section ends the block
_BLOCK_END = re.compile(r"^(?:  [A-Za-z0-9]+:\s*$|[A-Za-z][A-Za-z0-9]*:)")


def analysis_block(template: Path) -> str:
    """Return the analysis resource block, line endings normalised.

    Normalising to \\n keeps the hash stable regardless of whether the file is
    checked out CRLF or LF.
    """
    text = template.read_bytes().decode("utf-8").replace("\r\n", "\n")
    lines = text.split("\n")

    start = next(
        (i for i, l in enumerate(lines) if l == f"  {ANALYSIS_LOGICAL_ID}:"),
        None,
    )
    if start is None:
        sys.exit(f"ERROR: could not find '  {ANALYSIS_LOGICAL_ID}:' in {template}")

    end = len(lines)
    for i in range(start + 1, len(lines)):
        if _BLOCK_END.match(lines[i]):
            end = i
            break

    block = "\n".join(lines[start:end])
    if "Definition:" not in block:
        sys.exit("ERROR: analysis block found but contains no 'Definition:' -- refusing to hash")
    return block


def analysis_hash(template: Path) -> str:
    return hashlib.sha256(analysis_block(template).encode("utf-8")).hexdigest()[:HASH_LEN]


def update_config(config: Path, value: str) -> bool:
    """Set pDashboardVersion="<value>" inside parameter_overrides. True if changed."""
    if not config.exists():
        sys.exit(f"ERROR: {config} not found. Copy samconfig.toml.sample first.")

    text = config.read_text()
    m = re.search(r'^(\s*parameter_overrides\s*=\s*)(.+)$', text, re.M)
    if not m:
        sys.exit(f"ERROR: no parameter_overrides line in {config}")

    prefix, overrides = m.group(1), m.group(2)
    token_re = re.compile(rf'{PARAM}=\\?"[^"\\]*\\?"')
    new_token = f'{PARAM}=\\"{value}\\"'

    if token_re.search(overrides):
        new_overrides = token_re.sub(new_token, overrides)
    else:
        # append inside the closing quote of the overrides string
        new_overrides = re.sub(r'"\s*$', f' {new_token}"', overrides)
        if new_overrides == overrides:
            sys.exit(f"ERROR: could not append {PARAM} to parameter_overrides in {config}")

    if new_overrides == overrides:
        return False
    config.write_text(text[:m.start()] + prefix + new_overrides + text[m.end():])
    return True


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--config", default="samconfig.toml",
                    help="samconfig file to update (default: samconfig.toml)")
    ap.add_argument("--template", default=str(ANALYTICS_TEMPLATE),
                    help="analytics template to hash")
    ap.add_argument("--print-only", action="store_true",
                    help="print the derived value and exit without touching any config")
    args = ap.parse_args()

    value = analysis_hash(Path(args.template))

    if args.print_only:
        print(value)
        return 0

    changed = update_config(Path(args.config), value)
    state = "updated" if changed else "already current"
    print(f"{PARAM}={value} ({state} in {args.config})")
    if changed:
        print("  -> the analysis changed, so the dashboard will be republished on deploy")
    else:
        print("  -> analysis unchanged; the dashboard will be left as-is")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
