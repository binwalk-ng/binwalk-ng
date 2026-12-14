#!/usr/bin/env python3
"""Compare image/binary sizes against baseline and merge into compare.json.

Reads the "new" sizes from `--results` (as written by
`scripts/size-run.py`) and the baseline from `--baseline` (the `size.json`
stored on the `benchmark-baseline` branch; optional -- without it the
section is informational only). Prints a markdown table section to
stdout for the step summary, and merges that section plus any regression
warnings into the `--compare-json` verdict produced by
`bench-compare.py` (appending to its `md`, extending `warnings`, and
setting `regressed`), so the PR comment and the fail-on-regressions gate
cover sizes with no changes downstream.

Thresholds: the binary size is deterministic for a given source tree
(pinned toolchain + Cargo.lock), so it gets a tight gate. The image size
also drifts with Ubuntu package updates (`apt-get upgrade` in the
Dockerfile), unrelated to the PR, so it gets a loose one.
"""

import argparse
import json
import sys
from pathlib import Path
from typing import Any

# (size.json key, display label, threshold % as int for exact comparison)
METRICS: list[tuple[str, str, int]] = [
    ("binary_bytes", "binary size", 2),
    ("image_bytes", "docker image size", 5),
]


def fmt_bytes(n: int | None) -> str:
    if n is None:
        return "—"
    if n >= 1000 * 1000:
        return f"{n / (1000 * 1000):.1f} MB"
    if n >= 1000:
        return f"{n / 1000:.1f} KB"
    return f"{n} B"


def pct(base: int | None, new: int | None) -> float | None:
    """Display percentage, rounded to 2 decimals. For display only --
    threshold decisions use exact integer arithmetic in `is_breach`,
    so e.g. +2.04% is flagged even though it displays near 2%."""
    if base is None or new is None or base == 0:
        return None
    return round((new - base) / base * 10000) / 100


def is_breach(base: int, new: int, threshold_pct: int) -> bool:
    """True iff the increase strictly exceeds `threshold_pct` percent.

    Exact integer comparison: (new-base)*100 > base*threshold_pct.
    An increase of exactly the threshold is allowed.
    """
    return (new - base) * 100 > base * threshold_pct


def pct_str(d: float | None) -> str:
    return "—" if d is None else ("+" if d > 0 else "") + f"{d}%"


def load_sizes(path: str | None) -> dict[str, Any]:
    if not path or not Path(path).is_file():
        return {}
    data = json.loads(Path(path).read_text())
    return data if isinstance(data, dict) else {}


def as_int(v: Any) -> int | None:
    return v if isinstance(v, int) and not isinstance(v, bool) else None


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--results", required=True)
    ap.add_argument("--baseline", default=None)
    ap.add_argument("--compare-json", default=None)
    args = ap.parse_args()

    new = load_sizes(args.results)
    base = load_sizes(args.baseline)
    platform = new.get("platform") or base.get("platform") or "linux/amd64"

    warnings: list[str] = []
    regressed = False
    rows: list[tuple[str, int | None, int | None, float | None, bool]] = []
    for key, label, threshold in METRICS:
        bv = as_int(base.get(key))
        nv = as_int(new.get(key))
        if nv is None:
            regressed = True
            warnings.append(f"{label}: missing from new results")
            rows.append((label, bv, nv, None, True))
            continue
        d = pct(bv, nv)
        bad = bv is not None and is_breach(bv, nv, threshold)
        if bad:
            regressed = True
            warnings.append(f"{label}: +{d}%")
        rows.append((label, bv, nv, d, bad))

    md_lines = [
        f"**Image and binary sizes** ({platform} prod image, "
        "binary = `/usr/local/bin/binwalk` in-image)",
        "",
        "| metric | base → new | Δ | verdict |",
        "|---|---|---|---|",
    ]
    for label, bv, nv, d, bad in rows:
        pair = (
            "—"
            if bv is None and nv is None
            else f"{fmt_bytes(bv)} → {fmt_bytes(nv)}"
        )
        md_lines.append(f"| {label} | {pair} | {pct_str(d)} | {'❌' if bad else '✅'} |")
    md = "\n".join(md_lines)
    print(md)

    if args.compare_json and Path(args.compare_json).is_file():
        verdict = json.loads(Path(args.compare_json).read_text())
        verdict["md"] = f"{verdict.get('md', '')}\n\n{md}"
        verdict.setdefault("warnings", []).extend(warnings)
        verdict["regressed"] = bool(verdict.get("regressed")) or regressed
        Path(args.compare_json).write_text(json.dumps(verdict, indent=2))

    if regressed:
        sys.exit(1)


if __name__ == "__main__":
    main()
