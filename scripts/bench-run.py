#!/usr/bin/env python3
"""Run the gungraun benchmark suite and write target/bench/results.json.

Provisions `gungraun-runner` (via `cargo binstall`, version taken from the
`gungraun` dev-dependency in Cargo.toml) if missing or mismatched, runs
`cargo bench`, and sanitizes the JSON output into a stable results file:
PID-bearing, per-thread/part, path, and timing fields are dropped so
identical runs produce byte-comparable output. It also verifies each DHAT
`TotalBytes` against the main-process DHAT JSON profile and fails rather
than writing untrustworthy results when they disagree (see
`verify_dhat_totals`).

Requires gungraun >=0.20 (summary schema v7: `profiles[].data`,
plain-number metrics, `values: {new, old}`). Stored results keep only each
metric's current `values.new`; comparison history (`old`, `change`) and
`regressions` are dropped, as are volatile fields (`started_at`,
`duration_ns`, `process_ns`, `output_dir`, ...).

Run from the repo root (locally, or inside the Docker `dev` image with the
repo mounted at /tmp/binwalk).
"""

import json
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import tomllib


def runner_version() -> str:
    with Path("Cargo.toml").open("rb") as fh:
        manifest = tomllib.load(fh)
    dep: Any = None
    for section in ("dev-dependencies", "dependencies", "build-dependencies"):
        dep = (manifest.get(section) or {}).get("gungraun")
        if dep:
            break
    if dep is None:
        raise SystemExit("ERROR: gungraun dependency not found in Cargo.toml")
    if isinstance(dep, str):
        return dep
    version = dep.get("version", "")
    return version if isinstance(version, str) else ""


def ensure_runner(version: str) -> None:
    exe = shutil.which("gungraun-runner")
    if exe:
        try:
            out = subprocess.run(
                [exe, "--version"],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            if re.search(re.escape(version), out.stdout + out.stderr):
                return
        except (OSError, subprocess.SubprocessError):
            pass
    print(f"Installing gungraun-runner@{version} ...", file=sys.stderr)
    subprocess.run(
        ["cargo", "binstall", "-y", f"gungraun-runner@{version}"], check=True
    )


def sanitize_summary(summary: dict[str, Any]) -> dict[str, Any]:
    """Reduce one raw v7 BenchmarkSummary to deterministic, comparable fields.

    Keeps `id`/`module_path`/`group` plus each profile's `tool` and current
    per-metric `values.new`. Drops `parts` (PIDs), comparison history (`old`,
    `change`, `regressions`), timings, and paths.
    """
    profiles: list[dict[str, Any]] = []
    for profile in summary.get("profiles") or []:
        total = (profile.get("data") or {}).get("total") or {}
        metrics = total.get("metrics") or {}
        clean: dict[str, Any] = {}
        for name, md in metrics.items():
            if not isinstance(md, dict):
                continue
            values = md.get("values")
            if isinstance(values, dict) and "new" in values:
                clean[name] = {"values": {"new": values["new"]}}
        profiles.append(
            {"tool": profile.get("tool"), "data": {"total": {"metrics": clean}}}
        )
    out: dict[str, Any] = {
        "id": summary.get("id"),
        "module_path": summary.get("module_path"),
        "profiles": profiles,
    }
    if summary.get("group") is not None:
        out["group"] = summary.get("group")
    return out


_DHAT_HEADER_PID_RE = re.compile(r"^==(\d+)== Command:", re.MULTILINE)
_DHAT_TOTAL_RE = re.compile(r"^==(\d+)== Total:\s+([\d,]+) bytes", re.MULTILINE)


def _reported_dhat_totals(results: list[dict[str, Any]]) -> dict[str, int]:
    """Map benchmark id -> reported DHAT TotalBytes from sanitized results."""
    totals: dict[str, int] = {}
    for summary in results:
        bench_id = summary.get("id")
        if not bench_id:
            continue
        for profile in summary.get("profiles") or []:
            if profile.get("tool") != "DHAT":
                continue
            metrics = ((profile.get("data") or {}).get("total") or {}).get(
                "metrics"
            ) or {}
            total = (metrics.get("TotalBytes") or {}).get("values", {}).get("new")
            if isinstance(total, int):
                totals[bench_id] = total
    return totals


def _bench_id_from_dhat_log(name: str, reported: dict[str, int]) -> str | None:
    # DHAT outputs are named like
    # `dhat.bench_extract_corpus.extract_corpus.log`; the summary id is the
    # last dotted component (with the `bench_` fn name as a fallback).
    parts = name.removesuffix(".log").split(".")
    candidates = [parts[-1]] if parts else []
    if len(parts) > 1:
        candidates.append(parts[1].removeprefix("bench_"))
    for candidate in candidates:
        if candidate in reported:
            return candidate
    return candidates[0] if candidates else None


def verify_dhat_totals(
    results: list[dict[str, Any]], raw_root: Path = Path("target/gungraun")
) -> None:
    """Fail unless every reported DHAT TotalBytes is the main process's total.

    With `--trace-children=no`, a forked child whose `exec()` fails stays
    under valgrind and emits a DHAT summary with counters inherited from
    the parent up to the fork. Gungraun's logfile parser reports the first
    such block in the log, which silently turned `extract_corpus` into a
    measurement of whichever failed spawn happened first. The harness now
    forces the JSON parser (`benches/gungraun.rs`); this guard is the
    second line of defence: the reported total must equal the sum of
    `pps[].tb` in the DHAT JSON whose pid matches the log header pid (the
    main process), whatever parser produced the summary.
    """
    reported = _reported_dhat_totals(results)
    if not reported:
        return

    # Newest DHAT log per benchmark: artifacts from earlier runs (including
    # rotated `.log.old` files and older directory layouts) may coexist
    # under `target/gungraun`.
    latest: dict[str, Path] = {}
    if raw_root.is_dir():
        for log in raw_root.rglob("dhat.*.log"):
            bench_id = _bench_id_from_dhat_log(log.name, reported)
            if bench_id not in reported:
                continue
            current = latest.get(bench_id)
            if current is None or log.stat().st_mtime > current.stat().st_mtime:
                latest[bench_id] = log

    errors: list[str] = []
    for bench_id, expected in sorted(reported.items()):
        log = latest.get(bench_id)
        if log is None:
            errors.append(
                f"{bench_id}: no DHAT log found under {raw_root}; "
                "cannot verify reported TotalBytes"
            )
            continue
        text = log.read_text(errors="replace")
        header = _DHAT_HEADER_PID_RE.search(text)
        if header is None:
            errors.append(f"{bench_id}: no `Command:` header pid in {log}")
            continue
        header_pid = int(header.group(1))

        out = log.with_suffix(".out")
        if not out.is_file():
            errors.append(f"{bench_id}: DHAT JSON output {out} is missing")
            continue
        try:
            data = json.loads(out.read_text())
        except (OSError, json.JSONDecodeError) as e:
            errors.append(f"{bench_id}: cannot parse DHAT JSON {out}: {e}")
            continue
        if data.get("pid") != header_pid:
            errors.append(
                f"{bench_id}: DHAT JSON pid {data.get('pid')} != log header "
                f"pid {header_pid} in {log}; refusing to compare the "
                "summary of a forked child against the main process"
            )
            continue
        total = sum(pp.get("tb", 0) for pp in data.get("pps") or [])
        if total != expected:
            hint = ""
            first = _DHAT_TOTAL_RE.search(text)
            if first is not None and int(first.group(1)) != header_pid:
                hint = (
                    f" (first `Total:` in the log is pid {first.group(1)} at "
                    f"{first.group(2)} bytes -- a forked child whose exec() "
                    "failed; the reported value appears to be its snapshot)"
                )
            errors.append(
                f"{bench_id}: reported DHAT TotalBytes {expected} != "
                f"main-process JSON total {total}{hint}"
            )

    if errors:
        raise SystemExit(
            "ERROR: DHAT verification failed; refusing to trust results:\n"
            + "\n".join(f"  - {error}" for error in errors)
        )
    print(
        f"Verified DHAT TotalBytes for {len(reported)} benchmark(s) "
        "against main-process JSON profiles",
        file=sys.stderr,
    )


def main() -> None:
    version = runner_version()
    ensure_runner(version)

    bench_dir = Path("target/bench")
    bench_dir.mkdir(parents=True, exist_ok=True)

    proc = subprocess.run(
        ["cargo", "bench", "--bench", "gungraun", "--", "--output-format=json"],
        capture_output=True,
        text=True,
        check=False,
    )
    (bench_dir / "bench.log").write_text(proc.stderr)
    if proc.returncode != 0:
        print(proc.stderr, file=sys.stderr)
        raise SystemExit(f"ERROR: cargo bench failed (exit {proc.returncode})")

    results: list[dict[str, Any]] = []
    for line in proc.stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        summary = json.loads(line)
        results.append(sanitize_summary(summary))

    (bench_dir / "results.json").write_text(json.dumps(results, sort_keys=True))
    print(f"Wrote {bench_dir / 'results.json'} ({len(results)} benchmarks)")

    verify_dhat_totals(results)


if __name__ == "__main__":
    main()
