#!/usr/bin/env python3
"""Measure prod Docker image size and shipped binary size.

Builds (or reuses) the final-stage prod image for one platform and
records, in `target/bench/size.json`:

- `image_bytes`: uncompressed size of the prod image (`docker inspect`),
- `binary_bytes`: size of `/usr/local/bin/binwalk` inside that image --
  i.e. the `cargo build --release` artifact from the Dockerfile build
  stage, extracted from the built image rather than rebuilt locally.

The binary is measured from the image so the number is the shipped
artifact's, with no extra build (and no bench-profile debuginfo
inflation). Results are plain numbers, compared against the
`size.json` baseline on the `benchmark-baseline` branch by
`scripts/size-compare.py`.

Run from the repo root on a host with Docker (CI does this in the
Benchmark workflow after building the prod image):

    docker buildx build --platform linux/amd64 --load \
        --tag binwalk-ng:prod .
    python3 scripts/size-run.py --image binwalk-ng:prod
"""

import argparse
import json
import subprocess
import sys
from pathlib import Path

BINARY_PATH = "/usr/local/bin/binwalk"


def run(cmd: list[str]) -> str:
    print(f"+ {' '.join(cmd)}", file=sys.stderr)
    proc = subprocess.run(cmd, capture_output=True, text=True)
    if proc.returncode != 0:
        raise SystemExit(
            f"ERROR: command failed (exit {proc.returncode}): {' '.join(cmd)}\n"
            f"{proc.stderr.strip()}"
        )
    return proc.stdout.strip()


def image_exists(tag: str) -> bool:
    proc = subprocess.run(
        ["docker", "image", "inspect", tag], capture_output=True, text=True
    )
    return proc.returncode == 0


def ensure_image(tag: str, platform: str) -> None:
    if image_exists(tag):
        return
    run(["docker", "buildx", "build", "--platform", platform, "--load",
         "--tag", tag, "."])


def measure(tag: str, platform: str) -> dict[str, int | str]:
    """Measure image and in-image binary sizes for an existing image."""
    image_bytes = int(run(["docker", "image", "inspect",
                           "--format", "{{.Size}}", tag]))
    out = run(["docker", "run", "--rm", "--platform", platform,
               "--entrypoint", "stat", tag, "-c", "%s", BINARY_PATH])
    # stat prints exactly one number; take the last whitespace token in
    # case of any stray output.
    binary_bytes = int(out.split()[-1])
    return {
        "binary_bytes": binary_bytes,
        "image_bytes": image_bytes,
        "platform": platform,
    }


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--image", default="binwalk-ng:prod")
    ap.add_argument("--platform", default="linux/amd64")
    ap.add_argument("--output", default="target/bench/size.json")
    args = ap.parse_args()

    ensure_image(args.image, args.platform)
    sizes = measure(args.image, args.platform)

    out_path = Path(args.output)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(sizes, sort_keys=True))
    print(
        f"Wrote {out_path} (binary {sizes['binary_bytes']} bytes, "
        f"image {sizes['image_bytes']} bytes, {sizes['platform']})"
    )


if __name__ == "__main__":
    main()
