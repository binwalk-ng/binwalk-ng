#!/usr/bin/env bash
# Update benchmark-baseline branch from target/bench/results.json and
# target/bench/size.json when either changed.
set -euo pipefail

if ! test -s target/bench/results.json \
  || ! jq -e 'type == "array"' target/bench/results.json >/dev/null 2>&1; then
  echo 'ERROR: target/bench/results.json missing or invalid; not updating baseline' >&2
  exit 1
fi

if ! test -s target/bench/size.json \
  || ! jq -e '(.binary_bytes | type == "number") and (.image_bytes | type == "number")' \
      target/bench/size.json >/dev/null 2>&1; then
  echo 'ERROR: target/bench/size.json missing or invalid; not updating baseline' >&2
  exit 1
fi

baseline_tmp=$(mktemp)
size_tmp=$(mktemp)
trap 'rm -f "$baseline_tmp" "$size_tmp"' EXIT

git fetch -q origin benchmark-baseline:refs/remotes/origin/benchmark-baseline || true
if git rev-parse -q --verify origin/benchmark-baseline >/dev/null \
  && git show origin/benchmark-baseline:baseline.json > "$baseline_tmp" 2>/dev/null \
  && cmp -s "$baseline_tmp" target/bench/results.json \
  && git show origin/benchmark-baseline:size.json > "$size_tmp" 2>/dev/null \
  && cmp -s "$size_tmp" target/bench/size.json; then
  echo 'Metrics and sizes unchanged; keeping the committed baseline'
  exit 0
fi

tree=$(printf '100644 blob %s\tbaseline.json\n100644 blob %s\tsize.json\n' \
  "$(git hash-object -w target/bench/results.json)" \
  "$(git hash-object -w target/bench/size.json)" | git mktree)
parent=$(git rev-parse -q --verify origin/benchmark-baseline || git rev-parse HEAD)
commit=$(echo 'Update benchmark baseline' | \
  git -c user.name='github-actions[bot]' \
      -c user.email='41898282+github-actions[bot]@users.noreply.github.com' \
      commit-tree "$tree" -p "$parent")
git push -q origin "$commit:refs/heads/benchmark-baseline"
