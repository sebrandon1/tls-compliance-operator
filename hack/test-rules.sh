#!/usr/bin/env bash
# Validate config/prometheus/alerting-rules.yaml and run its promtool unit tests.
#
# The committed file is a PrometheusRule CR, so only its .spec is a valid rule
# file. The extracted spec and the test files are copied into a scratch
# directory together because promtool resolves `rule_files` relative to the
# directory of the test file that references it.
set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
promtool=${PROMTOOL:-$root/bin/promtool}
yq=${YQ:-$root/bin/yq}
rules=$root/config/prometheus/alerting-rules.yaml
tests=$root/hack/rule-tests

[[ -x "$promtool" ]] || { echo "ERROR: promtool not found at $promtool (run: make promtool)" >&2; exit 1; }
[[ -x "$yq" ]] || { echo "ERROR: yq not found at $yq (run: make yq)" >&2; exit 1; }

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

"$yq" '.spec' "$rules" > "$tmp/rules.generated.yaml"
"$promtool" check rules "$tmp/rules.generated.yaml"

shopt -s nullglob
files=("$tests"/*.test.yaml)
if (( ${#files[@]} == 0 )); then
  echo "ERROR: no *.test.yaml files in $tests" >&2
  exit 1
fi

cp "${files[@]}" "$tmp/"
for f in "${files[@]}"; do
  "$promtool" test rules "$tmp/$(basename "$f")"
done
